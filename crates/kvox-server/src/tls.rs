//! Pure-Rust TLS / mTLS configuration and zero-downtime hot-reload helpers powered by
//! `rustls` + `ring` (zero OpenSSL).
//!
//! Supports:
//! - Server-side TLS and mutual TLS (mTLS) with strict WebPKI CA verification for both
//!   client gRPC (`h2` + `http/1.1` ALPN) and internal binary peer Raft transport.
//! - Client-side TLS / mTLS for outbound Raft peer links and follower-to-leader gRPC forwarding.
//! - Zero-downtime hot reload of server cert, private key, and trusted CA bundles via both
//!   periodic mtime/content-digest checks and Unix `SIGHUP`: new connections immediately pick up
//!   rotated certificates & CAs while existing connections stay open and uninterrupted.

use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use parking_lot::{Mutex, RwLock};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig as RustlsServerConfig};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::config::TlsConfig;
use crate::metrics::ServerMetrics;

/// Returns the `ring` crypto provider (pure Rust + minimal asm, zero OpenSSL).
#[allow(deprecated)]
pub fn crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// Installs the `ring` crypto provider as the process-wide `rustls` default (idempotent).
pub fn install_crypto_provider() {
    let _ = crypto_provider().install_default();
}

/// Loads all PEM-encoded X.509 certificates from `path`.
pub fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let iter = CertificateDer::pem_file_iter(path)
        .map_err(|e| format!("failed to open cert file '{}': {e}", path.display()))?;
    let mut certs = Vec::new();
    for item in iter {
        let cert =
            item.map_err(|e| format!("failed to parse PEM cert in '{}': {e}", path.display()))?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(format!("no certificates found in '{}'", path.display()));
    }
    Ok(certs)
}

/// Loads a PEM-encoded private key (PKCS#8, PKCS#1 RSA, or SEC1 EC) from `path`.
pub fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, String> {
    PrivateKeyDer::from_pem_file(path)
        .map_err(|e| format!("failed to load private key '{}': {e}", path.display()))
}

/// Builds a `RootCertStore` from a PEM CA bundle file.
pub fn load_root_store(ca_path: &Path) -> Result<RootCertStore, String> {
    let certs = load_certs(ca_path)?;
    let mut store = RootCertStore::empty();
    let (added, _) = store.add_parsable_certificates(certs);
    if added == 0 {
        return Err(format!(
            "no valid CA certificates found in '{}'",
            ca_path.display()
        ));
    }
    Ok(store)
}

/// Builds a `tokio_rustls::TlsAcceptor` for inbound server TLS / mTLS if configured.
pub fn build_server_acceptor(
    cfg: &TlsConfig,
    alpn_protocols: &[&[u8]],
) -> Result<Option<TlsAcceptor>, String> {
    if !cfg.is_configured() {
        return Ok(None);
    }
    let cert_path = cfg
        .cert_file
        .as_deref()
        .ok_or_else(|| "TLS key-file specified without cert-file".to_string())?;
    let key_path = cfg
        .key_file
        .as_deref()
        .ok_or_else(|| "TLS cert-file specified without key-file".to_string())?;

    install_crypto_provider();
    let provider = Arc::new(crypto_provider());
    let certs = load_certs(cert_path)?;
    let key = load_private_key(key_path)?;

    let builder = RustlsServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("rustls protocol versions error: {e}"))?;

    let mut server_cfg = if cfg.client_cert_auth {
        let ca_path = cfg
            .trusted_ca_file
            .as_deref()
            .ok_or_else(|| "client-cert-auth enabled without trusted-ca-file".to_string())?;
        let roots = Arc::new(load_root_store(ca_path)?);
        let verifier = WebPkiClientVerifier::builder_with_provider(roots, provider)
            .build()
            .map_err(|e| format!("failed to build mTLS client verifier: {e}"))?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(|e| format!("invalid server TLS cert/key: {e}"))?
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| format!("invalid server TLS cert/key: {e}"))?
    };

    server_cfg.alpn_protocols = alpn_protocols.iter().map(|p| p.to_vec()).collect();
    Ok(Some(TlsAcceptor::from(Arc::new(server_cfg))))
}

/// Builds a `tokio_rustls::TlsConnector` for outbound Raft peer TLS / mTLS links.
pub fn build_peer_client_connector(cfg: &TlsConfig) -> Result<Option<TlsConnector>, String> {
    if !cfg.is_configured() {
        return Ok(None);
    }
    install_crypto_provider();
    let provider = Arc::new(crypto_provider());

    let ca_path = cfg
        .trusted_ca_file
        .as_deref()
        .or(cfg.cert_file.as_deref())
        .ok_or_else(|| "peer TLS requires trusted-ca-file or cert-file".to_string())?;
    let roots = load_root_store(ca_path)?;

    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("rustls client protocol versions error: {e}"))?
        .with_root_certificates(roots);

    let mut client_cfg = match (cfg.cert_file.as_deref(), cfg.key_file.as_deref()) {
        (Some(cp), Some(kp)) => {
            let certs = load_certs(cp)?;
            let key = load_private_key(kp)?;
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| format!("invalid peer client mTLS cert/key: {e}"))?
        }
        _ => builder.with_no_client_auth(),
    };

    client_cfg.alpn_protocols = vec![b"kvox-peer/1".to_vec()];
    Ok(Some(TlsConnector::from(Arc::new(client_cfg))))
}

/// Builds a `tonic::transport::ClientTlsConfig` for follower-to-leader internal gRPC forwarding
/// when client TLS / mTLS is enabled.
pub fn build_tonic_client_tls(
    cfg: &TlsConfig,
    domain: &str,
) -> Result<Option<tonic::transport::ClientTlsConfig>, String> {
    if !cfg.is_configured() {
        return Ok(None);
    }
    install_crypto_provider();
    let ca_path = cfg
        .trusted_ca_file
        .as_deref()
        .or(cfg.cert_file.as_deref())
        .ok_or_else(|| "client TLS forwarding requires trusted-ca-file or cert-file".to_string())?;
    let ca_pem = std::fs::read(ca_path)
        .map_err(|e| format!("failed to read CA '{}': {e}", ca_path.display()))?;
    let mut tls = tonic::transport::ClientTlsConfig::new()
        .ca_certificate(tonic::transport::Certificate::from_pem(ca_pem))
        .domain_name(domain.to_string());

    if let (Some(cp), Some(kp)) = (cfg.cert_file.as_deref(), cfg.key_file.as_deref()) {
        let cert_pem = std::fs::read(cp)
            .map_err(|e| format!("failed to read cert '{}': {e}", cp.display()))?;
        let key_pem =
            std::fs::read(kp).map_err(|e| format!("failed to read key '{}': {e}", kp.display()))?;
        tls = tls.identity(tonic::transport::Identity::from_pem(cert_pem, key_pem));
    }
    Ok(Some(tls))
}

/// Converts a `SocketAddr` into a `rustls` `ServerName` (`IpAddress` SAN verification).
pub fn server_name_for_addr(addr: SocketAddr) -> ServerName<'static> {
    ServerName::IpAddress(addr.ip().into())
}

/// Pure-Rust, zero-unsafe ASN.1 DER extractor for the Subject `CommonName (CN)` (OID `2.5.4.3`)
/// of an X.509 certificate (`CertificateDer`).
///
/// Follows Go `crypto/x509.Certificate.Subject.CommonName` semantics (used by etcd
/// `--client-cert-auth` RBAC mapping): parses `Certificate -> TBSCertificate -> subject`
/// and returns the non-empty UTF-8 `CN` attribute string if present.
pub fn extract_cert_common_name(der: &[u8]) -> Option<String> {
    // OID 2.5.4.3 (id-at-commonName) DER value bytes
    const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

    fn read_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
        let &tag = input.first()?;
        let &len_byte = input.get(1)?;
        let (val_start, val_len) = if (len_byte & 0x80) == 0 {
            (2usize, len_byte as usize)
        } else {
            let num_len_bytes = (len_byte & 0x7f) as usize;
            if num_len_bytes == 0 || num_len_bytes > 4 || input.len() < 2 + num_len_bytes {
                return None;
            }
            let mut l = 0usize;
            for &b in &input[2..2 + num_len_bytes] {
                l = (l << 8) | (b as usize);
            }
            (2 + num_len_bytes, l)
        };
        let end = val_start.checked_add(val_len)?;
        if end > input.len() {
            return None;
        }
        Some((tag, &input[val_start..end], &input[end..]))
    }

    // 1. Outer Certificate SEQUENCE
    let (cert_tag, cert_body, _) = read_tlv(der)?;
    if cert_tag != 0x30 {
        return None;
    }
    // 2. First element: TBSCertificate SEQUENCE
    let (tbs_tag, mut tbs, _) = read_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return None;
    }

    // 3. Optional version [0] EXPLICIT (tag 0xA0)
    if tbs.first() == Some(&0xA0) {
        let (_, _, rest) = read_tlv(tbs)?;
        tbs = rest;
    }
    // serialNumber (INTEGER 0x02)
    let (tag, _, rest) = read_tlv(tbs)?;
    if tag != 0x02 {
        return None;
    }
    // signature (AlgorithmIdentifier SEQUENCE 0x30)
    let (tag, _, rest) = read_tlv(rest)?;
    if tag != 0x30 {
        return None;
    }
    // issuer (Name SEQUENCE 0x30)
    let (tag, _, rest) = read_tlv(rest)?;
    if tag != 0x30 {
        return None;
    }
    // validity (Validity SEQUENCE 0x30)
    let (tag, _, rest) = read_tlv(rest)?;
    if tag != 0x30 {
        return None;
    }
    // subject (Name SEQUENCE 0x30)
    let (tag, mut subject, _) = read_tlv(rest)?;
    if tag != 0x30 {
        return None;
    }

    // 4. Walk RelativeDistinguishedName (SET 0x31) -> AttributeTypeAndValue (SEQUENCE 0x30)
    let mut found_cn: Option<String> = None;
    while !subject.is_empty() {
        let (rdn_tag, mut rdn_body, next_subj) = read_tlv(subject)?;
        subject = next_subj;
        if rdn_tag != 0x31 {
            continue;
        }
        while !rdn_body.is_empty() {
            let (atv_tag, atv_body, next_rdn) = read_tlv(rdn_body)?;
            rdn_body = next_rdn;
            if atv_tag != 0x30 {
                continue;
            }
            let (oid_tag, oid_val, after_oid) = read_tlv(atv_body)?;
            if oid_tag != 0x06 || oid_val != OID_COMMON_NAME {
                continue;
            }
            let (val_tag, val_bytes, _) = read_tlv(after_oid)?;
            let parsed = match val_tag {
                // UTF8String (0x0C), PrintableString (0x13), TeletexString (0x14), IA5String (0x16)
                0x0C | 0x13 | 0x14 | 0x16 => {
                    std::str::from_utf8(val_bytes).ok().map(str::to_string)
                }
                // BMPString (0x1E, UTF-16BE)
                0x1E if val_bytes.len() % 2 == 0 => {
                    let units: Vec<u16> = val_bytes
                        .chunks_exact(2)
                        .map(|c| u16::from_be_bytes([c[0], c[1]]))
                        .collect();
                    String::from_utf16(&units).ok()
                }
                _ => None,
            };
            if let Some(s) = parsed {
                if !s.is_empty() {
                    found_cn = Some(s);
                }
            }
        }
    }
    found_cn
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    mtime: Option<SystemTime>,
    len: u64,
    sha256: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TlsFilesFingerprint {
    cert: Option<FileStamp>,
    key: Option<FileStamp>,
    ca: Option<FileStamp>,
}

fn stamp_optional_file(path: Option<&Path>) -> Result<Option<FileStamp>, String> {
    let Some(p) = path else {
        return Ok(None);
    };
    let meta =
        fs::metadata(p).map_err(|e| format!("failed to stat TLS file '{}': {e}", p.display()))?;
    let raw = fs::read(p).map_err(|e| format!("failed to read TLS file '{}': {e}", p.display()))?;
    let digest = Sha256::digest(&raw);
    let mut sha256 = [0u8; 32];
    sha256.copy_from_slice(&digest);
    Ok(Some(FileStamp {
        mtime: meta.modified().ok(),
        len: meta.len(),
        sha256,
    }))
}

fn fingerprint_tls_config(cfg: &TlsConfig) -> Result<TlsFilesFingerprint, String> {
    Ok(TlsFilesFingerprint {
        cert: stamp_optional_file(cfg.cert_file.as_deref())?,
        key: stamp_optional_file(cfg.key_file.as_deref())?,
        ca: stamp_optional_file(cfg.trusted_ca_file.as_deref())?,
    })
}

/// Zero-downtime hot-reloadable server `TlsAcceptor` wrapping server certificate, private key,
/// and optional mTLS client-CA verifier.
///
/// Reading `.current()` on TCP `accept()` takes one uncontended `RwLock` read (~10ns) and has
/// zero overhead on already-accepted HTTP/2 or peer connections.
pub struct ReloadableTlsAcceptor {
    label: &'static str,
    cfg: TlsConfig,
    alpn_protocols: Vec<Vec<u8>>,
    current: RwLock<TlsAcceptor>,
    fingerprint: Mutex<TlsFilesFingerprint>,
    generation: AtomicU64,
}

impl ReloadableTlsAcceptor {
    pub fn new(
        label: &'static str,
        cfg: TlsConfig,
        alpn_protocols: &[&[u8]],
    ) -> Result<Option<Arc<Self>>, String> {
        let Some(acceptor) = build_server_acceptor(&cfg, alpn_protocols)? else {
            return Ok(None);
        };
        let fp = fingerprint_tls_config(&cfg)?;
        Ok(Some(Arc::new(Self {
            label,
            cfg,
            alpn_protocols: alpn_protocols.iter().map(|p| p.to_vec()).collect(),
            current: RwLock::new(acceptor),
            fingerprint: Mutex::new(fp),
            generation: AtomicU64::new(1),
        })))
    }

    /// Returns a cheap `Arc`-backed handle to the currently active `TlsAcceptor`.
    #[inline]
    pub fn current(&self) -> TlsAcceptor {
        self.current.read().clone()
    }

    /// Monotonically increasing reload generation (starts at `1`).
    #[inline]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Checks on-disk TLS cert, private key, and CA bundle files; if any file changed (or
    /// `force` is `true` and content differs), validates and atomically swaps the live
    /// `TlsAcceptor`. Partial/corrupt/mismatched files leave the previous valid `TlsAcceptor`
    /// intact and return `Err`.
    pub fn try_reload(&self, force: bool) -> Result<bool, String> {
        let new_fp = fingerprint_tls_config(&self.cfg)?;
        {
            let prev = self.fingerprint.lock();
            if !force && *prev == new_fp {
                return Ok(false);
            }
            if force
                && prev.cert.as_ref().map(|s| s.sha256) == new_fp.cert.as_ref().map(|s| s.sha256)
                && prev.key.as_ref().map(|s| s.sha256) == new_fp.key.as_ref().map(|s| s.sha256)
                && prev.ca.as_ref().map(|s| s.sha256) == new_fp.ca.as_ref().map(|s| s.sha256)
            {
                return Ok(false);
            }
        }

        let alpn_refs: Vec<&[u8]> = self.alpn_protocols.iter().map(|v| v.as_slice()).collect();
        let Some(new_acceptor) = build_server_acceptor(&self.cfg, &alpn_refs)? else {
            return Ok(false);
        };

        *self.current.write() = new_acceptor;
        *self.fingerprint.lock() = new_fp;
        let gen = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        tracing::info!(
            target = self.label,
            generation = gen,
            "hot-reloaded server TLS certificate / CA bundle"
        );
        Ok(true)
    }
}

/// Zero-downtime hot-reloadable outbound peer `TlsConnector` wrapping peer client cert, key,
/// and trusted peer CA bundle.
pub struct ReloadableTlsConnector {
    label: &'static str,
    cfg: TlsConfig,
    current: RwLock<TlsConnector>,
    fingerprint: Mutex<TlsFilesFingerprint>,
    generation: AtomicU64,
}

impl ReloadableTlsConnector {
    pub fn new(label: &'static str, cfg: TlsConfig) -> Result<Option<Arc<Self>>, String> {
        let Some(connector) = build_peer_client_connector(&cfg)? else {
            return Ok(None);
        };
        let fp = fingerprint_tls_config(&cfg)?;
        Ok(Some(Arc::new(Self {
            label,
            cfg,
            current: RwLock::new(connector),
            fingerprint: Mutex::new(fp),
            generation: AtomicU64::new(1),
        })))
    }

    #[inline]
    pub fn current(&self) -> TlsConnector {
        self.current.read().clone()
    }

    #[inline]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn try_reload(&self, force: bool) -> Result<bool, String> {
        let new_fp = fingerprint_tls_config(&self.cfg)?;
        {
            let prev = self.fingerprint.lock();
            if !force && *prev == new_fp {
                return Ok(false);
            }
            if force
                && prev.cert.as_ref().map(|s| s.sha256) == new_fp.cert.as_ref().map(|s| s.sha256)
                && prev.key.as_ref().map(|s| s.sha256) == new_fp.key.as_ref().map(|s| s.sha256)
                && prev.ca.as_ref().map(|s| s.sha256) == new_fp.ca.as_ref().map(|s| s.sha256)
            {
                return Ok(false);
            }
        }

        let Some(new_connector) = build_peer_client_connector(&self.cfg)? else {
            return Ok(false);
        };
        *self.current.write() = new_connector;
        *self.fingerprint.lock() = new_fp;
        let gen = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        tracing::info!(
            target = self.label,
            generation = gen,
            "hot-reloaded outbound peer TLS certificate / CA bundle"
        );
        Ok(true)
    }
}

/// Spawns a background TLS hot-reload watcher listening on both periodic mtime/digest checks
/// and Unix `SIGHUP`.
///
/// Whenever `client_acceptor` reloads successfully, `on_client_reload` is invoked so cached
/// follower-to-leader forwarding channels also pick up rotated client certificates and CAs.
#[allow(clippy::too_many_arguments)]
pub fn spawn_tls_hot_reloader(
    client_acceptor: Option<Arc<ReloadableTlsAcceptor>>,
    peer_acceptor: Option<Arc<ReloadableTlsAcceptor>>,
    peer_connector: Option<Arc<ReloadableTlsConnector>>,
    interval: Duration,
    on_client_reload: Option<Arc<dyn Fn() + Send + Sync>>,
    metrics: Option<Arc<ServerMetrics>>,
    mut shutdown: watch::Receiver<bool>,
) {
    if client_acceptor.is_none() && peer_acceptor.is_none() && peer_connector.is_none() {
        return;
    }

    tokio::spawn(async move {
        let mut ticker = if !interval.is_zero() {
            let mut iv = tokio::time::interval(interval);
            iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            iv.tick().await; // consume initial immediate tick
            Some(iv)
        } else {
            None
        };

        #[cfg(unix)]
        let mut sighup =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();

        let do_reload = |force: bool| {
            let mut reloaded_any = 0u64;
            if let Some(ref ca) = client_acceptor {
                match ca.try_reload(force) {
                    Ok(true) => {
                        reloaded_any += 1;
                        if let Some(ref cb) = on_client_reload {
                            cb();
                        }
                    }
                    Ok(false) => {}
                    Err(e) => {
                        tracing::warn!(error = %e, "client TLS hot-reload skipped (keeping active certs)");
                    }
                }
            }
            if let Some(ref pa) = peer_acceptor {
                match pa.try_reload(force) {
                    Ok(true) => reloaded_any += 1,
                    Ok(false) => {}
                    Err(e) => {
                        tracing::warn!(error = %e, "peer inbound TLS hot-reload skipped (keeping active certs)");
                    }
                }
            }
            if let Some(ref pc) = peer_connector {
                match pc.try_reload(force) {
                    Ok(true) => reloaded_any += 1,
                    Ok(false) => {}
                    Err(e) => {
                        tracing::warn!(error = %e, "peer outbound TLS hot-reload skipped (keeping active certs)");
                    }
                }
            }
            if reloaded_any > 0 {
                if let Some(ref m) = metrics {
                    m.tls_reloads_total
                        .fetch_add(reloaded_any, Ordering::Relaxed);
                }
            }
        };

        loop {
            let tick_fut = async {
                match ticker.as_mut() {
                    Some(iv) => {
                        iv.tick().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };

            #[cfg(unix)]
            let hup_fut = async {
                match sighup.as_mut() {
                    Some(sig) => {
                        sig.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            #[cfg(not(unix))]
            let hup_fut = std::future::pending::<()>();

            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                _ = tick_fut => {
                    do_reload(false);
                }
                _ = hup_fut => {
                    tracing::info!("received SIGHUP, checking TLS certificates for hot reload");
                    do_reload(true);
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[test]
    fn test_tls_config_validation_errors() {
        let mut cfg = TlsConfig {
            cert_file: Some("/nonexistent/cert.pem".into()),
            key_file: None,
            trusted_ca_file: None,
            client_cert_auth: false,
        };
        assert!(build_server_acceptor(&cfg, &[b"h2"]).is_err());

        cfg.key_file = Some("/nonexistent/key.pem".into());
        cfg.client_cert_auth = true;
        assert!(build_server_acceptor(&cfg, &[b"h2"]).is_err());
    }

    #[tokio::test]
    async fn test_mtls_handshake_accepts_valid_and_rejects_unauthenticated_client() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ca_key = dir.path().join("ca.key");
        let ca_crt = dir.path().join("ca.crt");
        let srv_key = dir.path().join("srv.key");
        let srv_csr = dir.path().join("srv.csr");
        let srv_crt = dir.path().join("srv.crt");
        let cli_key = dir.path().join("cli.key");
        let cli_csr = dir.path().join("cli.csr");
        let cli_crt = dir.path().join("cli.crt");
        let ext_file = dir.path().join("ext.cnf");
        std::fs::write(
            &ext_file,
            "subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth,clientAuth\n",
        )
        .expect("write ext");

        let run_ssl = |args: &[&str]| {
            let out = Command::new("openssl")
                .args(args)
                .output()
                .expect("run openssl");
            assert!(
                out.status.success(),
                "openssl failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };

        let p = |path: &std::path::Path| path.to_str().expect("utf8 path").to_string();
        run_ssl(&[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            &p(&ca_key),
            "-out",
            &p(&ca_crt),
            "-days",
            "1",
            "-subj",
            "/CN=kvox-test-ca",
        ]);
        run_ssl(&[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            &p(&srv_key),
            "-out",
            &p(&srv_csr),
            "-subj",
            "/CN=127.0.0.1",
        ]);
        run_ssl(&[
            "x509",
            "-req",
            "-in",
            &p(&srv_csr),
            "-CA",
            &p(&ca_crt),
            "-CAkey",
            &p(&ca_key),
            "-CAcreateserial",
            "-out",
            &p(&srv_crt),
            "-days",
            "1",
            "-extfile",
            &p(&ext_file),
        ]);
        run_ssl(&[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            &p(&cli_key),
            "-out",
            &p(&cli_csr),
            "-subj",
            "/CN=kvox-client",
        ]);
        run_ssl(&[
            "x509",
            "-req",
            "-in",
            &p(&cli_csr),
            "-CA",
            &p(&ca_crt),
            "-CAkey",
            &p(&ca_key),
            "-CAcreateserial",
            "-out",
            &p(&cli_crt),
            "-days",
            "1",
            "-extfile",
            &p(&ext_file),
        ]);

        let mtls_cfg = TlsConfig {
            cert_file: Some(srv_crt),
            key_file: Some(srv_key),
            trusted_ca_file: Some(ca_crt.clone()),
            client_cert_auth: true,
        };
        let acceptor = build_server_acceptor(&mtls_cfg, &[b"kvox-peer/1"])
            .expect("build acceptor")
            .expect("some acceptor");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");

        // Spawn server accepting 2 connections: first valid mTLS, second unauthenticated client.
        let srv_task = tokio::spawn(async move {
            // 1. Valid client
            let (sock, _) = listener.accept().await.expect("accept 1");
            let mut tls = acceptor.accept(sock).await.expect("valid mTLS accept");
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await.expect("read ping");
            assert_eq!(&buf, b"ping");
            tls.write_all(b"pong").await.expect("write pong");
            tls.shutdown().await.expect("shutdown");

            // 2. Unauthenticated client must fail handshake
            let (sock2, _) = listener.accept().await.expect("accept 2");
            let res2 = acceptor.accept(sock2).await;
            assert!(res2.is_err(), "mTLS server must reject client without cert");
        });

        // Client 1: valid mTLS cert
        let client_mtls_cfg = TlsConfig {
            cert_file: Some(cli_crt),
            key_file: Some(cli_key),
            trusted_ca_file: Some(ca_crt.clone()),
            client_cert_auth: true,
        };
        let connector = build_peer_client_connector(&client_mtls_cfg)
            .expect("build connector")
            .expect("some connector");
        let tcp = TcpStream::connect(addr).await.expect("connect 1");
        let mut tls = connector
            .connect(server_name_for_addr(addr), tcp)
            .await
            .expect("mTLS connect");
        assert_eq!(
            tls.get_ref().1.alpn_protocol(),
            Some(b"kvox-peer/1".as_slice())
        );
        tls.write_all(b"ping").await.expect("write ping");
        let mut resp = [0u8; 4];
        tls.read_exact(&mut resp).await.expect("read pong");
        assert_eq!(&resp, b"pong");
        drop(tls);

        // Client 2: CA-only (no client cert) must be rejected
        let unauth_cfg = TlsConfig {
            cert_file: None,
            key_file: None,
            trusted_ca_file: Some(ca_crt),
            client_cert_auth: false,
        };
        let unauth_conn = build_peer_client_connector(&unauth_cfg)
            .expect("build unauth connector")
            .expect("some unauth connector");
        let tcp2 = TcpStream::connect(addr).await.expect("connect 2");
        let res = unauth_conn.connect(server_name_for_addr(addr), tcp2).await;
        if let Ok(mut s) = res {
            // In TLS 1.3 the alert from server arrives on first read/write.
            let mut b = [0u8; 1];
            assert!(
                s.read(&mut b).await.is_err(),
                "server must abort unauthenticated TLS 1.3 client"
            );
        }

        srv_task.await.expect("server task");
    }

    #[tokio::test]
    async fn test_mtls_zero_downtime_hot_reload_rotates_certs_and_ca_without_dropping_existing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ext_file = dir.path().join("ext.cnf");
        std::fs::write(
            &ext_file,
            "subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth,clientAuth\n",
        )
        .expect("write ext");

        let run_ssl = |args: &[&str]| {
            let out = Command::new("openssl")
                .args(args)
                .output()
                .expect("run openssl");
            assert!(
                out.status.success(),
                "openssl failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        let p = |path: &std::path::Path| path.to_str().expect("utf8 path").to_string();

        let gen_pki = |prefix: &str| {
            let ca_key = dir.path().join(format!("{prefix}-ca.key"));
            let ca_crt = dir.path().join(format!("{prefix}-ca.crt"));
            let srv_key = dir.path().join(format!("{prefix}-srv.key"));
            let srv_csr = dir.path().join(format!("{prefix}-srv.csr"));
            let srv_crt = dir.path().join(format!("{prefix}-srv.crt"));
            let cli_key = dir.path().join(format!("{prefix}-cli.key"));
            let cli_csr = dir.path().join(format!("{prefix}-cli.csr"));
            let cli_crt = dir.path().join(format!("{prefix}-cli.crt"));

            run_ssl(&[
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-keyout",
                &p(&ca_key),
                "-out",
                &p(&ca_crt),
                "-days",
                "1",
                "-subj",
                &format!("/CN=kvox-ca-{prefix}"),
            ]);
            run_ssl(&[
                "req",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-keyout",
                &p(&srv_key),
                "-out",
                &p(&srv_csr),
                "-subj",
                &format!("/CN=127.0.0.1-{prefix}"),
            ]);
            run_ssl(&[
                "x509",
                "-req",
                "-in",
                &p(&srv_csr),
                "-CA",
                &p(&ca_crt),
                "-CAkey",
                &p(&ca_key),
                "-CAcreateserial",
                "-out",
                &p(&srv_crt),
                "-days",
                "1",
                "-extfile",
                &p(&ext_file),
            ]);
            run_ssl(&[
                "req",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-keyout",
                &p(&cli_key),
                "-out",
                &p(&cli_csr),
                "-subj",
                &format!("/CN=kvox-client-{prefix}"),
            ]);
            run_ssl(&[
                "x509",
                "-req",
                "-in",
                &p(&cli_csr),
                "-CA",
                &p(&ca_crt),
                "-CAkey",
                &p(&ca_key),
                "-CAcreateserial",
                "-out",
                &p(&cli_crt),
                "-days",
                "1",
                "-extfile",
                &p(&ext_file),
            ]);
            (ca_crt, srv_crt, srv_key, cli_crt, cli_key)
        };

        let (ca1, srv1, srv1_key, cli1, cli1_key) = gen_pki("v1");
        let (ca2, srv2, srv2_key, cli2, cli2_key) = gen_pki("v2");

        // Live paths watched by ReloadableTlsAcceptor / ReloadableTlsConnector.
        let live_ca = dir.path().join("live-ca.crt");
        let live_srv_crt = dir.path().join("live-srv.crt");
        let live_srv_key = dir.path().join("live-srv.key");
        let live_cli_crt = dir.path().join("live-cli.crt");
        let live_cli_key = dir.path().join("live-cli.key");

        std::fs::copy(&ca1, &live_ca).expect("copy ca1");
        std::fs::copy(&srv1, &live_srv_crt).expect("copy srv1");
        std::fs::copy(&srv1_key, &live_srv_key).expect("copy srv1_key");
        std::fs::copy(&cli1, &live_cli_crt).expect("copy cli1");
        std::fs::copy(&cli1_key, &live_cli_key).expect("copy cli1_key");

        let srv_cfg = TlsConfig {
            cert_file: Some(live_srv_crt.clone()),
            key_file: Some(live_srv_key.clone()),
            trusted_ca_file: Some(live_ca.clone()),
            client_cert_auth: true,
        };
        let cli_cfg = TlsConfig {
            cert_file: Some(live_cli_crt.clone()),
            key_file: Some(live_cli_key.clone()),
            trusted_ca_file: Some(live_ca.clone()),
            client_cert_auth: true,
        };

        let reload_acc = ReloadableTlsAcceptor::new("test-srv", srv_cfg, &[b"kvox-peer/1"])
            .expect("new acc")
            .expect("some acc");
        let reload_conn = ReloadableTlsConnector::new("test-cli", cli_cfg)
            .expect("new conn")
            .expect("some conn");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (sd_tx, mut sd_rx) = watch::channel(false);

        let srv_acc = Arc::clone(&reload_acc);
        let srv_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = sd_rx.changed() => {
                        if *sd_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((sock, _)) = accepted else { break };
                        let acc = srv_acc.current();
                        tokio::spawn(async move {
                            let Ok(mut tls) = acc.accept(sock).await else { return };
                            let mut buf = [0u8; 4];
                            while tls.read_exact(&mut buf).await.is_ok() {
                                if tls.write_all(&buf).await.is_err() {
                                    break;
                                }
                                let _ = tls.flush().await;
                            }
                        });
                    }
                }
            }
        });

        // 1. Open persistent mTLS stream using PKI v1 BEFORE any rotation.
        let tcp1 = TcpStream::connect(addr).await.expect("connect v1");
        let mut persistent = reload_conn
            .current()
            .connect(server_name_for_addr(addr), tcp1)
            .await
            .expect("v1 handshake");
        persistent.write_all(b"msg1").await.expect("w1");
        persistent.flush().await.expect("f1");
        let mut r = [0u8; 4];
        persistent.read_exact(&mut r).await.expect("r1");
        assert_eq!(&r, b"msg1");

        // 2. Simulate partial/mismatched write (srv2 cert with srv1 key): reload MUST fail safely
        //    and keep v1 acceptor intact!
        std::fs::copy(&srv2, &live_srv_crt).expect("partial srv2");
        assert!(
            reload_acc.try_reload(true).is_err(),
            "mismatched cert/key must fail reload without replacing active acceptor"
        );
        assert_eq!(reload_acc.generation(), 1);

        // 3. Complete rotation to PKI v2 (new CA, new server cert/key, new client cert/key).
        std::fs::copy(&ca2, &live_ca).expect("copy ca2");
        std::fs::copy(&srv2_key, &live_srv_key).expect("copy srv2_key");
        std::fs::copy(&cli2, &live_cli_crt).expect("copy cli2");
        std::fs::copy(&cli2_key, &live_cli_key).expect("copy cli2_key");

        assert!(reload_acc.try_reload(false).expect("reload acc v2"));
        assert!(reload_conn.try_reload(false).expect("reload conn v2"));
        assert_eq!(reload_acc.generation(), 2);
        assert_eq!(reload_conn.generation(), 2);
        // Unchanged second check must be a no-op!
        assert!(!reload_acc.try_reload(false).expect("noop reload"));

        // 4. Existing pre-rotation persistent v1 stream MUST remain unbroken!
        persistent
            .write_all(b"msg2")
            .await
            .expect("w2 after reload");
        persistent.flush().await.expect("f2");
        persistent
            .read_exact(&mut r)
            .await
            .expect("r2 after reload");
        assert_eq!(&r, b"msg2");

        // 5. Brand-new connection with rotated PKI v2 MUST immediately authenticate!
        let tcp2 = TcpStream::connect(addr).await.expect("connect v2");
        let mut v2_stream = reload_conn
            .current()
            .connect(server_name_for_addr(addr), tcp2)
            .await
            .expect("v2 handshake");
        v2_stream.write_all(b"new2").await.expect("w v2");
        v2_stream.flush().await.expect("f v2");
        v2_stream.read_exact(&mut r).await.expect("r v2");
        assert_eq!(&r, b"new2");

        // 6. Old PKI v1 client MUST now be rejected by rotated server CA v2!
        let stale_v1_conn = build_peer_client_connector(&TlsConfig {
            cert_file: Some(cli1),
            key_file: Some(cli1_key),
            trusted_ca_file: Some(ca1),
            client_cert_auth: true,
        })
        .expect("build stale v1")
        .expect("some stale");
        let tcp3 = TcpStream::connect(addr).await.expect("connect stale");
        let stale_res = stale_v1_conn
            .connect(server_name_for_addr(addr), tcp3)
            .await;
        if let Ok(mut s) = stale_res {
            let mut b = [0u8; 1];
            assert!(
                s.read(&mut b).await.is_err(),
                "rotated server must reject stale v1 client"
            );
        }

        // 7. Persistent stream STILL alive after all of the above!
        persistent.write_all(b"msg3").await.expect("w3");
        persistent.flush().await.expect("f3");
        persistent.read_exact(&mut r).await.expect("r3");
        assert_eq!(&r, b"msg3");

        let _ = sd_tx.send(true);
        drop(persistent);
        drop(v2_stream);
        srv_task.await.expect("srv shutdown");
    }

    #[test]
    fn test_extract_cert_common_name_from_openssl_x509() {
        let dir = tempfile::tempdir().expect("tempdir");
        let run_ssl = |args: &[&str]| {
            let out = Command::new("openssl")
                .args(args)
                .output()
                .expect("run openssl");
            assert!(
                out.status.success(),
                "openssl failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        let p = |path: &std::path::Path| path.to_str().expect("utf8").to_string();

        let k1 = dir.path().join("alice.key");
        let c1 = dir.path().join("alice.crt");
        run_ssl(&[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            &p(&k1),
            "-out",
            &p(&c1),
            "-days",
            "1",
            "-subj",
            "/O=kvox-org/OU=platform/CN=alice",
        ]);
        let certs1 = load_certs(&c1).expect("load alice cert");
        assert_eq!(
            extract_cert_common_name(certs1[0].as_ref()).as_deref(),
            Some("alice")
        );

        let k2 = dir.path().join("nocn.key");
        let c2 = dir.path().join("nocn.crt");
        run_ssl(&[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            &p(&k2),
            "-out",
            &p(&c2),
            "-days",
            "1",
            "-subj",
            "/O=kvox-org/OU=no-cn",
        ]);
        let certs2 = load_certs(&c2).expect("load nocn cert");
        assert_eq!(extract_cert_common_name(certs2[0].as_ref()), None);

        assert_eq!(extract_cert_common_name(&[]), None);
        assert_eq!(extract_cert_common_name(&[0x30, 0x82, 0xff, 0xff]), None);
    }
}
