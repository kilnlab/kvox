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
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use kvox_storage::EncryptionProvider;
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

/// Loads all PEM-encoded X.509 certificates from an in-memory PEM buffer (zero disk re-read).
pub fn parse_certs_from_pem(
    raw: &[u8],
    label: &str,
) -> Result<Vec<CertificateDer<'static>>, String> {
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(raw) {
        let cert = item.map_err(|e| format!("failed to parse PEM cert in '{label}': {e}"))?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(format!("no certificates found in '{label}'"));
    }
    Ok(certs)
}

/// Loads all PEM-encoded X.509 certificates from `path`.
pub fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let raw = fs::read(path)
        .map_err(|e| format!("failed to open cert file '{}': {e}", path.display()))?;
    parse_certs_from_pem(&raw, &path.display().to_string())
}

/// Loads a PEM-encoded private key (PKCS#8, PKCS#1 RSA, or SEC1 EC) from an in-memory PEM buffer.
pub fn parse_private_key_from_pem(
    raw: &[u8],
    label: &str,
) -> Result<PrivateKeyDer<'static>, String> {
    PrivateKeyDer::from_pem_slice(raw)
        .map_err(|e| format!("failed to load private key '{label}': {e}"))
}

/// Loads a PEM-encoded private key (PKCS#8, PKCS#1 RSA, or SEC1 EC) from `path`.
pub fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, String> {
    let raw = fs::read(path)
        .map_err(|e| format!("failed to open private key '{}': {e}", path.display()))?;
    parse_private_key_from_pem(&raw, &path.display().to_string())
}

/// Builds a `RootCertStore` from an in-memory PEM CA bundle buffer.
pub fn parse_root_store_from_pem(raw: &[u8], label: &str) -> Result<RootCertStore, String> {
    let certs = parse_certs_from_pem(raw, label)?;
    let mut store = RootCertStore::empty();
    let (added, _) = store.add_parsable_certificates(certs);
    if added == 0 {
        return Err(format!("no valid CA certificates found in '{label}'"));
    }
    Ok(store)
}

/// Builds a `RootCertStore` from a PEM CA bundle file.
pub fn load_root_store(ca_path: &Path) -> Result<RootCertStore, String> {
    let raw = fs::read(ca_path)
        .map_err(|e| format!("failed to open CA file '{}': {e}", ca_path.display()))?;
    parse_root_store_from_pem(&raw, &ca_path.display().to_string())
}

fn build_server_acceptor_from_pem(
    cfg: &TlsConfig,
    pem: &LoadedTlsPem,
    alpn_protocols: &[&[u8]],
) -> Result<Option<TlsAcceptor>, String> {
    if !cfg.is_configured() {
        return Ok(None);
    }
    let cert_bytes = pem
        .cert
        .as_deref()
        .ok_or_else(|| "TLS key-file specified without cert-file".to_string())?;
    let key_bytes = pem
        .key
        .as_deref()
        .ok_or_else(|| "TLS cert-file specified without key-file".to_string())?;

    install_crypto_provider();
    let provider = Arc::new(crypto_provider());
    let certs = parse_certs_from_pem(cert_bytes, "cert-file")?;
    let key = parse_private_key_from_pem(key_bytes, "key-file")?;

    let builder = RustlsServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("rustls protocol versions error: {e}"))?;

    let mut server_cfg = if cfg.client_cert_auth {
        let ca_bytes = pem
            .ca
            .as_deref()
            .ok_or_else(|| "client-cert-auth enabled without trusted-ca-file".to_string())?;
        let roots = Arc::new(parse_root_store_from_pem(ca_bytes, "trusted-ca-file")?);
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

/// Builds a `tokio_rustls::TlsAcceptor` for inbound server TLS / mTLS if configured.
pub fn build_server_acceptor(
    cfg: &TlsConfig,
    alpn_protocols: &[&[u8]],
) -> Result<Option<TlsAcceptor>, String> {
    if !cfg.is_configured() {
        return Ok(None);
    }
    let pem = load_tls_pem_once(cfg)?;
    build_server_acceptor_from_pem(cfg, &pem, alpn_protocols)
}

fn build_peer_client_connector_from_pem(
    cfg: &TlsConfig,
    pem: &LoadedTlsPem,
) -> Result<Option<TlsConnector>, String> {
    if !cfg.is_configured() {
        return Ok(None);
    }
    install_crypto_provider();
    let provider = Arc::new(crypto_provider());

    let ca_bytes = pem
        .ca
        .as_deref()
        .or(pem.cert.as_deref())
        .ok_or_else(|| "peer TLS requires trusted-ca-file or cert-file".to_string())?;
    let roots = parse_root_store_from_pem(ca_bytes, "peer-ca")?;

    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("rustls client protocol versions error: {e}"))?
        .with_root_certificates(roots);

    let mut client_cfg = match (pem.cert.as_deref(), pem.key.as_deref()) {
        (Some(cb), Some(kb)) => {
            let certs = parse_certs_from_pem(cb, "peer-cert-file")?;
            let key = parse_private_key_from_pem(kb, "peer-key-file")?;
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| format!("invalid peer client mTLS cert/key: {e}"))?
        }
        _ => builder.with_no_client_auth(),
    };

    client_cfg.alpn_protocols = vec![b"kvox-peer/1".to_vec()];
    Ok(Some(TlsConnector::from(Arc::new(client_cfg))))
}

/// Builds a `tokio_rustls::TlsConnector` for outbound Raft peer TLS / mTLS links.
pub fn build_peer_client_connector(cfg: &TlsConfig) -> Result<Option<TlsConnector>, String> {
    if !cfg.is_configured() {
        return Ok(None);
    }
    let pem = load_tls_pem_once(cfg)?;
    build_peer_client_connector_from_pem(cfg, &pem)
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

/// Converts a raw host string (IPv4, IPv6 with or without brackets, or DNS hostname) into a
/// `rustls` `ServerName`: IP literals use `ServerName::IpAddress` (IP SAN verification), while
/// DNS hostnames use `ServerName::DnsName` (enabling cert-manager DNS SAN mTLS in Kubernetes!).
pub fn server_name_for_host(host: &str) -> Result<ServerName<'static>, String> {
    let trimmed = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(trimmed.to_string())
        .map_err(|e| format!("invalid TLS server name '{host}': {e}"))
}

/// Extracted X.509 peer certificate identities (`Subject CN`, `SAN dNSName`, `SAN iPAddress`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CertIdentities {
    pub common_name: Option<String>,
    pub dns_names: Vec<String>,
    pub ip_addrs: Vec<IpAddr>,
}

/// Checks whether a certificate DNS SAN pattern (exact or RFC 6125 single-label wildcard
/// `*.example.com`) matches `host` (case-insensitive).
pub fn dns_name_matches(pattern: &str, host: &str) -> bool {
    let pat = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if pat.is_empty() || h.is_empty() {
        return false;
    }
    if pat == h {
        return true;
    }
    if let Some(suffix) = pat.strip_prefix("*.") {
        // RFC 6125: wildcard `*` matches exactly one non-empty left-most DNS label.
        if let Some(prefix) = h.strip_suffix(suffix) {
            if let Some(label) = prefix.strip_suffix('.') {
                return !label.is_empty() && !label.contains('.');
            }
        }
    }
    false
}

/// Pure-Rust, zero-unsafe ASN.1 DER extractor for an X.509 certificate's `Subject CommonName`
/// (OID `2.5.4.3`) and `SubjectAltName` extension (OID `2.5.29.17`: `dNSName` + `iPAddress`).
pub fn extract_cert_identities(der: &[u8]) -> CertIdentities {
    const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
    const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11];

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

    let mut out = CertIdentities::default();

    // 1. Outer Certificate SEQUENCE
    let Some((cert_tag, cert_body, _)) = read_tlv(der) else {
        return out;
    };
    if cert_tag != 0x30 {
        return out;
    }
    // 2. First element: TBSCertificate SEQUENCE
    let Some((tbs_tag, mut tbs, _)) = read_tlv(cert_body) else {
        return out;
    };
    if tbs_tag != 0x30 {
        return out;
    }

    // 3. Optional version [0] EXPLICIT (tag 0xA0)
    if tbs.first() == Some(&0xA0) {
        let Some((_, _, rest)) = read_tlv(tbs) else {
            return out;
        };
        tbs = rest;
    }
    // serialNumber (INTEGER 0x02)
    let Some((0x02, _, rest)) = read_tlv(tbs) else {
        return out;
    };
    // signature (AlgorithmIdentifier SEQUENCE 0x30)
    let Some((0x30, _, rest)) = read_tlv(rest) else {
        return out;
    };
    // issuer (Name SEQUENCE 0x30)
    let Some((0x30, _, rest)) = read_tlv(rest) else {
        return out;
    };
    // validity (Validity SEQUENCE 0x30)
    let Some((0x30, _, rest)) = read_tlv(rest) else {
        return out;
    };
    // subject (Name SEQUENCE 0x30)
    let Some((0x30, mut subject, mut after_subject)) = read_tlv(rest) else {
        return out;
    };

    // 4. Walk RelativeDistinguishedName (SET 0x31) -> AttributeTypeAndValue (SEQUENCE 0x30)
    while !subject.is_empty() {
        let Some((rdn_tag, mut rdn_body, next_subj)) = read_tlv(subject) else {
            break;
        };
        subject = next_subj;
        if rdn_tag != 0x31 {
            continue;
        }
        while !rdn_body.is_empty() {
            let Some((atv_tag, atv_body, next_rdn)) = read_tlv(rdn_body) else {
                break;
            };
            rdn_body = next_rdn;
            if atv_tag != 0x30 {
                continue;
            }
            let Some((oid_tag, oid_val, after_oid)) = read_tlv(atv_body) else {
                continue;
            };
            if oid_tag != 0x06 || oid_val != OID_COMMON_NAME {
                continue;
            }
            let Some((val_tag, val_bytes, _)) = read_tlv(after_oid) else {
                continue;
            };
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
                    out.common_name = Some(s);
                }
            }
        }
    }

    // 5. Skip subjectPublicKeyInfo (SEQUENCE 0x30) and scan optional [3] EXPLICIT extensions (0xA3).
    if let Some((0x30, _, rest)) = read_tlv(after_subject) {
        after_subject = rest;
    } else {
        return out;
    }
    while !after_subject.is_empty() {
        let Some((tag, body, rest)) = read_tlv(after_subject) else {
            break;
        };
        after_subject = rest;
        if tag != 0xA3 {
            continue;
        }
        let Some((0x30, mut exts, _)) = read_tlv(body) else {
            continue;
        };
        while !exts.is_empty() {
            let Some((ext_tag, ext_body, next_exts)) = read_tlv(exts) else {
                break;
            };
            exts = next_exts;
            if ext_tag != 0x30 {
                continue;
            }
            let Some((0x06, oid_val, mut ext_rest)) = read_tlv(ext_body) else {
                continue;
            };
            if oid_val != OID_SUBJECT_ALT_NAME {
                continue;
            }
            // Optional `critical BOOLEAN` (0x01)
            if ext_rest.first() == Some(&0x01) {
                let Some((_, _, after_crit)) = read_tlv(ext_rest) else {
                    continue;
                };
                ext_rest = after_crit;
            }
            // `extnValue OCTET STRING` (0x04) containing `GeneralNames SEQUENCE` (0x30)
            let Some((0x04, san_octet, _)) = read_tlv(ext_rest) else {
                continue;
            };
            let Some((0x30, mut gnames, _)) = read_tlv(san_octet) else {
                continue;
            };
            while !gnames.is_empty() {
                let Some((gn_tag, gn_val, next_gn)) = read_tlv(gnames) else {
                    break;
                };
                gnames = next_gn;
                match gn_tag {
                    // [2] dNSName (IA5String)
                    0x82 => {
                        if let Ok(s) = std::str::from_utf8(gn_val) {
                            if !s.is_empty() {
                                out.dns_names.push(s.to_string());
                            }
                        }
                    }
                    // [7] iPAddress (OCTET STRING: 4 bytes IPv4 or 16 bytes IPv6)
                    0x87 => {
                        if gn_val.len() == 4 {
                            let octets: [u8; 4] = [gn_val[0], gn_val[1], gn_val[2], gn_val[3]];
                            out.ip_addrs.push(IpAddr::V4(Ipv4Addr::from(octets)));
                        } else if gn_val.len() == 16 {
                            let mut octets = [0u8; 16];
                            octets.copy_from_slice(gn_val);
                            out.ip_addrs.push(IpAddr::V6(Ipv6Addr::from(octets)));
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    out
}

/// Pure-Rust, zero-unsafe ASN.1 DER extractor for the Subject `CommonName (CN)` (OID `2.5.4.3`)
/// of an X.509 certificate (`CertificateDer`).
///
/// Follows Go `crypto/x509.Certificate.Subject.CommonName` semantics (used by etcd
/// `--client-cert-auth` RBAC mapping): parses `Certificate -> TBSCertificate -> subject`
/// and returns the non-empty UTF-8 `CN` attribute string if present.
pub fn extract_cert_common_name(der: &[u8]) -> Option<String> {
    extract_cert_identities(der).common_name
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

struct LoadedTlsPem {
    cert: Option<Vec<u8>>,
    key: Option<Vec<u8>>,
    ca: Option<Vec<u8>>,
    fp: TlsFilesFingerprint,
}

fn read_and_stamp_optional_file(
    path: Option<&Path>,
) -> Result<(Option<Vec<u8>>, Option<FileStamp>), String> {
    let Some(p) = path else {
        return Ok((None, None));
    };
    let meta =
        fs::metadata(p).map_err(|e| format!("failed to stat TLS file '{}': {e}", p.display()))?;
    let raw = fs::read(p).map_err(|e| format!("failed to read TLS file '{}': {e}", p.display()))?;
    let digest = Sha256::digest(&raw);
    let mut sha256 = [0u8; 32];
    sha256.copy_from_slice(&digest);
    let stamp = FileStamp {
        mtime: meta.modified().ok(),
        len: raw.len() as u64,
        sha256,
    };
    Ok((Some(raw), Some(stamp)))
}

/// Reads all configured TLS PEM files ONCE into memory and computes their content digests from
/// those exact bytes, completely eliminating TOCTOU double-read races during cert-manager rotations.
fn load_tls_pem_once(cfg: &TlsConfig) -> Result<LoadedTlsPem, String> {
    let (cert, cert_s) = read_and_stamp_optional_file(cfg.cert_file.as_deref())?;
    let (key, key_s) = read_and_stamp_optional_file(cfg.key_file.as_deref())?;
    let (ca, ca_s) = read_and_stamp_optional_file(cfg.trusted_ca_file.as_deref())?;
    Ok(LoadedTlsPem {
        cert,
        key,
        ca,
        fp: TlsFilesFingerprint {
            cert: cert_s,
            key: key_s,
            ca: ca_s,
        },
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
        if !cfg.is_configured() {
            return Ok(None);
        }
        let pem = load_tls_pem_once(&cfg)?;
        let Some(acceptor) = build_server_acceptor_from_pem(&cfg, &pem, alpn_protocols)? else {
            return Ok(None);
        };
        Ok(Some(Arc::new(Self {
            label,
            cfg,
            alpn_protocols: alpn_protocols.iter().map(|p| p.to_vec()).collect(),
            current: RwLock::new(acceptor),
            fingerprint: Mutex::new(pem.fp),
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

    /// Reads on-disk TLS cert, private key, and CA bundle files ONCE (zero TOCTOU double-read);
    /// if any file changed, validates and atomically swaps the live `TlsAcceptor` using those exact
    /// in-memory PEM bytes. Partial/corrupt/mismatched files leave the previous valid `TlsAcceptor`
    /// intact and return `Err`.
    pub fn try_reload(&self, force: bool) -> Result<bool, String> {
        let pem = load_tls_pem_once(&self.cfg)?;
        {
            let prev = self.fingerprint.lock();
            if !force && *prev == pem.fp {
                return Ok(false);
            }
            if force
                && prev.cert.as_ref().map(|s| s.sha256) == pem.fp.cert.as_ref().map(|s| s.sha256)
                && prev.key.as_ref().map(|s| s.sha256) == pem.fp.key.as_ref().map(|s| s.sha256)
                && prev.ca.as_ref().map(|s| s.sha256) == pem.fp.ca.as_ref().map(|s| s.sha256)
            {
                return Ok(false);
            }
        }

        let alpn_refs: Vec<&[u8]> = self.alpn_protocols.iter().map(|v| v.as_slice()).collect();
        let Some(new_acceptor) = build_server_acceptor_from_pem(&self.cfg, &pem, &alpn_refs)?
        else {
            return Ok(false);
        };

        *self.current.write() = new_acceptor;
        *self.fingerprint.lock() = pem.fp;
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
        if !cfg.is_configured() {
            return Ok(None);
        }
        let pem = load_tls_pem_once(&cfg)?;
        let Some(connector) = build_peer_client_connector_from_pem(&cfg, &pem)? else {
            return Ok(None);
        };
        Ok(Some(Arc::new(Self {
            label,
            cfg,
            current: RwLock::new(connector),
            fingerprint: Mutex::new(pem.fp),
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
        let pem = load_tls_pem_once(&self.cfg)?;
        {
            let prev = self.fingerprint.lock();
            if !force && *prev == pem.fp {
                return Ok(false);
            }
            if force
                && prev.cert.as_ref().map(|s| s.sha256) == pem.fp.cert.as_ref().map(|s| s.sha256)
                && prev.key.as_ref().map(|s| s.sha256) == pem.fp.key.as_ref().map(|s| s.sha256)
                && prev.ca.as_ref().map(|s| s.sha256) == pem.fp.ca.as_ref().map(|s| s.sha256)
            {
                return Ok(false);
            }
        }

        let Some(new_connector) = build_peer_client_connector_from_pem(&self.cfg, &pem)? else {
            return Ok(false);
        };
        *self.current.write() = new_connector;
        *self.fingerprint.lock() = pem.fp;
        let gen = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        tracing::info!(
            target = self.label,
            generation = gen,
            "hot-reloaded outbound peer TLS certificate / CA bundle"
        );
        Ok(true)
    }
}

/// Zero-downtime hot-reloadable client PEM bundle for `tonic::transport::ClientTlsConfig`
/// (used by `kvox proxy` backend connections so rotated `--backend-ca`/`--backend-cert`/`--backend-key`
/// are validated atomically from a single disk read and applied without restarting the proxy).
#[derive(Clone)]
struct CachedTonicPem {
    ca_pem: Vec<u8>,
    identity_pem: Option<(Vec<u8>, Vec<u8>)>,
    cert_cn: Option<String>,
}

pub struct ReloadableBackendTls {
    label: &'static str,
    cfg: TlsConfig,
    current: RwLock<CachedTonicPem>,
    fingerprint: Mutex<TlsFilesFingerprint>,
    generation: AtomicU64,
}

impl ReloadableBackendTls {
    fn validate_pem(cfg: &TlsConfig, pem: &LoadedTlsPem) -> Result<CachedTonicPem, String> {
        install_crypto_provider();
        let ca_pem = pem
            .ca
            .as_ref()
            .or(pem.cert.as_ref())
            .ok_or_else(|| "backend TLS requires trusted-ca-file or cert-file".to_string())?
            .clone();
        // Validate CA parses cleanly before swapping.
        let _ = parse_root_store_from_pem(&ca_pem, "backend-ca")?;
        let (identity_pem, cert_cn) = match (pem.cert.as_ref(), pem.key.as_ref()) {
            (Some(c), Some(k)) => {
                let certs = parse_certs_from_pem(c, "backend-cert")?;
                let _ = parse_private_key_from_pem(k, "backend-key")?;
                let cn = certs
                    .first()
                    .and_then(|der| extract_cert_common_name(der.as_ref()));
                // Validate cert/key pair matches via rustls builder.
                let _ = build_peer_client_connector_from_pem(cfg, pem)?;
                (Some((c.clone(), k.clone())), cn)
            }
            _ => (None, None),
        };
        Ok(CachedTonicPem {
            ca_pem,
            identity_pem,
            cert_cn,
        })
    }

    pub fn new(label: &'static str, cfg: TlsConfig) -> Result<Option<Arc<Self>>, String> {
        if !cfg.is_configured() {
            return Ok(None);
        }
        let pem = load_tls_pem_once(&cfg)?;
        let validated = Self::validate_pem(&cfg, &pem)?;
        Ok(Some(Arc::new(Self {
            label,
            cfg,
            current: RwLock::new(validated),
            fingerprint: Mutex::new(pem.fp),
            generation: AtomicU64::new(1),
        })))
    }

    pub fn cert_cn(&self) -> Option<String> {
        self.current.read().cert_cn.clone()
    }

    #[inline]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn client_tls_config(&self, domain: &str) -> tonic::transport::ClientTlsConfig {
        let cur = self.current.read().clone();
        let mut tls = tonic::transport::ClientTlsConfig::new()
            .ca_certificate(tonic::transport::Certificate::from_pem(cur.ca_pem))
            .domain_name(domain.to_string());
        if let Some((cert_pem, key_pem)) = cur.identity_pem {
            tls = tls.identity(tonic::transport::Identity::from_pem(cert_pem, key_pem));
        }
        tls
    }

    pub fn try_reload(&self, force: bool) -> Result<bool, String> {
        let pem = load_tls_pem_once(&self.cfg)?;
        {
            let prev = self.fingerprint.lock();
            if !force && *prev == pem.fp {
                return Ok(false);
            }
            if force
                && prev.cert.as_ref().map(|s| s.sha256) == pem.fp.cert.as_ref().map(|s| s.sha256)
                && prev.key.as_ref().map(|s| s.sha256) == pem.fp.key.as_ref().map(|s| s.sha256)
                && prev.ca.as_ref().map(|s| s.sha256) == pem.fp.ca.as_ref().map(|s| s.sha256)
            {
                return Ok(false);
            }
        }
        let validated = Self::validate_pem(&self.cfg, &pem)?;
        *self.current.write() = validated;
        *self.fingerprint.lock() = pem.fp;
        let gen = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        tracing::info!(
            target = self.label,
            generation = gen,
            "hot-reloaded proxy backend TLS certificate / CA bundle"
        );
        Ok(true)
    }
}

/// Spawns a background TLS hot-reload watcher listening on both periodic mtime/digest checks
/// and Unix `SIGHUP`.
///
/// All filesystem reads & cryptographic parsing execute inside `tokio::task::spawn_blocking`
/// so the Tokio async reactor is NEVER blocked during certificate rotation checks!
#[allow(clippy::too_many_arguments)]
pub fn spawn_tls_hot_reloader(
    client_acceptor: Option<Arc<ReloadableTlsAcceptor>>,
    peer_acceptor: Option<Arc<ReloadableTlsAcceptor>>,
    peer_connector: Option<Arc<ReloadableTlsConnector>>,
    interval: Duration,
    on_client_reload: Option<Arc<dyn Fn() + Send + Sync>>,
    metrics: Option<Arc<ServerMetrics>>,
    shutdown: watch::Receiver<bool>,
) {
    spawn_tls_hot_reloader_with_backend(
        client_acceptor,
        peer_acceptor,
        peer_connector,
        None,
        interval,
        on_client_reload,
        None,
        metrics,
        shutdown,
    );
}

/// Extended TLS & Encryption-at-Rest hot-reloader supporting server client/peer TLS,
/// `kvox proxy` backend TLS (`ReloadableBackendTls`), and `--encryption-config` key rotation,
/// all executed off the async reactor via `spawn_blocking` on periodic tick + Unix `SIGHUP`.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub fn spawn_tls_hot_reloader_with_backend(
    client_acceptor: Option<Arc<ReloadableTlsAcceptor>>,
    peer_acceptor: Option<Arc<ReloadableTlsAcceptor>>,
    peer_connector: Option<Arc<ReloadableTlsConnector>>,
    backend_tls: Option<Arc<ReloadableBackendTls>>,
    interval: Duration,
    on_client_reload: Option<Arc<dyn Fn() + Send + Sync>>,
    on_backend_reload: Option<Arc<dyn Fn() + Send + Sync>>,
    metrics: Option<Arc<ServerMetrics>>,
    shutdown: watch::Receiver<bool>,
) {
    spawn_security_hot_reloader(
        client_acceptor,
        peer_acceptor,
        peer_connector,
        backend_tls,
        None,
        interval,
        on_client_reload,
        on_backend_reload,
        None,
        metrics,
        shutdown,
    );
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub fn spawn_security_hot_reloader(
    client_acceptor: Option<Arc<ReloadableTlsAcceptor>>,
    peer_acceptor: Option<Arc<ReloadableTlsAcceptor>>,
    peer_connector: Option<Arc<ReloadableTlsConnector>>,
    backend_tls: Option<Arc<ReloadableBackendTls>>,
    encryption: Option<Arc<EncryptionProvider>>,
    interval: Duration,
    on_client_reload: Option<Arc<dyn Fn() + Send + Sync>>,
    on_backend_reload: Option<Arc<dyn Fn() + Send + Sync>>,
    on_encryption_reload: Option<Arc<dyn Fn(Option<String>, Option<String>) + Send + Sync>>,
    metrics: Option<Arc<ServerMetrics>>,
    mut shutdown: watch::Receiver<bool>,
) {
    if client_acceptor.is_none()
        && peer_acceptor.is_none()
        && peer_connector.is_none()
        && backend_tls.is_none()
        && encryption.is_none()
    {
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

            let force = tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                    continue;
                }
                _ = tick_fut => false,
                _ = hup_fut => {
                    tracing::info!("received SIGHUP, checking TLS certificates & encryption config for hot reload");
                    true
                }
            };

            let ca = client_acceptor.clone();
            let pa = peer_acceptor.clone();
            let pc = peer_connector.clone();
            let bt = backend_tls.clone();
            let enc = encryption.clone();
            let on_c = on_client_reload.clone();
            let on_b = on_backend_reload.clone();
            let on_e = on_encryption_reload.clone();
            let m = metrics.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let mut reloaded_any = 0u64;
                if let Some(ref ca) = ca {
                    match ca.try_reload(force) {
                        Ok(true) => {
                            reloaded_any += 1;
                            if let Some(ref cb) = on_c {
                                cb();
                            }
                        }
                        Ok(false) => {}
                        Err(e) => {
                            tracing::warn!(error = %e, "client TLS hot-reload skipped (keeping active certs)");
                        }
                    }
                }
                if let Some(ref pa) = pa {
                    match pa.try_reload(force) {
                        Ok(true) => reloaded_any += 1,
                        Ok(false) => {}
                        Err(e) => {
                            tracing::warn!(error = %e, "peer inbound TLS hot-reload skipped (keeping active certs)");
                        }
                    }
                }
                if let Some(ref pc) = pc {
                    match pc.try_reload(force) {
                        Ok(true) => reloaded_any += 1,
                        Ok(false) => {}
                        Err(e) => {
                            tracing::warn!(error = %e, "peer outbound TLS hot-reload skipped (keeping active certs)");
                        }
                    }
                }
                if let Some(ref bt) = bt {
                    match bt.try_reload(force) {
                        Ok(true) => {
                            reloaded_any += 1;
                            if let Some(ref cb) = on_b {
                                cb();
                            }
                        }
                        Ok(false) => {}
                        Err(e) => {
                            tracing::warn!(error = %e, "proxy backend TLS hot-reload skipped (keeping active certs)");
                        }
                    }
                }
                if reloaded_any > 0 {
                    if let Some(ref m) = m {
                        m.tls_reloads_total
                            .fetch_add(reloaded_any, Ordering::Relaxed);
                    }
                }
                if let Some(ref enc) = enc {
                    match enc.try_reload(force) {
                        Ok(Some((old_kid, new_kid))) => {
                            tracing::info!(
                                old_key_id = ?old_kid,
                                new_key_id = ?new_kid,
                                "encryption-at-rest configuration hot-reloaded"
                            );
                            if let Some(ref m) = m {
                                m.encryption_enabled
                                    .store(u64::from(enc.is_encrypting()), Ordering::Relaxed);
                                if old_kid != new_kid {
                                    m.encryption_key_rotations_total
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            if let Some(ref cb) = on_e {
                                cb(old_kid, new_kid);
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            tracing::warn!(
                                error = %e,
                                "encryption-at-rest hot-reload skipped (keeping active keys)"
                            );
                        }
                    }
                }
            })
            .await;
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

        // Verify SAN extraction (DNS, wildcard DNS, IPv4, IPv6) + RFC 6125 matching
        let k3 = dir.path().join("peer.key");
        let c3 = dir.path().join("peer.crt");
        let ext = dir.path().join("peer_san.cnf");
        std::fs::write(
            &ext,
            "[req]\ndistinguished_name=dn\nx509_extensions=v3_req\n[dn]\n[v3_req]\nsubjectAltName=DNS:kvox-1.kvox.svc.cluster.local,DNS:*.kvox-headless.default.svc.cluster.local,IP:127.0.0.1,IP:::1\n",
        )
        .expect("write ext");
        run_ssl(&[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            &p(&k3),
            "-out",
            &p(&c3),
            "-days",
            "1",
            "-subj",
            "/CN=kvox-peer-1",
            "-extensions",
            "v3_req",
            "-config",
            &p(&ext),
        ]);
        let certs3 = load_certs(&c3).expect("load peer cert");
        let ids = extract_cert_identities(certs3[0].as_ref());
        assert_eq!(ids.common_name.as_deref(), Some("kvox-peer-1"));
        assert!(ids
            .dns_names
            .contains(&"kvox-1.kvox.svc.cluster.local".to_string()));
        assert!(ids
            .dns_names
            .contains(&"*.kvox-headless.default.svc.cluster.local".to_string()));
        assert!(ids.ip_addrs.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(ids.ip_addrs.contains(&IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(dns_name_matches(
            "*.kvox-headless.default.svc.cluster.local",
            "kvox-2.kvox-headless.default.svc.cluster.local"
        ));
        assert!(!dns_name_matches(
            "*.kvox-headless.default.svc.cluster.local",
            "a.b.kvox-headless.default.svc.cluster.local"
        ));
    }
}
