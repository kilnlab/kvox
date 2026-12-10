//! Pure-Rust TLS / mTLS configuration helpers powered by `rustls` + `ring` (zero OpenSSL).
//!
//! Supports:
//! - Server-side TLS and mutual TLS (mTLS) with strict WebPKI CA verification for both
//!   client gRPC (`h2` + `http/1.1` ALPN) and internal binary peer Raft transport.
//! - Client-side TLS / mTLS for outbound Raft peer links and follower-to-leader gRPC forwarding.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig as RustlsServerConfig};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::config::TlsConfig;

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

    client_cfg.alpn_protocols = vec![b"retcd-peer/1".to_vec()];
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
            "/CN=retcd-test-ca",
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
            "/CN=retcd-client",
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
        let acceptor = build_server_acceptor(&mtls_cfg, &[b"retcd-peer/1"])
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
            Some(b"retcd-peer/1".as_slice())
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
}
