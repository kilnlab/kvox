# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.4.x` | Yes |
| `< 0.4.0` | No (please upgrade to `0.4.x`) |

## Reporting a Vulnerability

If you discover a security vulnerability in `retcd`, **please do not open a public GitHub issue**.

Instead, please report it privately via GitHub Security Advisories (**Security → Advisories → Report a vulnerability**) or email the maintainers with:

1. A clear description of the vulnerability and affected component(s).
2. Steps to reproduce or a minimal proof-of-concept.
3. Potential impact and any suggested remediation.

We aim to acknowledge reports within **48 hours** and provide an initial assessment and remediation timeline within **5 business days**.

## Security Architecture Overview

`retcd` implements defense-in-depth tailored for production distributed key-value deployments:

- **Memory Safety**: Workspace-wide `#![deny(unsafe_code)]`; zero OpenSSL or C TLS bindings.
- **Pure-Rust TLS / mTLS**: Client gRPC (`h2` + `http/1.1` ALPN), internal Raft peer transport, and follower-to-leader forwarding use `rustls` + `ring` with strict WebPKI CA verification (`--client-cert-auth`, `--peer-client-cert-auth`).
- **Zero-Downtime Certificate & CA Hot Reload**: Periodic mtime/SHA-256 verification and `SIGHUP` support atomic rotation of server certificates, private keys, and trusted CA bundles without restarting nodes; partial or mismatched rotation files are atomically rejected while preserving active credentials.
- **Auth & RBAC**: Optional Raft-replicated user/role RBAC (`AuthEnable`, prefix/range `READ`/`WRITE`/`READWRITE`) with standard `PBKDF2-HMAC-SHA256` password hashing (100,000 iterations via `ring`; plaintext passwords never enter WAL or snapshots) and cluster-wide `ring::hmac` HMAC-SHA256 signed Bearer tokens with hardware-backed constant-time verification (`ring::pbkdf2::verify` / `ring::hmac::verify`).
- **Storage Integrity**: Hardware CRC32C checksums on WAL records, ColdLog frames, and snapshots, plus SHA-256 digests on offline `RSDB` snapshots, with strict startup refusal upon silent disk bit-rot.

## Production Hardening Recommendations

- Always enable **both** client mTLS (`--client-cert-auth`) and peer mTLS (`--peer-client-cert-auth`) in multi-host deployments.
- Restrict `--metrics-addr` to loopback or a private management interface.
- Enable Auth/RBAC (`etcdctl auth enable`) for multi-tenant clusters and rotate TLS certificates regularly via `SIGHUP` or automated secret mounts.
- Keep `--wal-sync-mode=full` in production (`--wal-sync-mode=none` is strictly for non-durable testing).
