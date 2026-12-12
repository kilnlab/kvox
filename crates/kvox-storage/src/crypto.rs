//! Pure-Rust AES-256-GCM Encryption-at-Rest (`ring::aead`, zero OpenSSL, zero `unsafe`)
//! with Kubernetes `EncryptionConfiguration`-compatible YAML, multi-KeyID hot key rotation,
//! `identity` plaintext migration/rollback, and zero-alloc in-place sealing for WAL, ColdLog,
//! V4 Snapshots, and `KSDB` v2 offline backups.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::SystemTime;

use parking_lot::{Mutex, RwLock};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::digest::{digest, SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use rustc_hash::FxHashMap;

use crate::error::{Result, StorageError};

pub const AEAD_NONCE_LEN: usize = 12;
pub const AEAD_TAG_LEN: usize = 16;
pub const AES_256_KEY_LEN: usize = 32;
pub const MAX_KEY_ID_LEN: usize = 64;

/// Maximum single chunk plaintext size for streaming encrypted snapshots / KSDB v2 (64 KiB).
pub const STREAM_CHUNK_MAX_PLAIN: usize = 64 * 1024;

/// One parsed AES-256-GCM key specification (raw key material is never printed in `Debug`).
#[derive(Clone, PartialEq, Eq)]
pub struct EncryptionKeySpec {
    pub name: String,
    pub secret: [u8; AES_256_KEY_LEN],
}

impl fmt::Debug for EncryptionKeySpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptionKeySpec")
            .field("name", &self.name)
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// Ordered provider entry matching Kubernetes `EncryptionConfiguration` semantics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncryptionProviderSpec {
    AesGcm { keys: Vec<EncryptionKeySpec> },
    Identity,
}

/// Validated Encryption-at-Rest configuration.
///
/// - `providers[0]` determines the active writer (`AesGcm::keys[0]` encrypts all new writes;
///   `Identity` writes plaintext for smooth migration or rollback).
/// - All `AesGcm` keys across all providers are accepted for decryption by KeyID.
/// - Plaintext on-disk records are accepted during reads/recovery iff `Identity` is present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptionConfig {
    pub providers: Vec<EncryptionProviderSpec>,
}

impl EncryptionConfig {
    /// Loads and strictly validates a YAML `EncryptionConfiguration` file from disk.
    pub fn load_file(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path).map_err(|e| {
            StorageError::Encryption(format!(
                "failed to read encryption config '{}': {e}",
                path.display()
            ))
        })?;
        Self::from_yaml_str(&raw)
    }

    /// Parses either standard Kubernetes `EncryptionConfiguration` YAML
    /// (`kind: EncryptionConfiguration`, `resources: [{ providers: [...] }]`)
    /// or concise shorthand (`providers: [...]`), failing closed on any unknown provider,
    /// invalid base64, non-32-byte key, empty/overlong KeyID, or duplicate KeyID.
    pub fn from_yaml_str(raw: &str) -> Result<Self> {
        let doc: serde_norway::Value = serde_norway::from_str(raw)
            .map_err(|e| StorageError::Encryption(format!("invalid encryption YAML: {e}")))?;
        let Some(root) = doc.as_mapping() else {
            return Err(StorageError::Encryption(
                "encryption config root must be a YAML mapping".into(),
            ));
        };

        let providers_val = if let Some(resources_v) =
            root.get(serde_norway::Value::String("resources".into()))
        {
            let Some(res_seq) = resources_v.as_sequence() else {
                return Err(StorageError::Encryption(
                    "encryption config 'resources' must be a YAML sequence".into(),
                ));
            };
            if res_seq.is_empty() {
                return Err(StorageError::Encryption(
                    "encryption config 'resources' list cannot be empty".into(),
                ));
            }
            if res_seq.len() > 1 {
                return Err(StorageError::Encryption(
                    "encryption config supports a single cluster-wide resource entry; combine providers under resources[0]".into(),
                ));
            }
            let Some(first_map) = res_seq[0].as_mapping() else {
                return Err(StorageError::Encryption(
                    "encryption config 'resources[0]' must be a mapping".into(),
                ));
            };
            first_map
                .get(serde_norway::Value::String("providers".into()))
                .ok_or_else(|| {
                    StorageError::Encryption(
                        "encryption config 'resources[0]' missing 'providers'".into(),
                    )
                })?
        } else if let Some(pv) = root.get(serde_norway::Value::String("providers".into())) {
            pv
        } else {
            return Err(StorageError::Encryption(
                "encryption config must specify 'resources[0].providers' or 'providers'".into(),
            ));
        };

        let Some(prov_seq) = providers_val.as_sequence() else {
            return Err(StorageError::Encryption(
                "encryption config 'providers' must be a YAML sequence".into(),
            ));
        };
        if prov_seq.is_empty() {
            return Err(StorageError::Encryption(
                "encryption config 'providers' list cannot be empty".into(),
            ));
        }

        let mut providers = Vec::with_capacity(prov_seq.len());
        let mut seen_names = rustc_hash::FxHashSet::default();

        for (pidx, item) in prov_seq.iter().enumerate() {
            let Some(pmap) = item.as_mapping() else {
                return Err(StorageError::Encryption(format!(
                    "providers[{pidx}] must be a YAML mapping"
                )));
            };
            if pmap.len() != 1 {
                return Err(StorageError::Encryption(format!(
                    "providers[{pidx}] must specify exactly one provider key ('aesgcm' or 'identity')"
                )));
            }
            let Some((k, v)) = pmap.iter().next() else {
                return Err(StorageError::Encryption(format!(
                    "providers[{pidx}] is empty"
                )));
            };
            let Some(pname) = k.as_str() else {
                return Err(StorageError::Encryption(format!(
                    "providers[{pidx}] provider name must be a string"
                )));
            };
            match pname {
                "identity" => {
                    if !(v.is_null() || v.as_mapping().is_some_and(|m| m.is_empty())) {
                        return Err(StorageError::Encryption(format!(
                            "providers[{pidx}].identity must be empty ({{}})"
                        )));
                    }
                    providers.push(EncryptionProviderSpec::Identity);
                }
                "aesgcm" => {
                    let Some(amap) = v.as_mapping() else {
                        return Err(StorageError::Encryption(format!(
                            "providers[{pidx}].aesgcm must be a mapping with 'keys'"
                        )));
                    };
                    let keys_val = amap
                        .get(serde_norway::Value::String("keys".into()))
                        .ok_or_else(|| {
                            StorageError::Encryption(format!(
                                "providers[{pidx}].aesgcm missing 'keys'"
                            ))
                        })?;
                    let Some(kseq) = keys_val.as_sequence() else {
                        return Err(StorageError::Encryption(format!(
                            "providers[{pidx}].aesgcm.keys must be a sequence"
                        )));
                    };
                    if kseq.is_empty() {
                        return Err(StorageError::Encryption(format!(
                            "providers[{pidx}].aesgcm.keys cannot be empty"
                        )));
                    }
                    let mut keys = Vec::with_capacity(kseq.len());
                    for (kidx, kv) in kseq.iter().enumerate() {
                        let Some(kmap) = kv.as_mapping() else {
                            return Err(StorageError::Encryption(format!(
                                "providers[{pidx}].aesgcm.keys[{kidx}] must be a mapping"
                            )));
                        };
                        let name = kmap
                            .get(serde_norway::Value::String("name".into()))
                            .and_then(|s| s.as_str())
                            .map(str::trim)
                            .unwrap_or("");
                        validate_key_id(name)?;
                        if !seen_names.insert(name.to_string()) {
                            return Err(StorageError::Encryption(format!(
                                "duplicate encryption key name '{name}'"
                            )));
                        }
                        let secret_b64 = kmap
                            .get(serde_norway::Value::String("secret".into()))
                            .and_then(|s| s.as_str())
                            .map(str::trim)
                            .ok_or_else(|| {
                                StorageError::Encryption(format!(
                                    "encryption key '{name}' missing base64 'secret'"
                                ))
                            })?;
                        let raw_secret = decode_base64(secret_b64).map_err(|reason| {
                            StorageError::Encryption(format!(
                                "encryption key '{name}' has invalid base64 secret: {reason}"
                            ))
                        })?;
                        if raw_secret.len() != AES_256_KEY_LEN {
                            return Err(StorageError::Encryption(format!(
                                "encryption key '{name}' must decode to exactly {AES_256_KEY_LEN} bytes (AES-256-GCM), got {} bytes",
                                raw_secret.len()
                            )));
                        }
                        let mut secret = [0u8; AES_256_KEY_LEN];
                        secret.copy_from_slice(&raw_secret);
                        keys.push(EncryptionKeySpec {
                            name: name.to_string(),
                            secret,
                        });
                    }
                    providers.push(EncryptionProviderSpec::AesGcm { keys });
                }
                other => {
                    return Err(StorageError::Encryption(format!(
                        "unsupported encryption provider '{other}' (supported: 'aesgcm', 'identity')"
                    )));
                }
            }
        }

        Ok(Self { providers })
    }

    /// Convenience helper for tests/DST: builds a config with AES-256-GCM keys (first is active)
    /// and optional `identity` fallback for plaintext reads.
    pub fn from_aesgcm_keys(keys: Vec<EncryptionKeySpec>, allow_identity: bool) -> Result<Self> {
        if keys.is_empty() && !allow_identity {
            return Err(StorageError::Encryption(
                "at least one key or identity provider is required".into(),
            ));
        }
        let mut providers = Vec::new();
        if !keys.is_empty() {
            let mut seen = rustc_hash::FxHashSet::default();
            for k in &keys {
                validate_key_id(&k.name)?;
                if !seen.insert(k.name.clone()) {
                    return Err(StorageError::Encryption(format!(
                        "duplicate encryption key name '{}'",
                        k.name
                    )));
                }
            }
            providers.push(EncryptionProviderSpec::AesGcm { keys });
        }
        if allow_identity {
            providers.push(EncryptionProviderSpec::Identity);
        }
        Ok(Self { providers })
    }
}

fn validate_key_id(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_KEY_ID_LEN {
        return Err(StorageError::Encryption(format!(
            "encryption key name length must be 1..={MAX_KEY_ID_LEN} bytes, got {}",
            name.len()
        )));
    }
    if name.bytes().any(|b| b == 0 || b.is_ascii_control()) {
        return Err(StorageError::Encryption(
            "encryption key name cannot contain NUL or control characters".into(),
        ));
    }
    Ok(())
}

struct ActiveKey {
    id: String,
    key: LessSafeKey,
    nonce_base_hi: u32,
    nonce_base_lo: u64,
    nonce_counter: AtomicU64,
}

impl ActiveKey {
    fn new(
        id: String,
        secret: &[u8; AES_256_KEY_LEN],
        deterministic_seed: Option<u64>,
    ) -> Result<Self> {
        let unbound = UnboundKey::new(&AES_256_GCM, secret).map_err(|_| {
            StorageError::Encryption(format!("failed to initialize AES-256-GCM key '{id}'"))
        })?;
        let key = LessSafeKey::new(unbound);
        let mut seed_bytes = [0u8; AEAD_NONCE_LEN];
        if let Some(seed) = deterministic_seed {
            // Deterministic 96-bit base strictly for reproducible `kvox-sim` DST runs.
            let mut h = seed ^ 0x9E37_79B9_7F4A_7C15;
            for b in id.as_bytes() {
                h = h.wrapping_mul(0x1000_0000_01b3) ^ u64::from(*b);
            }
            seed_bytes[0..8].copy_from_slice(&h.to_le_bytes());
            seed_bytes[8..12].copy_from_slice(&((h >> 32) as u32 ^ 0xA5A5_5A5A).to_le_bytes());
        } else {
            let rng = SystemRandom::new();
            rng.fill(&mut seed_bytes).map_err(|_| {
                StorageError::Encryption("CSPRNG failed while seeding AES-GCM nonce base".into())
            })?;
        }
        let nonce_base_hi =
            u32::from_le_bytes([seed_bytes[0], seed_bytes[1], seed_bytes[2], seed_bytes[3]]);
        let nonce_base_lo = u64::from_le_bytes([
            seed_bytes[4],
            seed_bytes[5],
            seed_bytes[6],
            seed_bytes[7],
            seed_bytes[8],
            seed_bytes[9],
            seed_bytes[10],
            seed_bytes[11],
        ]);
        Ok(Self {
            id,
            key,
            nonce_base_hi,
            nonce_base_lo,
            nonce_counter: AtomicU64::new(0),
        })
    }

    #[inline]
    fn next_nonce(&self) -> [u8; AEAD_NONCE_LEN] {
        let seq = self.nonce_counter.fetch_add(1, Ordering::Relaxed);
        let (lo, carry) = self.nonce_base_lo.overflowing_add(seq);
        let hi = self.nonce_base_hi.wrapping_add(u32::from(carry));
        let mut out = [0u8; AEAD_NONCE_LEN];
        out[0..4].copy_from_slice(&hi.to_le_bytes());
        out[4..12].copy_from_slice(&lo.to_le_bytes());
        out
    }
}

struct KeyRing {
    /// Active writer key (`None` when `providers[0]` is `identity: {}`).
    active: Option<ActiveKey>,
    /// All known decryption keys indexed by KeyID.
    decrypt_keys: FxHashMap<String, LessSafeKey>,
    /// Whether plaintext records are permitted on read/recovery (`identity: {}` configured).
    allow_plaintext: bool,
}

impl KeyRing {
    fn from_config(cfg: &EncryptionConfig, deterministic_seed: Option<u64>) -> Result<Self> {
        let mut active: Option<ActiveKey> = None;
        let mut decrypt_keys = FxHashMap::default();
        let mut allow_plaintext = false;

        for (pidx, prov) in cfg.providers.iter().enumerate() {
            match prov {
                EncryptionProviderSpec::Identity => {
                    allow_plaintext = true;
                }
                EncryptionProviderSpec::AesGcm { keys } => {
                    for (kidx, spec) in keys.iter().enumerate() {
                        if pidx == 0 && kidx == 0 {
                            active = Some(ActiveKey::new(
                                spec.name.clone(),
                                &spec.secret,
                                deterministic_seed,
                            )?);
                        }
                        let unbound =
                            UnboundKey::new(&AES_256_GCM, &spec.secret).map_err(|_| {
                                StorageError::Encryption(format!(
                                    "failed to initialize AES-256-GCM decrypt key '{}'",
                                    spec.name
                                ))
                            })?;
                        decrypt_keys.insert(spec.name.clone(), LessSafeKey::new(unbound));
                    }
                }
            }
        }

        Ok(Self {
            active,
            decrypt_keys,
            allow_plaintext,
        })
    }
}

#[derive(Clone, PartialEq, Eq)]
struct FileFingerprint {
    mtime: Option<SystemTime>,
    len: u64,
    sha256: [u8; 32],
}

fn read_file_with_fingerprint(path: &Path) -> Result<(String, FileFingerprint)> {
    let raw_bytes = fs::read(path).map_err(|e| {
        StorageError::Encryption(format!(
            "failed to read encryption config '{}': {e}",
            path.display()
        ))
    })?;
    let meta = fs::metadata(path).ok();
    let mtime = meta.as_ref().and_then(|m| m.modified().ok());
    let len = raw_bytes.len() as u64;
    let d = digest(&SHA256, &raw_bytes);
    let mut sha256 = [0u8; 32];
    sha256.copy_from_slice(d.as_ref());
    let text = String::from_utf8(raw_bytes).map_err(|e| {
        StorageError::Encryption(format!(
            "encryption config '{}' is not valid UTF-8: {e}",
            path.display()
        ))
    })?;
    Ok((text, FileFingerprint { mtime, len, sha256 }))
}

/// Thread-safe, hot-reloadable AES-256-GCM Encryption-at-Rest provider shared across
/// WAL, ColdLog, SnapshotStore, and offline `KSDB` backup exporters.
pub struct EncryptionProvider {
    ring: RwLock<Arc<KeyRing>>,
    config_path: Option<PathBuf>,
    fingerprint: Mutex<Option<FileFingerprint>>,
    deterministic_seed: Option<u64>,
}

impl fmt::Debug for EncryptionProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let g = self.ring.read();
        f.debug_struct("EncryptionProvider")
            .field("active_key_id", &g.active.as_ref().map(|k| k.id.as_str()))
            .field("known_key_count", &g.decrypt_keys.len())
            .field("allow_plaintext", &g.allow_plaintext)
            .field("config_path", &self.config_path)
            .finish()
    }
}

impl EncryptionProvider {
    /// Creates an in-memory provider from a validated [`EncryptionConfig`].
    pub fn from_config(cfg: &EncryptionConfig) -> Result<Arc<Self>> {
        let ring = KeyRing::from_config(cfg, None)?;
        Ok(Arc::new(Self {
            ring: RwLock::new(Arc::new(ring)),
            config_path: None,
            fingerprint: Mutex::new(None),
            deterministic_seed: None,
        }))
    }

    /// Creates a deterministic provider strictly for reproducible `kvox-sim` DST runs.
    pub fn from_config_deterministic(cfg: &EncryptionConfig, seed: u64) -> Result<Arc<Self>> {
        let ring = KeyRing::from_config(cfg, Some(seed))?;
        Ok(Arc::new(Self {
            ring: RwLock::new(Arc::new(ring)),
            config_path: None,
            fingerprint: Mutex::new(None),
            deterministic_seed: Some(seed),
        }))
    }

    /// Loads an [`EncryptionProvider`] from a YAML file on disk, tracking its mtime/SHA-256
    /// for zero-downtime hot reload via `SIGHUP` or periodic watcher.
    pub fn from_file(path: impl Into<PathBuf>) -> Result<Arc<Self>> {
        let path = path.into();
        let (raw, fp) = read_file_with_fingerprint(&path)?;
        let cfg = EncryptionConfig::from_yaml_str(&raw)?;
        let ring = KeyRing::from_config(&cfg, None)?;
        Ok(Arc::new(Self {
            ring: RwLock::new(Arc::new(ring)),
            config_path: Some(path),
            fingerprint: Mutex::new(Some(fp)),
            deterministic_seed: None,
        }))
    }

    /// Atomically replaces the active keyring in memory (used by DST & unit tests).
    /// Returns `(old_active_key_id, new_active_key_id)`.
    pub fn update_config(
        &self,
        cfg: &EncryptionConfig,
    ) -> Result<(Option<String>, Option<String>)> {
        let new_ring = Arc::new(KeyRing::from_config(cfg, self.deterministic_seed)?);
        let new_id = new_ring.active.as_ref().map(|k| k.id.clone());
        let old_id = {
            let mut g = self.ring.write();
            let old = g.active.as_ref().map(|k| k.id.clone());
            *g = new_ring;
            old
        };
        Ok((old_id, new_id))
    }

    /// Checks whether the backing YAML config file changed (or `force == true` on `SIGHUP`)
    /// and atomically hot-reloads the keyring if valid.
    ///
    /// Returns `Ok(Some((old_active_key_id, new_active_key_id)))` when a new config was loaded,
    /// `Ok(None)` when unchanged, and `Err(...)` if the edited file is invalid (keeping the
    /// currently active keyring untouched and uninterrupted).
    pub fn try_reload(&self, force: bool) -> Result<Option<(Option<String>, Option<String>)>> {
        let Some(ref path) = self.config_path else {
            return Ok(None);
        };
        if !force {
            if let Ok(meta) = fs::metadata(path) {
                let mtime = meta.modified().ok();
                let len = meta.len();
                let fp_guard = self.fingerprint.lock();
                if let Some(ref prev) = *fp_guard {
                    if prev.mtime == mtime && prev.len == len {
                        return Ok(None);
                    }
                }
            }
        }
        let (raw, new_fp) = read_file_with_fingerprint(path)?;
        {
            let fp_guard = self.fingerprint.lock();
            if let Some(ref prev) = *fp_guard {
                if prev.sha256 == new_fp.sha256 {
                    return Ok(None);
                }
            }
        }
        let cfg = EncryptionConfig::from_yaml_str(&raw)?;
        let new_ring = Arc::new(KeyRing::from_config(&cfg, self.deterministic_seed)?);
        let new_id = new_ring.active.as_ref().map(|k| k.id.clone());
        let old_id = {
            let mut g = self.ring.write();
            let old = g.active.as_ref().map(|k| k.id.clone());
            *g = new_ring;
            old
        };
        *self.fingerprint.lock() = Some(new_fp);
        Ok(Some((old_id, new_id)))
    }

    pub fn config_path(&self) -> Option<&Path> {
        self.config_path.as_deref()
    }

    /// Active KeyID for new writes (`None` when `providers[0]` is `identity: {}`).
    #[inline]
    pub fn active_key_id(&self) -> Option<String> {
        self.ring.read().active.as_ref().map(|k| k.id.clone())
    }

    /// Returns `true` when `providers[0]` is an active AES-256-GCM key.
    #[inline]
    pub fn is_encrypting(&self) -> bool {
        self.ring.read().active.is_some()
    }

    /// Returns `true` when `identity: {}` is present in `providers`, permitting plaintext reads.
    #[inline]
    pub fn allows_plaintext(&self) -> bool {
        self.ring.read().allow_plaintext
    }

    /// Returns all known KeyIDs (active + historical) currently loaded.
    pub fn known_key_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.ring.read().decrypt_keys.keys().cloned().collect();
        ids.sort();
        ids
    }

    /// Seals a plaintext slice already written at `&mut dst[plain_start..]` IN-PLACE into an
    /// AEAD envelope inside `dst` (zero extra heap allocations when `dst` has capacity).
    ///
    /// Caller workflow (for zero-alloc WAL/ColdLog):
    /// 1. Check `if let Some(prep) = provider.prepare_envelope_prefix(dst)` -> writes
    ///    `[key_id_len, key_id, nonce(12)]` into `dst` and returns `EnvelopeSealGuard`.
    /// 2. Write plaintext directly into `dst`.
    /// 3. Call `prep.finish_in_place(aad_domain, aad_ctx, dst)` -> encrypts plaintext in-place
    ///    and appends 16-byte GCM tag!
    pub fn seal_envelope_into(
        &self,
        aad_domain: &[u8],
        aad_ctx: &[u8],
        plaintext: &[u8],
        dst: &mut Vec<u8>,
    ) -> Result<Option<String>> {
        let ring = Arc::clone(&self.ring.read());
        let Some(ref active) = ring.active else {
            return Ok(None);
        };
        let key_id_bytes = active.id.as_bytes();
        let nonce_bytes = active.next_nonce();
        let overhead = 1 + key_id_bytes.len() + AEAD_NONCE_LEN + AEAD_TAG_LEN;
        dst.reserve(overhead + plaintext.len());
        dst.push(key_id_bytes.len() as u8);
        dst.extend_from_slice(key_id_bytes);
        dst.extend_from_slice(&nonce_bytes);
        let ct_start = dst.len();
        dst.extend_from_slice(plaintext);

        let aad = build_aad(aad_domain, aad_ctx, key_id_bytes);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let tag = active
            .key
            .seal_in_place_separate_tag(nonce, Aad::from(&aad), &mut dst[ct_start..])
            .map_err(|_| StorageError::Encryption("AES-256-GCM seal failed".into()))?;
        dst.extend_from_slice(tag.as_ref());
        Ok(Some(active.id.clone()))
    }

    /// Prepares an in-place AEAD envelope header in `dst` so the caller can serialize directly
    /// into `dst` and finalize with [`InPlaceEnvelope::finish`] (zero intermediate buffer copy!).
    pub fn begin_in_place_envelope(&self, dst: &mut Vec<u8>) -> Option<InPlaceEnvelope> {
        let ring = Arc::clone(&self.ring.read());
        let active = ring.active.as_ref()?;
        let key_id_bytes = active.id.as_bytes();
        let nonce_bytes = active.next_nonce();
        dst.reserve(1 + key_id_bytes.len() + AEAD_NONCE_LEN + AEAD_TAG_LEN);
        dst.push(key_id_bytes.len() as u8);
        dst.extend_from_slice(key_id_bytes);
        dst.extend_from_slice(&nonce_bytes);
        let plain_start = dst.len();
        Some(InPlaceEnvelope {
            ring,
            nonce_bytes,
            plain_start,
        })
    }

    /// Verifies and decrypts an AEAD envelope produced by [`seal_envelope_into`] or
    /// [`begin_in_place_envelope`]. Fails closed on truncated envelope, unknown KeyID, or
    /// any single-bit ciphertext/tag/AAD tamper.
    pub fn open_envelope(
        &self,
        aad_domain: &[u8],
        aad_ctx: &[u8],
        envelope: &[u8],
    ) -> Result<(String, Vec<u8>)> {
        let (key_id, nonce_bytes, ct_and_tag) = parse_envelope_parts(envelope)?;
        let ring = Arc::clone(&self.ring.read());
        let Some(key) = ring.decrypt_keys.get(key_id) else {
            return Err(StorageError::Encryption(format!(
                "missing decryption key for key_id '{key_id}' (loaded keys: {:?})",
                ring.decrypt_keys.keys().collect::<Vec<_>>()
            )));
        };
        let aad = build_aad(aad_domain, aad_ctx, key_id.as_bytes());
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let mut buf = ct_and_tag.to_vec();
        let plain = key
            .open_in_place(nonce, Aad::from(&aad), &mut buf)
            .map_err(|_| {
                StorageError::Encryption(format!(
                    "AEAD authentication failed for key_id '{key_id}' (wrong key or ciphertext tampered)"
                ))
            })?;
        let plain_len = plain.len();
        buf.truncate(plain_len);
        Ok((key_id.to_string(), buf))
    }

    /// Starts a streaming chunked AES-256-GCM encryptor (for V4 snapshots & KSDB v2 backups).
    /// Returns `None` if `providers[0]` is `identity: {}`.
    pub fn new_chunk_encryptor(&self, aad_domain: &[u8], aad_ctx: &[u8]) -> Option<ChunkEncryptor> {
        let ring = Arc::clone(&self.ring.read());
        let active = ring.active.as_ref()?;
        let base_nonce = active.next_nonce();
        let key_id = active.id.clone();
        let aad_prefix = build_aad(aad_domain, aad_ctx, key_id.as_bytes());
        Some(ChunkEncryptor {
            ring,
            key_id,
            base_nonce,
            aad_prefix,
            chunk_seq: 0,
        })
    }

    /// Starts a streaming chunked AES-256-GCM decryptor bound to `key_id` and `base_nonce`.
    pub fn new_chunk_decryptor(
        &self,
        aad_domain: &[u8],
        aad_ctx: &[u8],
        key_id: &str,
        base_nonce: [u8; AEAD_NONCE_LEN],
    ) -> Result<ChunkDecryptor> {
        let ring = Arc::clone(&self.ring.read());
        if !ring.decrypt_keys.contains_key(key_id) {
            return Err(StorageError::Encryption(format!(
                "missing decryption key for key_id '{key_id}' (loaded keys: {:?})",
                ring.decrypt_keys.keys().collect::<Vec<_>>()
            )));
        }
        let aad_prefix = build_aad(aad_domain, aad_ctx, key_id.as_bytes());
        Ok(ChunkDecryptor {
            ring,
            key_id: key_id.to_string(),
            base_nonce,
            aad_prefix,
            chunk_seq: 0,
        })
    }
}

/// Handle returned by [`EncryptionProvider::begin_in_place_envelope`] to seal bytes written
/// directly into `dst` without an extra allocation.
pub struct InPlaceEnvelope {
    ring: Arc<KeyRing>,
    nonce_bytes: [u8; AEAD_NONCE_LEN],
    plain_start: usize,
}

impl InPlaceEnvelope {
    pub fn finish(self, aad_domain: &[u8], aad_ctx: &[u8], dst: &mut Vec<u8>) -> Result<()> {
        let Some(ref active) = self.ring.active else {
            return Err(StorageError::Encryption(
                "internal error: active key missing during in-place seal".into(),
            ));
        };
        let aad = build_aad(aad_domain, aad_ctx, active.id.as_bytes());
        let nonce = Nonce::assume_unique_for_key(self.nonce_bytes);
        let tag = active
            .key
            .seal_in_place_separate_tag(nonce, Aad::from(&aad), &mut dst[self.plain_start..])
            .map_err(|_| StorageError::Encryption("AES-256-GCM in-place seal failed".into()))?;
        dst.extend_from_slice(tag.as_ref());
        Ok(())
    }
}

/// Streaming chunked AES-256-GCM encryptor (O(64 KiB) RAM, binds chunk index + final flag in AAD).
pub struct ChunkEncryptor {
    ring: Arc<KeyRing>,
    key_id: String,
    base_nonce: [u8; AEAD_NONCE_LEN],
    aad_prefix: Vec<u8>,
    chunk_seq: u64,
}

impl ChunkEncryptor {
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn base_nonce(&self) -> [u8; AEAD_NONCE_LEN] {
        self.base_nonce
    }

    pub fn chunk_count(&self) -> u64 {
        self.chunk_seq
    }

    /// Encrypts one plaintext chunk into `out` (appends `ciphertext || tag(16)`), returning
    /// the number of bytes appended (`plaintext.len() + 16`).
    pub fn encrypt_chunk(
        &mut self,
        plaintext: &[u8],
        is_final: bool,
        out: &mut Vec<u8>,
    ) -> Result<usize> {
        let Some(ref active) = self.ring.active else {
            return Err(StorageError::Encryption(
                "active key missing in ChunkEncryptor".into(),
            ));
        };
        let seq = self.chunk_seq;
        self.chunk_seq = self.chunk_seq.saturating_add(1);
        let nonce_bytes = derive_chunk_nonce(&self.base_nonce, seq);
        let aad = build_chunk_aad(&self.aad_prefix, seq, is_final);
        let start = out.len();
        out.reserve(plaintext.len() + AEAD_TAG_LEN);
        out.extend_from_slice(plaintext);
        let tag = active
            .key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(&aad),
                &mut out[start..],
            )
            .map_err(|_| StorageError::Encryption("AES-256-GCM chunk seal failed".into()))?;
        out.extend_from_slice(tag.as_ref());
        Ok(plaintext.len() + AEAD_TAG_LEN)
    }
}

/// Streaming chunked AES-256-GCM decryptor (O(64 KiB) RAM).
pub struct ChunkDecryptor {
    ring: Arc<KeyRing>,
    key_id: String,
    base_nonce: [u8; AEAD_NONCE_LEN],
    aad_prefix: Vec<u8>,
    chunk_seq: u64,
}

impl ChunkDecryptor {
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Decrypts and authenticates the next chunk (`ciphertext || tag(16)`) in-place inside `buf`,
    /// truncating `buf` to the plaintext length.
    pub fn decrypt_chunk_in_place(&mut self, buf: &mut Vec<u8>, is_final: bool) -> Result<()> {
        if buf.len() < AEAD_TAG_LEN {
            return Err(StorageError::Encryption(
                "encrypted snapshot chunk shorter than 16-byte AEAD tag".into(),
            ));
        }
        let Some(key) = self.ring.decrypt_keys.get(&self.key_id) else {
            return Err(StorageError::Encryption(format!(
                "missing decryption key for key_id '{}'",
                self.key_id
            )));
        };
        let seq = self.chunk_seq;
        self.chunk_seq = self.chunk_seq.saturating_add(1);
        let nonce_bytes = derive_chunk_nonce(&self.base_nonce, seq);
        let aad = build_chunk_aad(&self.aad_prefix, seq, is_final);
        let plain = key
            .open_in_place(Nonce::assume_unique_for_key(nonce_bytes), Aad::from(&aad), buf)
            .map_err(|_| {
                StorageError::Encryption(format!(
                    "AEAD chunk authentication failed at chunk {seq} for key_id '{}' (wrong key or tampered ciphertext)",
                    self.key_id
                ))
            })?;
        let plain_len = plain.len();
        buf.truncate(plain_len);
        Ok(())
    }
}

/// Inspects an AEAD envelope header to extract its `key_id` WITHOUT decrypting (used by
/// `kvoxutl inspect` and fail-closed diagnostics when `--encryption-config` is missing).
pub fn peek_envelope_key_id(envelope: &[u8]) -> Result<&str> {
    let (key_id, _, _) = parse_envelope_parts(envelope)?;
    Ok(key_id)
}

fn parse_envelope_parts(envelope: &[u8]) -> Result<(&str, [u8; AEAD_NONCE_LEN], &[u8])> {
    if envelope.is_empty() {
        return Err(StorageError::Encryption("empty encrypted envelope".into()));
    }
    let klen = envelope[0] as usize;
    if klen == 0 || klen > MAX_KEY_ID_LEN {
        return Err(StorageError::Encryption(format!(
            "invalid key_id length {klen} in encrypted envelope"
        )));
    }
    let min_len = 1 + klen + AEAD_NONCE_LEN + AEAD_TAG_LEN;
    if envelope.len() < min_len {
        return Err(StorageError::Encryption(format!(
            "truncated encrypted envelope ({} < {min_len} bytes)",
            envelope.len()
        )));
    }
    let key_id = std::str::from_utf8(&envelope[1..1 + klen])
        .map_err(|_| StorageError::Encryption("non-UTF-8 key_id in encrypted envelope".into()))?;
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    nonce.copy_from_slice(&envelope[1 + klen..1 + klen + AEAD_NONCE_LEN]);
    let ct_and_tag = &envelope[1 + klen + AEAD_NONCE_LEN..];
    Ok((key_id, nonce, ct_and_tag))
}

#[inline]
fn build_aad(domain: &[u8], ctx: &[u8], key_id: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(domain.len() + ctx.len() + key_id.len() + 2);
    aad.extend_from_slice(domain);
    aad.push(0);
    aad.extend_from_slice(ctx);
    aad.push(0);
    aad.extend_from_slice(key_id);
    aad
}

#[inline]
fn build_chunk_aad(prefix: &[u8], chunk_seq: u64, is_final: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(prefix.len() + 9);
    aad.extend_from_slice(prefix);
    aad.extend_from_slice(&chunk_seq.to_le_bytes());
    aad.push(u8::from(is_final));
    aad
}

#[inline]
pub fn derive_chunk_nonce(base: &[u8; AEAD_NONCE_LEN], chunk_seq: u64) -> [u8; AEAD_NONCE_LEN] {
    let mut out = *base;
    let lo = u64::from_le_bytes([
        out[4], out[5], out[6], out[7], out[8], out[9], out[10], out[11],
    ]);
    let hi = u32::from_le_bytes([out[0], out[1], out[2], out[3]]);
    let (new_lo, carry) = lo.overflowing_add(chunk_seq);
    let new_hi = hi.wrapping_add(u32::from(carry));
    out[0..4].copy_from_slice(&new_hi.to_le_bytes());
    out[4..12].copy_from_slice(&new_lo.to_le_bytes());
    out
}

/// Strict pure-Rust RFC 4648 standard Base64 decoder (zero `unsafe`, zero extra crate deps).
pub fn decode_base64(input: &str) -> std::result::Result<Vec<u8>, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("empty base64 string".into());
    }
    if s.len() % 4 != 0 {
        return Err(format!("base64 length {} is not a multiple of 4", s.len()));
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let val_of = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };

    let chunks = bytes.chunks_exact(4);
    let total_chunks = chunks.len();
    for (idx, chunk) in chunks.enumerate() {
        let is_last = idx + 1 == total_chunks;
        let pad = if chunk[2] == b'=' && chunk[3] == b'=' {
            2
        } else if chunk[3] == b'=' {
            1
        } else {
            0
        };
        if pad > 0 && !is_last {
            return Err("unexpected '=' padding before final quantum".into());
        }
        let a = val_of(chunk[0]).ok_or_else(|| "invalid base64 character".to_string())?;
        let b = val_of(chunk[1]).ok_or_else(|| "invalid base64 character".to_string())?;
        match pad {
            0 => {
                let c = val_of(chunk[2]).ok_or_else(|| "invalid base64 character".to_string())?;
                let d = val_of(chunk[3]).ok_or_else(|| "invalid base64 character".to_string())?;
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
                out.push((c << 6) | d);
            }
            1 => {
                let c = val_of(chunk[2]).ok_or_else(|| "invalid base64 character".to_string())?;
                if (c & 0x03) != 0 {
                    return Err("non-canonical trailing base64 bits".into());
                }
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
            }
            2 => {
                if (b & 0x0F) != 0 {
                    return Err("non-canonical trailing base64 bits".into());
                }
                out.push((a << 2) | (b >> 4));
            }
            _ => unreachable!(),
        }
    }
    Ok(out)
}

/// Pure-Rust RFC 4648 standard Base64 encoder (used by tests & helper utilities).
pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_yaml(active: &str, old: Option<&str>, identity: bool) -> String {
        let k1 = encode_base64(&[0x11u8; 32]);
        let k2 = encode_base64(&[0x22u8; 32]);
        let mut keys_yaml = format!(
            "          - name: {active}\n            secret: {}\n",
            if active == "key-v2" { k2 } else { k1.clone() }
        );
        if let Some(o) = old {
            keys_yaml.push_str(&format!(
                "          - name: {o}\n            secret: {k1}\n"
            ));
        }
        let id_block = if identity {
            "      - identity: {}\n"
        } else {
            ""
        };
        format!(
            concat!(
                "apiVersion: apiserver.config.k8s.io/v1\n",
                "kind: EncryptionConfiguration\n",
                "resources:\n",
                "  - resources: [\"*\"]\n",
                "    providers:\n",
                "      - aesgcm:\n",
                "          keys:\n",
                "{}{}",
            ),
            keys_yaml, id_block
        )
    }

    #[test]
    fn test_k8s_encryption_config_parsing_and_redaction() {
        let yaml = sample_yaml("key-v2", Some("key-v1"), true);
        let cfg = EncryptionConfig::from_yaml_str(&yaml).expect("parse k8s yaml");
        assert_eq!(cfg.providers.len(), 2);
        // Debug output MUST NEVER contain raw key secret bytes or base64!
        let dbg = format!("{cfg:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("ERERERER"));

        let prov = EncryptionProvider::from_config(&cfg).expect("provider");
        assert_eq!(prov.active_key_id().as_deref(), Some("key-v2"));
        assert!(prov.allows_plaintext());
        assert!(prov.is_encrypting());

        // Reject non-32-byte key fail-closed.
        let bad_len = format!(
            "providers:\n- aesgcm:\n    keys:\n    - name: short\n      secret: {}\n",
            encode_base64(&[1u8; 16])
        );
        assert!(EncryptionConfig::from_yaml_str(&bad_len).is_err());

        // Reject duplicate key names fail-closed.
        let dup = format!(
            "providers:\n- aesgcm:\n    keys:\n    - name: k1\n      secret: {}\n    - name: k1\n      secret: {}\n",
            encode_base64(&[1u8; 32]),
            encode_base64(&[2u8; 32])
        );
        assert!(EncryptionConfig::from_yaml_str(&dup).is_err());

        // Reject unknown provider fail-closed.
        let unknown = "providers:\n- secretbox: {}\n";
        assert!(EncryptionConfig::from_yaml_str(unknown).is_err());
    }

    #[test]
    fn test_envelope_seal_open_tamper_and_hot_key_rotation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg_path = dir.path().join("enc.yaml");
        fs::write(&cfg_path, sample_yaml("key-v1", None, false)).expect("write v1");

        let prov = EncryptionProvider::from_file(&cfg_path).expect("load v1");
        assert_eq!(prov.active_key_id().as_deref(), Some("key-v1"));
        assert!(!prov.allows_plaintext());

        let secret_plain = b"SUPER_SECRET_K8S_TOKEN_9876543210";
        let mut env1 = Vec::new();
        let kid = prov
            .seal_envelope_into(b"kvox-wal-v1", b"ctx", secret_plain, &mut env1)
            .expect("seal")
            .expect("encrypted");
        assert_eq!(kid, "key-v1");
        // Plaintext secret MUST NOT appear anywhere inside the envelope!
        assert!(
            !env1.windows(secret_plain.len()).any(|w| w == secret_plain),
            "plaintext secret leaked into ciphertext!"
        );

        let (dec_kid, dec_plain) = prov
            .open_envelope(b"kvox-wal-v1", b"ctx", &env1)
            .expect("open v1");
        assert_eq!(dec_kid, "key-v1");
        assert_eq!(dec_plain, secret_plain);

        // Any 1-byte tamper in ciphertext or tag MUST fail closed!
        for pos in [env1.len() - 1, env1.len() - 20] {
            let mut tampered = env1.clone();
            tampered[pos] ^= 0x01;
            assert!(
                prov.open_envelope(b"kvox-wal-v1", b"ctx", &tampered)
                    .is_err(),
                "1-byte tamper at {pos} must fail closed"
            );
        }
        // Wrong AAD context MUST fail closed!
        assert!(prov.open_envelope(b"kvox-cold-v1", b"ctx", &env1).is_err());

        // Hot-rotate config to [key-v2, key-v1]
        fs::write(&cfg_path, sample_yaml("key-v2", Some("key-v1"), false)).expect("write v2");
        let rotated = prov.try_reload(true).expect("reload").expect("changed");
        assert_eq!(rotated, (Some("key-v1".into()), Some("key-v2".into())));

        // Old envelope still decrypts, new envelope uses key-v2!
        let (_, old_dec) = prov
            .open_envelope(b"kvox-wal-v1", b"ctx", &env1)
            .expect("decrypt old after rotation");
        assert_eq!(old_dec, secret_plain);

        let mut env2 = Vec::new();
        let kid2 = prov
            .seal_envelope_into(b"kvox-wal-v1", b"ctx", secret_plain, &mut env2)
            .expect("seal v2")
            .expect("encrypted");
        assert_eq!(kid2, "key-v2");

        // Remove key-v1 -> env2 still decrypts, env1 fails closed with missing KeyID!
        fs::write(&cfg_path, sample_yaml("key-v2", None, false)).expect("write v2-only");
        let _ = prov.try_reload(true).expect("reload v2-only");
        assert!(prov.open_envelope(b"kvox-wal-v1", b"ctx", &env2).is_ok());
        let err = prov
            .open_envelope(b"kvox-wal-v1", b"ctx", &env1)
            .expect_err("missing old key must fail closed");
        assert!(err.to_string().contains("key-v1"));
    }

    #[test]
    fn test_chunked_stream_encryption_and_reordering_rejection() {
        let cfg = EncryptionConfig::from_aesgcm_keys(
            vec![EncryptionKeySpec {
                name: "snap-k1".into(),
                secret: [0x42u8; 32],
            }],
            false,
        )
        .expect("cfg");
        let prov = EncryptionProvider::from_config(&cfg).expect("prov");

        let mut enc = prov
            .new_chunk_encryptor(b"kvox-snap-v4", b"snap-hdr")
            .expect("enc");
        let mut c0 = Vec::new();
        let mut c1 = Vec::new();
        enc.encrypt_chunk(b"chunk-zero-payload", false, &mut c0)
            .expect("enc c0");
        enc.encrypt_chunk(b"chunk-one-final", true, &mut c1)
            .expect("enc c1");

        // Normal decrypt succeeds
        let mut dec = prov
            .new_chunk_decryptor(b"kvox-snap-v4", b"snap-hdr", enc.key_id(), enc.base_nonce())
            .expect("dec");
        let mut b0 = c0.clone();
        dec.decrypt_chunk_in_place(&mut b0, false).expect("dec c0");
        assert_eq!(b0, b"chunk-zero-payload");
        let mut b1 = c1.clone();
        dec.decrypt_chunk_in_place(&mut b1, true).expect("dec c1");
        assert_eq!(b1, b"chunk-one-final");

        // Swapping chunk order or flipping is_final MUST fail closed!
        let mut dec_bad = prov
            .new_chunk_decryptor(b"kvox-snap-v4", b"snap-hdr", enc.key_id(), enc.base_nonce())
            .expect("dec bad");
        let mut swap = c1.clone();
        assert!(dec_bad.decrypt_chunk_in_place(&mut swap, false).is_err());

        let mut dec_trunc = prov
            .new_chunk_decryptor(b"kvox-snap-v4", b"snap-hdr", enc.key_id(), enc.base_nonce())
            .expect("dec trunc");
        let mut trunc = c0.clone();
        assert!(dec_trunc.decrypt_chunk_in_place(&mut trunc, true).is_err());
    }
}
