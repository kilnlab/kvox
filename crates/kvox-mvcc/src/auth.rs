//! Lightweight Raft-replicated Auth / RBAC core state machine (etcd v3 compatible).
//!
//! Designed for **zero overhead when disabled (default)**: callers check a single
//! `AtomicBool` (`MvccStore::is_auth_enabled`) and bypass all token parsing, HMAC
//! verification, and RBAC range checks on the hot path.
//!
//! When enabled:
//! - Users, PBKDF2-HMAC-SHA256 password hashes (100,000 iterations via `ring`), roles, and
//!   key-range permissions (`READ`, `WRITE`, `READWRITE`) are deterministically replicated
//!   through Raft and persisted in WAL & snapshots (`MVCP`/`MVC2`/`MVD2`).
//! - `Authenticate` issues cluster-wide `ring::hmac` HMAC-SHA256 signed Bearer tokens
//!   verifiable in constant time on any node (leader or follower) without per-request Raft writes.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use bytes::{BufMut, Bytes, BytesMut};
use ring::{hmac, pbkdf2};

use crate::error::{MvccError, Result};

/// Trailing section magic appended to `MVCP` / `MVC2` / `MVD2` snapshots when Auth state is present.
pub const AUTH_SNAP_MAGIC: [u8; 4] = *b"AUTH";
const AUTH_SNAP_VERSION: u8 = 1;
const PBKDF2_ITERATIONS: u32 = 100_000;
const MIN_PBKDF2_ITERATIONS: u32 = 10_000;
const MAX_PBKDF2_ITERATIONS: u32 = 2_000_000;
const DEFAULT_TOKEN_TTL_SECS: u64 = 3_600;
const ROOT_USER: &str = "root";
const ROOT_ROLE: &str = "root";

/// Permission type matching `authpb.Permission.Type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AuthPermType {
    Read = 0,
    Write = 1,
    ReadWrite = 2,
}

impl AuthPermType {
    pub fn from_i32(v: i32) -> Result<Self> {
        match v {
            0 => Ok(Self::Read),
            1 => Ok(Self::Write),
            2 => Ok(Self::ReadWrite),
            _ => Err(MvccError::InvalidAuthMgmt),
        }
    }

    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Read),
            1 => Ok(Self::Write),
            2 => Ok(Self::ReadWrite),
            _ => Err(MvccError::Codec(format!("unknown auth perm type {v}"))),
        }
    }

    #[inline]
    pub fn allows_read(self) -> bool {
        matches!(self, Self::Read | Self::ReadWrite)
    }

    #[inline]
    pub fn allows_write(self) -> bool {
        matches!(self, Self::Write | Self::ReadWrite)
    }
}

/// Key/range permission attached to an RBAC role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthPermission {
    pub perm_type: AuthPermType,
    pub key: Bytes,
    pub range_end: Bytes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthUser {
    pub name: String,
    pub hashed_password: String,
    pub no_password: bool,
    pub roles: BTreeSet<String>,
    pub password_gen: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthRole {
    pub name: String,
    pub permissions: Vec<AuthPermission>,
}

/// Snapshot of a single user's credentials extracted under a sub-microsecond read lock
/// so the 100,000-iteration PBKDF2 verification can run OFF the MVCC lock on a blocking thread.
#[derive(Debug, Clone)]
pub struct PreparedLogin {
    pub username: String,
    pub hashed_password: String,
    pub no_password: bool,
    pub password_gen: u64,
    pub signing_key: [u8; 32],
}

/// Verified caller identity extracted from a signed Bearer/etcd token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthIdentity {
    pub username: String,
    pub is_root: bool,
}

/// Deterministic Raft-replicated Auth / RBAC commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthCommand {
    Enable {
        signing_key: [u8; 32],
    },
    Disable,
    UserAdd {
        name: String,
        hashed_password: String,
        no_password: bool,
    },
    UserDelete {
        name: String,
    },
    UserChangePassword {
        name: String,
        hashed_password: String,
    },
    UserGrantRole {
        user: String,
        role: String,
    },
    UserRevokeRole {
        user: String,
        role: String,
    },
    RoleAdd {
        name: String,
    },
    RoleDelete {
        name: String,
    },
    RoleGrantPermission {
        role: String,
        perm: AuthPermission,
    },
    RoleRevokePermission {
        role: String,
        key: Bytes,
        range_end: Bytes,
    },
}

/// Deterministic Auth/RBAC state held inside `MvccInner`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthState {
    pub enabled: bool,
    pub auth_revision: u64,
    pub signing_key: [u8; 32],
    pub users: BTreeMap<String, AuthUser>,
    pub roles: BTreeMap<String, AuthRole>,
}

impl AuthState {
    pub fn is_non_default(&self) -> bool {
        self.enabled
            || self.auth_revision > 0
            || !self.users.is_empty()
            || !self.roles.is_empty()
            || self.signing_key != [0u8; 32]
    }

    pub fn apply(&mut self, cmd: &AuthCommand) -> Result<u64> {
        match cmd {
            AuthCommand::Enable { signing_key } => {
                let Some(root_user) = self.users.get(ROOT_USER) else {
                    return Err(MvccError::RootUserNotExist);
                };
                if !root_user.roles.contains(ROOT_ROLE) {
                    return Err(MvccError::RootRoleNotExist);
                }
                if !self.enabled {
                    self.enabled = true;
                    if *signing_key != [0u8; 32] {
                        self.signing_key = *signing_key;
                    }
                    self.auth_revision = self.auth_revision.saturating_add(1);
                }
                Ok(self.auth_revision)
            }
            AuthCommand::Disable => {
                if self.enabled {
                    self.enabled = false;
                    self.auth_revision = self.auth_revision.saturating_add(1);
                }
                Ok(self.auth_revision)
            }
            AuthCommand::UserAdd {
                name,
                hashed_password,
                no_password,
            } => {
                if name.is_empty() {
                    return Err(MvccError::UserEmpty);
                }
                if self.users.contains_key(name) {
                    return Err(MvccError::UserAlreadyExist);
                }
                // Strictly monotonic `auth_revision` as `password_gen` guarantees deleting
                // and re-adding the same username can NEVER revive old signed tokens!
                self.auth_revision = self.auth_revision.saturating_add(1);
                let user_gen = self.auth_revision;
                self.users.insert(
                    name.clone(),
                    AuthUser {
                        name: name.clone(),
                        hashed_password: if *no_password {
                            String::new()
                        } else {
                            hashed_password.clone()
                        },
                        no_password: *no_password,
                        roles: BTreeSet::new(),
                        password_gen: user_gen,
                    },
                );
                Ok(self.auth_revision)
            }
            AuthCommand::UserDelete { name } => {
                if name.is_empty() {
                    return Err(MvccError::UserEmpty);
                }
                if self.enabled && name == ROOT_USER {
                    return Err(MvccError::InvalidAuthMgmt);
                }
                if self.users.remove(name).is_none() {
                    return Err(MvccError::UserNotFound);
                }
                self.auth_revision = self.auth_revision.saturating_add(1);
                Ok(self.auth_revision)
            }
            AuthCommand::UserChangePassword {
                name,
                hashed_password,
            } => {
                let Some(u) = self.users.get_mut(name) else {
                    return Err(MvccError::UserNotFound);
                };
                if u.no_password {
                    // Match etcd v3.7: `--no-password` users remain passwordless; still rotate
                    // `password_gen` to invalidate prior forwarded tokens.
                    u.hashed_password.clear();
                } else {
                    if hashed_password.is_empty() {
                        return Err(MvccError::InvalidAuthMgmt);
                    }
                    u.hashed_password = hashed_password.clone();
                }
                self.auth_revision = self.auth_revision.saturating_add(1);
                u.password_gen = self.auth_revision;
                Ok(self.auth_revision)
            }
            AuthCommand::UserGrantRole { user, role } => {
                if !self.users.contains_key(user) {
                    return Err(MvccError::UserNotFound);
                }
                if role != ROOT_ROLE && !self.roles.contains_key(role) {
                    return Err(MvccError::RoleNotFound);
                }
                if let Some(u) = self.users.get_mut(user) {
                    u.roles.insert(role.clone());
                }
                self.auth_revision = self.auth_revision.saturating_add(1);
                Ok(self.auth_revision)
            }
            AuthCommand::UserRevokeRole { user, role } => {
                if self.enabled && user == ROOT_USER && role == ROOT_ROLE {
                    return Err(MvccError::InvalidAuthMgmt);
                }
                let Some(u) = self.users.get_mut(user) else {
                    return Err(MvccError::UserNotFound);
                };
                if !u.roles.remove(role) {
                    return Err(MvccError::RoleNotGranted);
                }
                self.auth_revision = self.auth_revision.saturating_add(1);
                Ok(self.auth_revision)
            }
            AuthCommand::RoleAdd { name } => {
                if name.is_empty() {
                    return Err(MvccError::RoleEmpty);
                }
                if self.roles.contains_key(name) {
                    return Err(MvccError::RoleAlreadyExist);
                }
                self.roles.insert(
                    name.clone(),
                    AuthRole {
                        name: name.clone(),
                        permissions: Vec::new(),
                    },
                );
                self.auth_revision = self.auth_revision.saturating_add(1);
                Ok(self.auth_revision)
            }
            AuthCommand::RoleDelete { name } => {
                if name.is_empty() {
                    return Err(MvccError::RoleEmpty);
                }
                if self.enabled && name == ROOT_ROLE {
                    return Err(MvccError::InvalidAuthMgmt);
                }
                if self.roles.remove(name).is_none() {
                    return Err(MvccError::RoleNotFound);
                }
                for u in self.users.values_mut() {
                    u.roles.remove(name);
                }
                self.auth_revision = self.auth_revision.saturating_add(1);
                Ok(self.auth_revision)
            }
            AuthCommand::RoleGrantPermission { role, perm } => {
                if perm.key.is_empty() && perm.range_end.is_empty() {
                    return Err(MvccError::EmptyKey);
                }
                // Allow valid full-keyspace ("", "\0") and reject inverted ranges (key >= range_end).
                if normalize_half_open_interval(&perm.key, &perm.range_end).is_none() {
                    return Err(MvccError::InvalidAuthMgmt);
                }
                let Some(r) = self.roles.get_mut(role) else {
                    return Err(MvccError::RoleNotFound);
                };
                if let Some(existing) = r
                    .permissions
                    .iter_mut()
                    .find(|p| p.key == perm.key && p.range_end == perm.range_end)
                {
                    existing.perm_type = perm.perm_type;
                } else {
                    r.permissions.push(perm.clone());
                }
                self.auth_revision = self.auth_revision.saturating_add(1);
                Ok(self.auth_revision)
            }
            AuthCommand::RoleRevokePermission {
                role,
                key,
                range_end,
            } => {
                let Some(r) = self.roles.get_mut(role) else {
                    return Err(MvccError::RoleNotFound);
                };
                let before = r.permissions.len();
                r.permissions
                    .retain(|p| !(p.key == *key && p.range_end == *range_end));
                if r.permissions.len() == before {
                    return Err(MvccError::PermissionNotGranted);
                }
                self.auth_revision = self.auth_revision.saturating_add(1);
                Ok(self.auth_revision)
            }
        }
    }

    /// Extracts a lock-free [`PreparedLogin`] snapshot so PBKDF2 runs off the MVCC lock.
    pub fn prepare_login(&self, name: &str) -> Result<Option<PreparedLogin>> {
        if !self.enabled {
            return Err(MvccError::AuthNotEnabled);
        }
        Ok(self.users.get(name).map(|u| PreparedLogin {
            username: u.name.clone(),
            hashed_password: u.hashed_password.clone(),
            no_password: u.no_password,
            password_gen: u.password_gen,
            signing_key: self.signing_key,
        }))
    }

    /// Authenticates `name` + `password` and mints a cluster-verifiable HMAC-SHA256 Bearer token.
    pub fn authenticate(&self, name: &str, password: &str, now_unix_secs: u64) -> Result<String> {
        let prepared = self.prepare_login(name)?;
        complete_login(prepared, password, now_unix_secs)
    }

    /// Validates a Bearer/etcd token string and resolves the live user identity.
    pub fn verify_token(&self, raw_token: &str, now_unix_secs: u64) -> Result<AuthIdentity> {
        let trimmed = raw_token.trim();
        let token = trimmed
            .strip_prefix("Bearer ")
            .or_else(|| trimmed.strip_prefix("bearer "))
            .or_else(|| trimmed.strip_prefix("BEARER "))
            .unwrap_or(trimmed)
            .trim();
        if token.is_empty() {
            return Err(MvccError::InvalidAuthToken);
        }
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 6 || parts[0] != "kvox" || parts[1] != "v1" {
            return Err(MvccError::InvalidAuthToken);
        }
        let payload = format!(
            "{}.{}.{}.{}.{}",
            parts[0], parts[1], parts[2], parts[3], parts[4]
        );
        let provided_sig = hex_decode(parts[5]).ok_or(MvccError::InvalidAuthToken)?;
        if !verify_token_hmac(&self.signing_key, payload.as_bytes(), &provided_sig) {
            return Err(MvccError::InvalidAuthToken);
        }
        let user_bytes = hex_decode(parts[2]).ok_or(MvccError::InvalidAuthToken)?;
        let username = String::from_utf8(user_bytes).map_err(|_| MvccError::InvalidAuthToken)?;
        let pw_gen: u64 = parts[3].parse().map_err(|_| MvccError::InvalidAuthToken)?;
        let exp: u64 = parts[4].parse().map_err(|_| MvccError::InvalidAuthToken)?;
        if now_unix_secs > exp {
            return Err(MvccError::InvalidAuthToken);
        }
        let Some(user) = self.users.get(&username) else {
            return Err(MvccError::InvalidAuthToken);
        };
        if user.password_gen != pw_gen {
            return Err(MvccError::InvalidAuthToken);
        }
        let is_root = user.roles.contains(ROOT_ROLE);
        Ok(AuthIdentity { username, is_root })
    }

    /// Resolves a live RBAC user identity directly from a verified mTLS client certificate
    /// X.509 `CommonName (CN)` (matching native etcd `--client-cert-auth` semantics).
    pub fn verify_cert_cn(&self, cn: &str) -> Result<AuthIdentity> {
        if !self.enabled {
            return Err(MvccError::AuthNotEnabled);
        }
        let trimmed = cn.trim();
        if trimmed.is_empty() {
            return Err(MvccError::InvalidAuthToken);
        }
        let Some(user) = self.users.get(trimmed) else {
            return Err(MvccError::InvalidAuthToken);
        };
        let is_root = user.roles.contains(ROOT_ROLE);
        Ok(AuthIdentity {
            username: trimmed.to_string(),
            is_root,
        })
    }

    /// Mints a short-lived cluster-verifiable HMAC-SHA256 token for a verified mTLS `CN` user
    /// so a follower can transparently forward mTLS-CN-authenticated requests to the leader
    /// without losing the client's RBAC identity (works for both password and `--no-password` users).
    pub fn mint_cert_token(&self, cn: &str, now_unix_secs: u64) -> Result<String> {
        if !self.enabled {
            return Err(MvccError::AuthNotEnabled);
        }
        let Some(user) = self.users.get(cn) else {
            return Err(MvccError::InvalidAuthToken);
        };
        let exp = now_unix_secs.saturating_add(60);
        let payload = format!(
            "kvox.v1.{}.{}.{}",
            hex_encode(cn.as_bytes()),
            user.password_gen,
            exp
        );
        let sig = sign_token_hmac(&self.signing_key, payload.as_bytes());
        Ok(format!("{payload}.{}", hex_encode(&sig)))
    }

    /// Checks whether `username` holds `READ` (when `!need_write`) or `WRITE` (when `need_write`)
    /// permission covering the entire requested etcd range `[req_key, req_range_end)`.
    pub fn is_range_permitted(
        &self,
        username: &str,
        req_key: &[u8],
        req_range_end: &[u8],
        need_write: bool,
    ) -> bool {
        let Some(user) = self.users.get(username) else {
            return false;
        };
        if user.roles.contains(ROOT_ROLE) {
            return true;
        }
        let Some((req_lo, req_hi)) = normalize_half_open_interval(req_key, req_range_end) else {
            // Fail-closed: invalid empty ("", "") or inverted range is NEVER permitted.
            return false;
        };

        let mut granted: Vec<(Vec<u8>, Option<Vec<u8>>)> = Vec::new();
        for role_name in &user.roles {
            if let Some(role) = self.roles.get(role_name) {
                for perm in &role.permissions {
                    let type_ok = if need_write {
                        perm.perm_type.allows_write()
                    } else {
                        perm.perm_type.allows_read()
                    };
                    if !type_ok {
                        continue;
                    }
                    if let Some(iv) = normalize_half_open_interval(&perm.key, &perm.range_end) {
                        granted.push(iv);
                    }
                }
            }
        }
        if granted.is_empty() {
            return false;
        }
        granted.sort_by(|a, b| a.0.cmp(&b.0));

        // Merge overlapping/adjacent half-open intervals `[start, end)`.
        let mut merged: Vec<(Vec<u8>, Option<Vec<u8>>)> = Vec::with_capacity(granted.len());
        for (start, end) in granted {
            if let Some(last) = merged.last_mut() {
                match (&last.1, &end) {
                    (None, _) => continue, // Already covers to +inf
                    (Some(last_end), _) if last_end.as_slice() >= start.as_slice() => {
                        match end {
                            None => last.1 = None,
                            Some(e) if e > *last_end => last.1 = Some(e),
                            Some(_) => {}
                        }
                        continue;
                    }
                    _ => {}
                }
            }
            merged.push((start, end));
        }

        // Request `[req_lo, req_hi)` is permitted iff contained in one merged interval.
        merged.iter().any(|(iv_lo, iv_hi)| {
            iv_lo.as_slice() <= req_lo.as_slice()
                && match (iv_hi, &req_hi) {
                    (None, _) => true,
                    (Some(_), None) => false,
                    (Some(hi), Some(rhi)) => hi.as_slice() >= rhi.as_slice(),
                }
        })
    }

    pub fn encode_snapshot(&self, buf: &mut BytesMut) {
        buf.put_slice(&AUTH_SNAP_MAGIC);
        buf.put_u8(AUTH_SNAP_VERSION);
        buf.put_u8(u8::from(self.enabled));
        buf.put_u64_le(self.auth_revision);
        buf.put_slice(&self.signing_key);

        buf.put_u32_le(self.users.len() as u32);
        for u in self.users.values() {
            put_str(&u.name, buf);
            put_str(&u.hashed_password, buf);
            buf.put_u8(u8::from(u.no_password));
            buf.put_u64_le(u.password_gen);
            buf.put_u32_le(u.roles.len() as u32);
            for r in &u.roles {
                put_str(r, buf);
            }
        }

        buf.put_u32_le(self.roles.len() as u32);
        for r in self.roles.values() {
            put_str(&r.name, buf);
            buf.put_u32_le(r.permissions.len() as u32);
            for p in &r.permissions {
                buf.put_u8(p.perm_type as u8);
                put_bytes_slice(&p.key, buf);
                put_bytes_slice(&p.range_end, buf);
            }
        }
    }

    pub fn decode_snapshot(raw: &[u8], pos: &mut usize) -> Result<Self> {
        if *pos + 4 > raw.len() || raw[*pos..*pos + 4] != AUTH_SNAP_MAGIC {
            return Err(MvccError::InvalidSnapshot("bad AUTH snapshot magic".into()));
        }
        *pos += 4;
        let ver = read_u8(raw, pos)?;
        if ver != AUTH_SNAP_VERSION {
            return Err(MvccError::InvalidSnapshot(format!(
                "unsupported AUTH snapshot version {ver}"
            )));
        }
        let enabled = read_u8(raw, pos)? != 0;
        let auth_revision = read_u64(raw, pos)?;
        if *pos + 32 > raw.len() {
            return Err(MvccError::InvalidSnapshot(
                "eof reading AUTH signing key".into(),
            ));
        }
        let mut signing_key = [0u8; 32];
        signing_key.copy_from_slice(&raw[*pos..*pos + 32]);
        *pos += 32;

        let user_cnt = read_u32(raw, pos)? as usize;
        let mut users = BTreeMap::new();
        for _ in 0..user_cnt {
            let name = read_str(raw, pos)?;
            let hashed_password = read_str(raw, pos)?;
            let no_password = read_u8(raw, pos)? != 0;
            let password_gen = read_u64(raw, pos)?;
            let role_cnt = read_u32(raw, pos)? as usize;
            let mut roles = BTreeSet::new();
            for _ in 0..role_cnt {
                roles.insert(read_str(raw, pos)?);
            }
            users.insert(
                name.clone(),
                AuthUser {
                    name,
                    hashed_password,
                    no_password,
                    roles,
                    password_gen,
                },
            );
        }

        let role_cnt = read_u32(raw, pos)? as usize;
        let mut roles = BTreeMap::new();
        for _ in 0..role_cnt {
            let name = read_str(raw, pos)?;
            let perm_cnt = read_u32(raw, pos)? as usize;
            if perm_cnt > raw.len().saturating_sub(*pos) / 9 {
                return Err(MvccError::InvalidSnapshot(format!(
                    "auth role perm count {perm_cnt} exceeds remaining snapshot bytes"
                )));
            }
            let mut permissions = Vec::with_capacity(perm_cnt);
            for _ in 0..perm_cnt {
                let perm_type = AuthPermType::from_u8(read_u8(raw, pos)?)?;
                let key = read_bytes(raw, pos)?;
                let range_end = read_bytes(raw, pos)?;
                permissions.push(AuthPermission {
                    perm_type,
                    key,
                    range_end,
                });
            }
            roles.insert(name.clone(), AuthRole { name, permissions });
        }

        Ok(Self {
            enabled,
            auth_revision,
            signing_key,
            users,
            roles,
        })
    }
}

/// Converts an etcd `(key, range_end)` pair into a half-open interval `[lo, hi)` where
/// `hi == None` denotes `+infinity`. Returns `None` ONLY for invalid empty `("", "")` or
/// inverted ranges (`key >= range_end` when `range_end != ""` and `range_end != "\0"`).
///
/// Crucially, `("", "\0")` and `("\0", "\0")` both map to `Some(([], None))` (entire keyspace),
/// preventing `Watch { key: "", range_end: "\0" }` from ever bypassing RBAC!
fn normalize_half_open_interval(
    key: &[u8],
    range_end: &[u8],
) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
    if key.is_empty() && range_end.is_empty() {
        return None;
    }
    if range_end.is_empty() {
        let mut hi = Vec::with_capacity(key.len() + 1);
        hi.extend_from_slice(key);
        hi.push(0);
        return Some((key.to_vec(), Some(hi)));
    }
    if range_end == [0u8] {
        let lo = if key == [0u8] {
            Vec::new()
        } else {
            key.to_vec()
        };
        return Some((lo, None));
    }
    if key >= range_end {
        return None;
    }
    Some((key.to_vec(), Some(range_end.to_vec())))
}

/// Completes PBKDF2-HMAC-SHA256 verification and token minting OFF the MVCC read lock.
/// Executes a constant-cost dummy 100,000-iteration PBKDF2 derivation for non-existent or
/// `--no-password` users to prevent username enumeration via response timing side channels.
pub fn complete_login(
    prepared: Option<PreparedLogin>,
    password: &str,
    now_unix_secs: u64,
) -> Result<String> {
    const DUMMY_SALT: [u8; 16] = [0xA5; 16];
    let Some(user) = prepared else {
        if let Some(iters) = NonZeroU32::new(PBKDF2_ITERATIONS) {
            let mut dk = [0u8; 32];
            pbkdf2::derive(
                pbkdf2::PBKDF2_HMAC_SHA256,
                iters,
                &DUMMY_SALT,
                password.as_bytes(),
                &mut dk,
            );
        }
        return Err(MvccError::AuthFailed);
    };
    if user.no_password {
        if let Some(iters) = NonZeroU32::new(PBKDF2_ITERATIONS) {
            let mut dk = [0u8; 32];
            pbkdf2::derive(
                pbkdf2::PBKDF2_HMAC_SHA256,
                iters,
                &DUMMY_SALT,
                password.as_bytes(),
                &mut dk,
            );
        }
        return Err(MvccError::AuthFailed);
    }
    if !verify_password(password, &user.hashed_password) {
        return Err(MvccError::AuthFailed);
    }
    let exp = now_unix_secs.saturating_add(DEFAULT_TOKEN_TTL_SECS);
    let payload = format!(
        "kvox.v1.{}.{}.{}",
        hex_encode(user.username.as_bytes()),
        user.password_gen,
        exp
    );
    let sig = sign_token_hmac(&user.signing_key, payload.as_bytes());
    Ok(format!("{payload}.{}", hex_encode(&sig)))
}

/// Validates whether `stored` is a well-formed `pbkdf2-sha256:<iters>:<salt_hex>:<dk_hex>` string.
pub fn is_valid_hashed_password(stored: &str) -> bool {
    let parts: Vec<&str> = stored.split(':').collect();
    if parts.len() != 4 || parts[0] != "pbkdf2-sha256" {
        return false;
    }
    let Ok(iters) = parts[1].parse::<u32>() else {
        return false;
    };
    if !(MIN_PBKDF2_ITERATIONS..=MAX_PBKDF2_ITERATIONS).contains(&iters) {
        return false;
    }
    let Some(salt) = hex_decode(parts[2]) else {
        return false;
    };
    let Some(dk) = hex_decode(parts[3]) else {
        return false;
    };
    salt.len() == 16 && dk.len() == 32
}

/// Standard PBKDF2-HMAC-SHA256 (100,000 iterations via `ring`) password hashing, executed before
/// Raft proposal so plaintext passwords never enter the Raft log, WAL, or snapshots.
pub fn hash_password_with_salt(password: &str, salt: [u8; 16]) -> String {
    let mut dk = [0u8; 32];
    if let Some(iters) = NonZeroU32::new(PBKDF2_ITERATIONS) {
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            iters,
            &salt,
            password.as_bytes(),
            &mut dk,
        );
    }
    format!(
        "pbkdf2-sha256:{PBKDF2_ITERATIONS}:{}:{}",
        hex_encode(&salt),
        hex_encode(&dk)
    )
}

/// Constant-time PBKDF2-HMAC-SHA256 password verification powered by `ring::pbkdf2::verify`.
pub fn verify_password(password: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.split(':').collect();
    if parts.len() != 4 || parts[0] != "pbkdf2-sha256" {
        return false;
    }
    let Ok(iters_u32) = parts[1].parse::<u32>() else {
        return false;
    };
    if !(MIN_PBKDF2_ITERATIONS..=MAX_PBKDF2_ITERATIONS).contains(&iters_u32) {
        return false;
    }
    let Some(iters) = NonZeroU32::new(iters_u32) else {
        return false;
    };
    let Some(salt_vec) = hex_decode(parts[2]) else {
        return false;
    };
    if salt_vec.len() != 16 {
        return false;
    }
    let Some(expected) = hex_decode(parts[3]) else {
        return false;
    };
    if expected.len() != 32 {
        return false;
    }
    pbkdf2::verify(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iters,
        &salt_vec,
        password.as_bytes(),
        &expected,
    )
    .is_ok()
}

/// Standard RFC 2104 HMAC-SHA256 signing powered by `ring::hmac`.
fn sign_token_hmac(key: &[u8; 32], msg: &[u8]) -> [u8; 32] {
    let signing_key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&signing_key, msg);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Constant-time RFC 2104 HMAC-SHA256 verification powered by `ring::hmac::verify`.
fn verify_token_hmac(key: &[u8; 32], msg: &[u8], provided_tag: &[u8]) -> bool {
    let verification_key = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::verify(&verification_key, msg, provided_tag).is_ok()
}

pub fn encode_auth_cmd(cmd: &AuthCommand, buf: &mut BytesMut) {
    match cmd {
        AuthCommand::Enable { signing_key } => {
            buf.put_u8(1);
            buf.put_slice(signing_key);
        }
        AuthCommand::Disable => buf.put_u8(2),
        AuthCommand::UserAdd {
            name,
            hashed_password,
            no_password,
        } => {
            buf.put_u8(3);
            put_str(name, buf);
            put_str(hashed_password, buf);
            buf.put_u8(u8::from(*no_password));
        }
        AuthCommand::UserDelete { name } => {
            buf.put_u8(4);
            put_str(name, buf);
        }
        AuthCommand::UserChangePassword {
            name,
            hashed_password,
        } => {
            buf.put_u8(5);
            put_str(name, buf);
            put_str(hashed_password, buf);
        }
        AuthCommand::UserGrantRole { user, role } => {
            buf.put_u8(6);
            put_str(user, buf);
            put_str(role, buf);
        }
        AuthCommand::UserRevokeRole { user, role } => {
            buf.put_u8(7);
            put_str(user, buf);
            put_str(role, buf);
        }
        AuthCommand::RoleAdd { name } => {
            buf.put_u8(8);
            put_str(name, buf);
        }
        AuthCommand::RoleDelete { name } => {
            buf.put_u8(9);
            put_str(name, buf);
        }
        AuthCommand::RoleGrantPermission { role, perm } => {
            buf.put_u8(10);
            put_str(role, buf);
            buf.put_u8(perm.perm_type as u8);
            put_bytes_slice(&perm.key, buf);
            put_bytes_slice(&perm.range_end, buf);
        }
        AuthCommand::RoleRevokePermission {
            role,
            key,
            range_end,
        } => {
            buf.put_u8(11);
            put_str(role, buf);
            put_bytes_slice(key, buf);
            put_bytes_slice(range_end, buf);
        }
    }
}

pub fn decode_auth_cmd(raw: &[u8], pos: &mut usize) -> Result<AuthCommand> {
    match read_u8(raw, pos)? {
        1 => {
            if *pos + 32 > raw.len() {
                return Err(MvccError::Codec("eof reading auth signing key".into()));
            }
            let mut signing_key = [0u8; 32];
            signing_key.copy_from_slice(&raw[*pos..*pos + 32]);
            *pos += 32;
            Ok(AuthCommand::Enable { signing_key })
        }
        2 => Ok(AuthCommand::Disable),
        3 => Ok(AuthCommand::UserAdd {
            name: read_str(raw, pos)?,
            hashed_password: read_str(raw, pos)?,
            no_password: read_u8(raw, pos)? != 0,
        }),
        4 => Ok(AuthCommand::UserDelete {
            name: read_str(raw, pos)?,
        }),
        5 => Ok(AuthCommand::UserChangePassword {
            name: read_str(raw, pos)?,
            hashed_password: read_str(raw, pos)?,
        }),
        6 => Ok(AuthCommand::UserGrantRole {
            user: read_str(raw, pos)?,
            role: read_str(raw, pos)?,
        }),
        7 => Ok(AuthCommand::UserRevokeRole {
            user: read_str(raw, pos)?,
            role: read_str(raw, pos)?,
        }),
        8 => Ok(AuthCommand::RoleAdd {
            name: read_str(raw, pos)?,
        }),
        9 => Ok(AuthCommand::RoleDelete {
            name: read_str(raw, pos)?,
        }),
        10 => Ok(AuthCommand::RoleGrantPermission {
            role: read_str(raw, pos)?,
            perm: AuthPermission {
                perm_type: AuthPermType::from_u8(read_u8(raw, pos)?)?,
                key: read_bytes(raw, pos)?,
                range_end: read_bytes(raw, pos)?,
            },
        }),
        11 => Ok(AuthCommand::RoleRevokePermission {
            role: read_str(raw, pos)?,
            key: read_bytes(raw, pos)?,
            range_end: read_bytes(raw, pos)?,
        }),
        other => Err(MvccError::Codec(format!(
            "unknown auth command tag {other}"
        ))),
    }
}

fn put_bytes_slice(b: &[u8], buf: &mut BytesMut) {
    buf.put_u32_le(b.len() as u32);
    buf.put_slice(b);
}

fn put_str(s: &str, buf: &mut BytesMut) {
    put_bytes_slice(s.as_bytes(), buf);
}

fn read_u8(raw: &[u8], pos: &mut usize) -> Result<u8> {
    if *pos >= raw.len() {
        return Err(MvccError::Codec("unexpected eof reading auth u8".into()));
    }
    let v = raw[*pos];
    *pos += 1;
    Ok(v)
}

fn read_u32(raw: &[u8], pos: &mut usize) -> Result<u32> {
    if *pos + 4 > raw.len() {
        return Err(MvccError::Codec("unexpected eof reading auth u32".into()));
    }
    let v = u32::from_le_bytes(raw[*pos..*pos + 4].try_into().unwrap_or([0; 4]));
    *pos += 4;
    Ok(v)
}

fn read_u64(raw: &[u8], pos: &mut usize) -> Result<u64> {
    if *pos + 8 > raw.len() {
        return Err(MvccError::Codec("unexpected eof reading auth u64".into()));
    }
    let v = u64::from_le_bytes(raw[*pos..*pos + 8].try_into().unwrap_or([0; 8]));
    *pos += 8;
    Ok(v)
}

fn read_bytes(raw: &[u8], pos: &mut usize) -> Result<Bytes> {
    let len = read_u32(raw, pos)? as usize;
    if *pos + len > raw.len() {
        return Err(MvccError::Codec("unexpected eof reading auth bytes".into()));
    }
    let b = Bytes::copy_from_slice(&raw[*pos..*pos + len]);
    *pos += len;
    Ok(b)
}

fn read_str(raw: &[u8], pos: &mut usize) -> Result<String> {
    let b = read_bytes(raw, pos)?;
    String::from_utf8(b.to_vec()).map_err(|e| MvccError::Codec(format!("invalid utf8: {e}")))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if (s.len() & 1) != 0 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = from_hex_digit(pair[0])?;
        let lo = from_hex_digit(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn from_hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_auth_rbac_lifecycle_tokens_and_snapshot_roundtrip() {
        let mut st = AuthState::default();
        let key = [0x42u8; 32];

        // Cannot enable without root user + root role.
        assert_eq!(
            st.apply(&AuthCommand::Enable { signing_key: key }),
            Err(MvccError::RootUserNotExist)
        );
        st.apply(&AuthCommand::UserAdd {
            name: "root".into(),
            hashed_password: hash_password_with_salt("rootpass", [1u8; 16]),
            no_password: false,
        })
        .expect("add root");
        assert_eq!(
            st.apply(&AuthCommand::Enable { signing_key: key }),
            Err(MvccError::RootRoleNotExist)
        );
        st.apply(&AuthCommand::RoleAdd {
            name: "root".into(),
        })
        .expect("add root role");
        st.apply(&AuthCommand::UserGrantRole {
            user: "root".into(),
            role: "root".into(),
        })
        .expect("grant root");
        st.apply(&AuthCommand::Enable { signing_key: key })
            .expect("enable auth");
        assert!(st.enabled);

        // Create alice with readwrite on prefix `app/` (`[app/, app0)`).
        st.apply(&AuthCommand::UserAdd {
            name: "alice".into(),
            hashed_password: hash_password_with_salt("secret123", [2u8; 16]),
            no_password: false,
        })
        .expect("add alice");
        st.apply(&AuthCommand::RoleAdd {
            name: "app-rw".into(),
        })
        .expect("add role");
        st.apply(&AuthCommand::RoleGrantPermission {
            role: "app-rw".into(),
            perm: AuthPermission {
                perm_type: AuthPermType::ReadWrite,
                key: Bytes::from_static(b"app/"),
                range_end: Bytes::from_static(b"app0"),
            },
        })
        .expect("grant perm");
        st.apply(&AuthCommand::UserGrantRole {
            user: "alice".into(),
            role: "app-rw".into(),
        })
        .expect("grant role");

        // Authenticate & verify Bearer token.
        let root_hash = &st.users.get("root").expect("root").hashed_password;
        assert!(root_hash.starts_with("pbkdf2-sha256:100000:"));
        assert_eq!(
            st.authenticate("alice", "wrong", 1_000),
            Err(MvccError::AuthFailed)
        );
        let tok = st.authenticate("alice", "secret123", 1_000).expect("auth");
        let mut tampered = tok.clone();
        tampered.pop();
        tampered.push(if tok.ends_with('0') { '1' } else { '0' });
        assert_eq!(
            st.verify_token(&tampered, 1_500),
            Err(MvccError::InvalidAuthToken)
        );
        let id = st
            .verify_token(&format!("Bearer {tok}"), 1_500)
            .expect("verify bearer");
        assert_eq!(id.username, "alice");
        assert!(!id.is_root);

        // Expired token rejected.
        assert_eq!(
            st.verify_token(&tok, 1_000 + DEFAULT_TOKEN_TTL_SECS + 1),
            Err(MvccError::InvalidAuthToken)
        );

        // RBAC prefix permission enforcement.
        assert!(st.is_range_permitted("alice", b"app/foo", b"", true));
        assert!(st.is_range_permitted("alice", b"app/", b"app0", false));
        assert!(!st.is_range_permitted("alice", b"secret/x", b"", false));
        assert!(!st.is_range_permitted("alice", b"app/", b"app1", false));
        assert!(st.is_range_permitted("root", b"\0", b"\0", true));

        // Password change immediately invalidates previous token!
        st.apply(&AuthCommand::UserChangePassword {
            name: "alice".into(),
            hashed_password: hash_password_with_salt("newpass", [3u8; 16]),
        })
        .expect("passwd");
        assert_eq!(
            st.verify_token(&tok, 1_500),
            Err(MvccError::InvalidAuthToken)
        );
        let tok2 = st.authenticate("alice", "newpass", 1_500).expect("auth2");
        assert!(st.verify_token(&tok2, 1_600).is_ok());

        // Snapshot round-trip preserves exact AuthState.
        let mut buf = BytesMut::new();
        st.encode_snapshot(&mut buf);
        let mut pos = 0;
        let decoded = AuthState::decode_snapshot(&buf, &mut pos).expect("decode");
        assert_eq!(decoded, st);
        assert_eq!(pos, buf.len());
    }

    #[test]
    fn test_p0_rbac_empty_key_watch_all_cannot_bypass_auth() {
        let mut st = AuthState::default();
        st.apply(&AuthCommand::UserAdd {
            name: "root".into(),
            hashed_password: hash_password_with_salt("r", [1u8; 16]),
            no_password: false,
        })
        .expect("root");
        st.apply(&AuthCommand::RoleAdd {
            name: "root".into(),
        })
        .expect("role");
        st.apply(&AuthCommand::UserGrantRole {
            user: "root".into(),
            role: "root".into(),
        })
        .expect("grant");
        st.apply(&AuthCommand::Enable {
            signing_key: [9u8; 32],
        })
        .expect("enable");

        st.apply(&AuthCommand::UserAdd {
            name: "alice".into(),
            hashed_password: hash_password_with_salt("a", [2u8; 16]),
            no_password: false,
        })
        .expect("alice");
        st.apply(&AuthCommand::RoleAdd {
            name: "scoped".into(),
        })
        .expect("scoped");
        st.apply(&AuthCommand::RoleGrantPermission {
            role: "scoped".into(),
            perm: AuthPermission {
                perm_type: AuthPermType::ReadWrite,
                key: Bytes::from_static(b"tenant-a/"),
                range_end: Bytes::from_static(b"tenant-a0"),
            },
        })
        .expect("grant scoped");
        st.apply(&AuthCommand::UserGrantRole {
            user: "alice".into(),
            role: "scoped".into(),
        })
        .expect("grant role");

        // CRITICAL RBAC BYPASS CHECK: Watch { key: "", range_end: "\0" } watches ALL keys!
        assert!(
            !st.is_range_permitted("alice", b"", b"\0", false),
            "Watch {{ key: \"\", range_end: \"\\0\" }} MUST NOT bypass RBAC for scoped user!"
        );
        assert!(
            !st.is_range_permitted("alice", b"", b"zzz", false),
            "Range [\"\", \"zzz\") MUST NOT bypass RBAC!"
        );
        assert!(
            !st.is_range_permitted("alice", b"", b"", false),
            "empty (\"\", \"\") must fail closed for non-root user"
        );
        assert!(
            !st.is_range_permitted("alice", b"z", b"a", false),
            "inverted range must fail closed for non-root user"
        );

        // RoleGrantPermission MUST allow valid full-keyspace ("", "\0") and reject inverted ("z", "a").
        st.apply(&AuthCommand::RoleAdd {
            name: "reader-all".into(),
        })
        .expect("reader-all");
        st.apply(&AuthCommand::RoleGrantPermission {
            role: "reader-all".into(),
            perm: AuthPermission {
                perm_type: AuthPermType::Read,
                key: Bytes::new(),
                range_end: Bytes::from_static(b"\0"),
            },
        })
        .expect("RoleGrantPermission must allow full-keyspace (\"\", \"\\0\")");
        assert!(
            st.apply(&AuthCommand::RoleGrantPermission {
                role: "reader-all".into(),
                perm: AuthPermission {
                    perm_type: AuthPermType::Read,
                    key: Bytes::from_static(b"z"),
                    range_end: Bytes::from_static(b"a"),
                },
            })
            .is_err(),
            "RoleGrantPermission MUST reject inverted range key >= range_end!"
        );
        st.apply(&AuthCommand::UserAdd {
            name: "bob".into(),
            hashed_password: hash_password_with_salt("b", [3u8; 16]),
            no_password: false,
        })
        .expect("bob");
        st.apply(&AuthCommand::UserGrantRole {
            user: "bob".into(),
            role: "reader-all".into(),
        })
        .expect("bob role");
        assert!(st.is_range_permitted("bob", b"", b"\0", false));
        assert!(!st.is_range_permitted("bob", b"", b"\0", true));
    }

    #[test]
    fn test_p0_deleted_and_readded_user_cannot_revive_old_token() {
        let mut st = AuthState::default();
        st.apply(&AuthCommand::UserAdd {
            name: "root".into(),
            hashed_password: hash_password_with_salt("r", [1u8; 16]),
            no_password: false,
        })
        .expect("root");
        st.apply(&AuthCommand::RoleAdd {
            name: "root".into(),
        })
        .expect("role");
        st.apply(&AuthCommand::UserGrantRole {
            user: "root".into(),
            role: "root".into(),
        })
        .expect("grant");
        st.apply(&AuthCommand::Enable {
            signing_key: [7u8; 32],
        })
        .expect("enable");

        st.apply(&AuthCommand::UserAdd {
            name: "alice".into(),
            hashed_password: hash_password_with_salt("pw1", [2u8; 16]),
            no_password: false,
        })
        .expect("add alice");
        let old_tok = st.authenticate("alice", "pw1", 1_000).expect("login 1");
        assert!(st.verify_token(&old_tok, 1_100).is_ok());

        // Delete alice and re-create a brand-new user with the same name "alice"!
        st.apply(&AuthCommand::UserDelete {
            name: "alice".into(),
        })
        .expect("del alice");
        st.apply(&AuthCommand::UserAdd {
            name: "alice".into(),
            hashed_password: hash_password_with_salt("pw2", [3u8; 16]),
            no_password: false,
        })
        .expect("re-add alice");

        assert_eq!(
            st.verify_token(&old_tok, 1_200),
            Err(MvccError::InvalidAuthToken),
            "deleting and re-adding a user with the same name MUST NOT revive old tokens!"
        );
    }

    #[test]
    fn test_p0_no_password_user_change_password_preserves_no_password() {
        let mut st = AuthState::default();
        st.apply(&AuthCommand::UserAdd {
            name: "certuser".into(),
            hashed_password: String::new(),
            no_password: true,
        })
        .expect("add certuser");
        st.apply(&AuthCommand::UserChangePassword {
            name: "certuser".into(),
            hashed_password: hash_password_with_salt("newpw", [4u8; 16]),
        })
        .expect("change pw");
        let u = st.users.get("certuser").expect("certuser");
        assert!(
            u.no_password && u.hashed_password.is_empty(),
            "UserChangePassword on --no-password user must preserve no_password semantics (matching etcd)"
        );
    }
}
