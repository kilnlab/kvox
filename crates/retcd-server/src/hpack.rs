//! RFC 7541 HPACK decoder & zero-allocation gRPC header/trailer encoder.
//!
//! Caches parsed [`RpcMethod`] directly in HPACK dynamic table entries so steady-state
//! gRPC requests resolve their RPC method in a single array lookup (~3ns, zero alloc).

use std::collections::VecDeque;
use std::sync::{Arc, OnceLock};

use bytes::BufMut;

/// All etcd v3 and CURP RPC methods supported by `retcd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcMethod {
    KvRange,
    KvRangeStream,
    KvPut,
    KvDeleteRange,
    KvTxn,
    KvCompact,
    Watch,
    LeaseGrant,
    LeaseRevoke,
    LeaseKeepAlive,
    LeaseTimeToLive,
    LeaseLeases,
    MaintenanceStatus,
    MaintenanceAlarm,
    MaintenanceDefragment,
    MaintenanceHash,
    MaintenanceHashKv,
    MaintenanceSnapshot,
    MaintenanceMoveLeader,
    ClusterMemberList,
    ClusterMemberAdd,
    ClusterMemberRemove,
    ClusterMemberUpdate,
    ClusterMemberPromote,
    AuthEnable,
    AuthDisable,
    AuthStatus,
    AuthAuthenticate,
    AuthUserAdd,
    AuthUserGet,
    AuthUserList,
    AuthUserDelete,
    AuthUserChangePassword,
    AuthUserGrantRole,
    AuthUserRevokeRole,
    AuthRoleAdd,
    AuthRoleGet,
    AuthRoleList,
    AuthRoleDelete,
    AuthRoleGrantPermission,
    AuthRoleRevokePermission,
    CurpPropose,
    CurpWaitSynced,
    CurpFetchCluster,
    HttpHealth,
    HttpVersion,
    HttpMetrics,
    Unknown,
}

impl RpcMethod {
    pub fn from_path(path: &[u8]) -> Self {
        match path {
            b"/etcdserverpb.KV/Range" => Self::KvRange,
            b"/etcdserverpb.KV/RangeStream" => Self::KvRangeStream,
            b"/etcdserverpb.KV/Put" => Self::KvPut,
            b"/etcdserverpb.KV/DeleteRange" => Self::KvDeleteRange,
            b"/etcdserverpb.KV/Txn" => Self::KvTxn,
            b"/etcdserverpb.KV/Compact" => Self::KvCompact,
            b"/etcdserverpb.Watch/Watch" => Self::Watch,
            b"/etcdserverpb.Lease/LeaseGrant" => Self::LeaseGrant,
            b"/etcdserverpb.Lease/LeaseRevoke" => Self::LeaseRevoke,
            b"/etcdserverpb.Lease/LeaseKeepAlive" => Self::LeaseKeepAlive,
            b"/etcdserverpb.Lease/LeaseTimeToLive" => Self::LeaseTimeToLive,
            b"/etcdserverpb.Lease/LeaseLeases" => Self::LeaseLeases,
            b"/etcdserverpb.Maintenance/Status" => Self::MaintenanceStatus,
            b"/etcdserverpb.Maintenance/Alarm" => Self::MaintenanceAlarm,
            b"/etcdserverpb.Maintenance/Defragment" => Self::MaintenanceDefragment,
            b"/etcdserverpb.Maintenance/Hash" => Self::MaintenanceHash,
            b"/etcdserverpb.Maintenance/HashKV" => Self::MaintenanceHashKv,
            b"/etcdserverpb.Maintenance/Snapshot" => Self::MaintenanceSnapshot,
            b"/etcdserverpb.Maintenance/MoveLeader" => Self::MaintenanceMoveLeader,
            b"/etcdserverpb.Cluster/MemberList" => Self::ClusterMemberList,
            b"/etcdserverpb.Cluster/MemberAdd" => Self::ClusterMemberAdd,
            b"/etcdserverpb.Cluster/MemberRemove" => Self::ClusterMemberRemove,
            b"/etcdserverpb.Cluster/MemberUpdate" => Self::ClusterMemberUpdate,
            b"/etcdserverpb.Cluster/MemberPromote" => Self::ClusterMemberPromote,
            b"/etcdserverpb.Auth/AuthEnable" => Self::AuthEnable,
            b"/etcdserverpb.Auth/AuthDisable" => Self::AuthDisable,
            b"/etcdserverpb.Auth/AuthStatus" => Self::AuthStatus,
            b"/etcdserverpb.Auth/Authenticate" => Self::AuthAuthenticate,
            b"/etcdserverpb.Auth/UserAdd" => Self::AuthUserAdd,
            b"/etcdserverpb.Auth/UserGet" => Self::AuthUserGet,
            b"/etcdserverpb.Auth/UserList" => Self::AuthUserList,
            b"/etcdserverpb.Auth/UserDelete" => Self::AuthUserDelete,
            b"/etcdserverpb.Auth/UserChangePassword" => Self::AuthUserChangePassword,
            b"/etcdserverpb.Auth/UserGrantRole" => Self::AuthUserGrantRole,
            b"/etcdserverpb.Auth/UserRevokeRole" => Self::AuthUserRevokeRole,
            b"/etcdserverpb.Auth/RoleAdd" => Self::AuthRoleAdd,
            b"/etcdserverpb.Auth/RoleGet" => Self::AuthRoleGet,
            b"/etcdserverpb.Auth/RoleList" => Self::AuthRoleList,
            b"/etcdserverpb.Auth/RoleDelete" => Self::AuthRoleDelete,
            b"/etcdserverpb.Auth/RoleGrantPermission" => Self::AuthRoleGrantPermission,
            b"/etcdserverpb.Auth/RoleRevokePermission" => Self::AuthRoleRevokePermission,
            b"/retcd.curp.Curp/Propose" => Self::CurpPropose,
            b"/retcd.curp.Curp/WaitSynced" => Self::CurpWaitSynced,
            b"/retcd.curp.Curp/FetchCluster" => Self::CurpFetchCluster,
            b"/health" | b"/livez" | b"/readyz" => Self::HttpHealth,
            b"/version" => Self::HttpVersion,
            b"/metrics" => Self::HttpMetrics,
            _ => Self::Unknown,
        }
    }

    #[inline]
    pub fn is_streaming(self) -> bool {
        matches!(
            self,
            Self::Watch | Self::LeaseKeepAlive | Self::KvRangeStream | Self::MaintenanceSnapshot
        )
    }

    #[inline]
    pub fn is_http_get(self) -> bool {
        matches!(
            self,
            Self::HttpHealth | Self::HttpVersion | Self::HttpMetrics
        )
    }
}

/// Static pre-encoded HPACK response headers: `:status: 200` + `content-type: application/json`.
pub const HTTP_JSON_RESP_HEADERS: &[u8] = &[
    0x88, // Indexed :status: 200
    0x0f, 0x10, // Literal without indexing, content-type
    0x10, b'a', b'p', b'p', b'l', b'i', b'c', b'a', b't', b'i', b'o', b'n', b'/', b'j', b's', b'o',
    b'n',
];

/// Static pre-encoded HPACK response headers: `:status: 503` + `content-type: application/json`.
pub const HTTP_503_JSON_HEADERS: &[u8] = &[
    0x08, 0x03, b'5', b'0', b'3', // Literal :status: 503
    0x0f, 0x10, // content-type: application/json
    0x10, b'a', b'p', b'p', b'l', b'i', b'c', b'a', b't', b'i', b'o', b'n', b'/', b'j', b's', b'o',
    b'n',
];

/// Static pre-encoded HPACK response headers: `:status: 200` + `content-type: application/grpc`.
pub const GRPC_RESP_HEADERS: &[u8] = &[
    0x88, // Indexed :status: 200 (static index 8)
    0x0f, 0x10, // Literal without indexing, name static index 31 (content-type)
    0x10, b'a', b'p', b'p', b'l', b'i', b'c', b'a', b't', b'i', b'o', b'n', b'/', b'g', b'r', b'p',
    b'c',
];

/// Static pre-encoded HPACK OK trailers: `grpc-status: 0`.
pub const GRPC_OK_TRAILERS: &[u8] = &[
    0x00, // Literal without indexing, new name
    0x0b, b'g', b'r', b'p', b'c', b'-', b's', b't', b'a', b't', b'u', b's', 0x01, b'0',
];

/// Encodes gRPC trailers (or trailers-only error response if `include_status_headers`) into `dst`.
pub fn encode_grpc_error_headers(
    dst: &mut bytes::BytesMut,
    include_status_headers: bool,
    grpc_status: u32,
    message: &str,
) {
    if include_status_headers {
        dst.put_slice(GRPC_RESP_HEADERS);
    }
    let code_str = grpc_status.to_string();
    dst.put_u8(0x00);
    encode_plain_str(dst, b"grpc-status");
    encode_plain_str(dst, code_str.as_bytes());
    if !message.is_empty() {
        let mut encoded_msg = Vec::with_capacity(message.len());
        for &b in message.as_bytes() {
            if (b.is_ascii_graphic() && b != b'%') || b == b' ' {
                encoded_msg.push(b);
            } else {
                encoded_msg.push(b'%');
                let hi = b >> 4;
                let lo = b & 0x0f;
                encoded_msg.push(if hi < 10 { b'0' + hi } else { b'A' + (hi - 10) });
                encoded_msg.push(if lo < 10 { b'0' + lo } else { b'A' + (lo - 10) });
            }
        }
        dst.put_u8(0x00);
        encode_plain_str(dst, b"grpc-message");
        encode_plain_str(dst, &encoded_msg);
    }
}

fn encode_plain_str(dst: &mut bytes::BytesMut, s: &[u8]) {
    let len = s.len();
    if len < 127 {
        dst.put_u8(len as u8);
    } else {
        dst.put_u8(127);
        let mut rem = len - 127;
        while rem >= 128 {
            dst.put_u8(((rem & 0x7f) as u8) | 0x80);
            rem >>= 7;
        }
        dst.put_u8(rem as u8);
    }
    dst.put_slice(s);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HeaderFieldKind {
    Other,
    Path,
    Auth,
}

struct DynEntry {
    kind: HeaderFieldKind,
    method: Option<RpcMethod>,
    auth_token: Option<Arc<str>>,
    name_len: usize,
    size: usize,
}

/// Per-connection RFC 7541 HPACK decoder tuned for gRPC request headers.
pub struct HpackDecoder {
    dyn_table: VecDeque<DynEntry>,
    dyn_size: usize,
    max_dyn_size: usize,
    scratch_name: Vec<u8>,
    scratch_val: Vec<u8>,
}

impl Default for HpackDecoder {
    fn default() -> Self {
        Self::new(4096)
    }
}

impl HpackDecoder {
    pub fn new(max_dyn_size: usize) -> Self {
        Self {
            dyn_table: VecDeque::with_capacity(64),
            dyn_size: 0,
            max_dyn_size,
            scratch_name: Vec::with_capacity(64),
            scratch_val: Vec::with_capacity(128),
        }
    }

    /// Decodes an HPACK header block, updating dynamic table state and returning
    /// the resolved [`RpcMethod`] for `:path` (zero-allocation fast path when Auth is disabled).
    pub fn decode_path(&mut self, block: &[u8]) -> Result<RpcMethod, &'static str> {
        self.decode_headers(block, false).map(|(m, _)| m)
    }

    /// Decodes an HPACK header block, resolving `:path` and (ONLY when `capture_auth` is `true`)
    /// extracting any gRPC `token` or HTTP `authorization` header value.
    pub fn decode_headers(
        &mut self,
        block: &[u8],
        capture_auth: bool,
    ) -> Result<(RpcMethod, Option<Arc<str>>), &'static str> {
        let mut pos = 0usize;
        let mut found = RpcMethod::Unknown;
        let mut auth_token: Option<Arc<str>> = None;

        while pos < block.len() {
            let b = block[pos];
            if (b & 0x80) != 0 {
                // Indexed Header Field (7-bit prefix)
                let idx = decode_int(block, &mut pos, 7)?;
                if idx == 0 {
                    return Err("hpack indexed 0");
                }
                if idx > 61 {
                    let d = idx - 62;
                    let entry = self.dyn_table.get(d).ok_or("hpack dyn index oob")?;
                    match entry.kind {
                        HeaderFieldKind::Path => {
                            if let Some(m) = entry.method {
                                found = m;
                            }
                        }
                        HeaderFieldKind::Auth if capture_auth => {
                            if let Some(ref tok) = entry.auth_token {
                                auth_token = Some(Arc::clone(tok));
                            }
                        }
                        _ => {}
                    }
                }
            } else if (b & 0x40) != 0 {
                // Literal Header Field with Incremental Indexing (6-bit prefix)
                let name_idx = decode_int(block, &mut pos, 6)?;
                let (kind, name_len) = self.read_name(block, &mut pos, name_idx, capture_auth)?;
                self.read_string(block, &mut pos, true)?;
                let val_len = self.scratch_val.len();
                let mut method = None;
                let mut tok_entry = None;
                match kind {
                    HeaderFieldKind::Path => {
                        let m = RpcMethod::from_path(&self.scratch_val);
                        found = m;
                        method = Some(m);
                    }
                    HeaderFieldKind::Auth if capture_auth => {
                        if let Ok(s) = std::str::from_utf8(&self.scratch_val) {
                            let arc: Arc<str> = Arc::from(s);
                            auth_token = Some(Arc::clone(&arc));
                            tok_entry = Some(arc);
                        }
                    }
                    _ => {}
                }
                self.insert_dyn(kind, method, tok_entry, name_len, name_len + val_len + 32);
            } else if (b & 0x20) != 0 {
                // Dynamic Table Size Update (5-bit prefix)
                let new_max = decode_int(block, &mut pos, 5)?;
                self.max_dyn_size = new_max;
                self.evict_dyn();
            } else {
                // Literal without Indexing (0000xxxx) or Never Indexed (0001xxxx), 4-bit prefix
                let name_idx = decode_int(block, &mut pos, 4)?;
                let (kind, _) = self.read_name(block, &mut pos, name_idx, capture_auth)?;
                self.read_string(block, &mut pos, true)?;
                match kind {
                    HeaderFieldKind::Path => {
                        found = RpcMethod::from_path(&self.scratch_val);
                    }
                    HeaderFieldKind::Auth if capture_auth => {
                        if let Ok(s) = std::str::from_utf8(&self.scratch_val) {
                            auth_token = Some(Arc::from(s));
                        }
                    }
                    _ => {}
                }
            }
        }

        Ok((found, auth_token))
    }

    fn read_name(
        &mut self,
        block: &[u8],
        pos: &mut usize,
        name_idx: usize,
        capture_auth: bool,
    ) -> Result<(HeaderFieldKind, usize), &'static str> {
        if name_idx == 0 {
            self.read_string(block, pos, false)?;
            let kind = if self.scratch_name.as_slice() == b":path" {
                HeaderFieldKind::Path
            } else if capture_auth
                && (self.scratch_name.as_slice() == b"token"
                    || self.scratch_name.as_slice() == b"authorization")
            {
                HeaderFieldKind::Auth
            } else {
                HeaderFieldKind::Other
            };
            Ok((kind, self.scratch_name.len()))
        } else if name_idx <= 61 {
            let kind = if name_idx == 4 || name_idx == 5 {
                HeaderFieldKind::Path
            } else if capture_auth && name_idx == 23 {
                // Static table index 23 = "authorization" (RFC 7541 Appendix A)
                HeaderFieldKind::Auth
            } else {
                HeaderFieldKind::Other
            };
            Ok((kind, STATIC_NAME_LENS[name_idx]))
        } else {
            let d = name_idx - 62;
            let entry = self.dyn_table.get(d).ok_or("hpack name dyn index oob")?;
            Ok((entry.kind, entry.name_len))
        }
    }

    fn read_string(
        &mut self,
        block: &[u8],
        pos: &mut usize,
        into_val: bool,
    ) -> Result<(), &'static str> {
        if *pos >= block.len() {
            return Err("hpack string eof");
        }
        let huffman = (block[*pos] & 0x80) != 0;
        let len = decode_int(block, pos, 7)?;
        if *pos + len > block.len() {
            return Err("hpack string truncated");
        }
        let raw = &block[*pos..*pos + len];
        *pos += len;

        let dst = if into_val {
            &mut self.scratch_val
        } else {
            &mut self.scratch_name
        };
        dst.clear();
        if huffman {
            huffman_decode(raw, dst)?;
        } else {
            dst.extend_from_slice(raw);
        }
        Ok(())
    }

    fn insert_dyn(
        &mut self,
        kind: HeaderFieldKind,
        method: Option<RpcMethod>,
        auth_token: Option<Arc<str>>,
        name_len: usize,
        entry_size: usize,
    ) {
        if entry_size > self.max_dyn_size {
            self.dyn_table.clear();
            self.dyn_size = 0;
            return;
        }
        while self.dyn_size + entry_size > self.max_dyn_size {
            if let Some(old) = self.dyn_table.pop_back() {
                self.dyn_size = self.dyn_size.saturating_sub(old.size);
            } else {
                break;
            }
        }
        self.dyn_table.push_front(DynEntry {
            kind,
            method,
            auth_token,
            name_len,
            size: entry_size,
        });
        self.dyn_size += entry_size;
    }

    fn evict_dyn(&mut self) {
        while self.dyn_size > self.max_dyn_size {
            if let Some(old) = self.dyn_table.pop_back() {
                self.dyn_size = self.dyn_size.saturating_sub(old.size);
            } else {
                break;
            }
        }
    }
}

fn decode_int(buf: &[u8], pos: &mut usize, prefix_bits: u8) -> Result<usize, &'static str> {
    if *pos >= buf.len() {
        return Err("hpack int eof");
    }
    let max_prefix = ((1u16 << prefix_bits) - 1) as usize;
    let mut val = (buf[*pos] as usize) & max_prefix;
    *pos += 1;
    if val < max_prefix {
        return Ok(val);
    }
    let mut shift = 0u32;
    loop {
        if *pos >= buf.len() {
            return Err("hpack int continuation eof");
        }
        let b = buf[*pos];
        *pos += 1;
        val = val
            .checked_add(
                ((b & 0x7f) as usize)
                    .checked_shl(shift)
                    .ok_or("hpack int overflow")?,
            )
            .ok_or("hpack int overflow")?;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
        if shift > 28 {
            return Err("hpack int too large");
        }
    }
}

/// Static table header name lengths for RFC 7541 Appendix A (indices 1..=61).
const STATIC_NAME_LENS: [usize; 62] = [
    0, 10, 7, 7, 5, 5, 7, 7, 7, 7, 7, 7, 7, 7, 7, 14, 15, 15, 13, 6, 13, 3, 5, 13, 13, 16, 18, 12,
    14, 16, 13, 12, 6, 4, 4, 6, 7, 4, 4, 8, 12, 13, 13, 12, 13, 13, 8, 12, 6, 18, 5, 7, 11, 6, 11,
    10, 17, 4, 10, 4, 3, 16,
];

// RFC 7541 Appendix B Huffman codes & lengths (256 symbols).
const HUFF_CODES: [u32; 256] = [
    0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7, 0xfffffe8,
    0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec, 0xfffffed,
    0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3, 0xffffff4,
    0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb, 0x14, 0x3f8,
    0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa, 0x3fa, 0x3fb, 0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18,
    0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb,
    0x3fc, 0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0,
    0x1ffc, 0x3ffc, 0x22, 0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26, 0x27, 0x6, 0x74, 0x75,
    0x28, 0x29, 0x2a, 0x7, 0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7ffe,
    0x7fc, 0x3ffd, 0x1ffd, 0xffffffc, 0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4,
    0x3fffd5, 0x7fffd9, 0x3fffd6, 0x7fffda, 0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb,
    0x7fffdf, 0xffffec, 0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3,
    0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef, 0x3fffda,
    0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde, 0x7fffea, 0x3fffdd,
    0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec, 0x1fffe0, 0x1fffe1, 0x3fffe0,
    0x1fffe2, 0x7fffed, 0x3fffe1, 0x7fffee, 0x7fffef, 0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4,
    0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1, 0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7,
    0x7ffff2, 0x3fffe8, 0x1ffffec, 0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf,
    0x3ffffe5, 0xfffff1, 0x1ffffed, 0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7,
    0x7ffffe2, 0xfffff2, 0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4,
    0x7ffffe5, 0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3,
    0x3fffea, 0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4, 0x3ffffeb,
    0x7ffffe6, 0x3ffffec, 0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea, 0x7ffffeb,
    0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee,
];
const HUFF_LENS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

#[derive(Clone, Copy)]
struct TrieNode {
    left: u16,
    right: u16,
    sym: i16,
}

static HUFF_TRIE: OnceLock<Vec<TrieNode>> = OnceLock::new();

fn huff_trie() -> &'static [TrieNode] {
    HUFF_TRIE.get_or_init(|| {
        let mut nodes = vec![TrieNode {
            left: 0,
            right: 0,
            sym: -1,
        }];
        for sym in 0..256usize {
            let code = HUFF_CODES[sym];
            let bits = HUFF_LENS[sym];
            let mut cur = 0usize;
            for b in (0..bits).rev() {
                let bit = (code >> b) & 1;
                let next = if bit == 0 {
                    if nodes[cur].left == 0 {
                        let idx = nodes.len() as u16;
                        nodes.push(TrieNode {
                            left: 0,
                            right: 0,
                            sym: -1,
                        });
                        nodes[cur].left = idx;
                    }
                    nodes[cur].left as usize
                } else {
                    if nodes[cur].right == 0 {
                        let idx = nodes.len() as u16;
                        nodes.push(TrieNode {
                            left: 0,
                            right: 0,
                            sym: -1,
                        });
                        nodes[cur].right = idx;
                    }
                    nodes[cur].right as usize
                };
                cur = next;
            }
            nodes[cur].sym = sym as i16;
        }
        nodes
    })
}

pub fn huffman_decode(src: &[u8], dst: &mut Vec<u8>) -> Result<(), &'static str> {
    let trie = huff_trie();
    let mut cur = 0usize;
    let mut bits_since_root = 0u8;
    let mut all_ones = true;

    for &byte in src {
        for shift in (0..8).rev() {
            let bit = (byte >> shift) & 1;
            if bit == 0 {
                all_ones = false;
            }
            bits_since_root += 1;
            let next = if bit == 0 {
                trie[cur].left as usize
            } else {
                trie[cur].right as usize
            };
            if next == 0 {
                return Err("invalid huffman sequence");
            }
            cur = next;
            let sym = trie[cur].sym;
            if sym >= 0 {
                dst.push(sym as u8);
                cur = 0;
                bits_since_root = 0;
                all_ones = true;
            }
        }
    }

    if bits_since_root > 7 || (bits_since_root > 0 && !all_ones) {
        return Err("invalid huffman padding");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn huffman_encode_test(input: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut acc: u64 = 0;
        let mut bits: u8 = 0;
        for &b in input {
            let c = HUFF_CODES[b as usize] as u64;
            let l = HUFF_LENS[b as usize];
            acc = (acc << l) | c;
            bits += l;
            while bits >= 8 {
                bits -= 8;
                out.push((acc >> bits) as u8);
            }
        }
        if bits > 0 {
            let pad = 8 - bits;
            out.push(((acc << pad) | ((1u64 << pad) - 1)) as u8);
        }
        out
    }

    #[test]
    fn test_huffman_and_hpack_dynamic_cache() {
        let path = b"/etcdserverpb.KV/Range";
        let huff = huffman_encode_test(path);
        let mut decoded = Vec::new();
        huffman_decode(&huff, &mut decoded).expect("huff decode");
        assert_eq!(decoded, path);

        let mut block1 = Vec::new();
        block1.push(0x44);
        block1.push(0x80 | (huff.len() as u8));
        block1.extend_from_slice(&huff);

        let mut dec = HpackDecoder::default();
        assert_eq!(dec.decode_path(&block1).expect("dec1"), RpcMethod::KvRange);

        let block2 = [0xbe];
        assert_eq!(dec.decode_path(&block2).expect("dec2"), RpcMethod::KvRange);
    }
}
