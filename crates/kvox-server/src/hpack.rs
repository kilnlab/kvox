//! Strictly RFC 7541-compliant HPACK decoder & zero-allocation gRPC header/trailer encoder.
//!
//! Design highlights:
//! - Full RFC 7541 static table (61 entries), dynamic table with exact 32-byte entry overhead,
//!   strict dynamic table size update ordering & `SETTINGS_HEADER_TABLE_SIZE` bounds, and complete
//!   canonical Huffman decoding with strict EOS & trailing-padding validation.
//! - Full RFC 7540 §8.1.2 header validation (lowercase ASCII names, pseudo-header placement,
//!   duplicates, forbidden connection-specific headers, `te: trailers`, `content-length`, and
//!   `MAX_HEADER_LIST_SIZE`).
//! - Caches pre-classified [`HeaderHint`] metadata directly inside dynamic table entries so
//!   steady-state gRPC streams resolve `:path`, `:method`, `content-type`, `te`, and `token`
//!   via an O(1) indexed lookup with zero per-RPC `HeaderMap` allocations.
//! - Pre-encoded static gRPC response header (`:status: 200`, `content-type: application/grpc`)
//!   and OK trailer (`grpc-status: 0`) wire slices for zero-allocation frame emission.

use std::collections::VecDeque;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use http::{HeaderMap, StatusCode};
use tonic::Status;

use crate::h2grpc::{parse_grpc_timeout, FastKvMethod};

/// Default RFC 7541 dynamic table maximum size (`SETTINGS_HEADER_TABLE_SIZE`).
pub const DEFAULT_HPACK_TABLE_SIZE: usize = 4096;

/// Pre-encoded HTTP/2 HPACK block for gRPC OK response headers (literal without indexing).
pub const GRPC_OK_HEADERS_BLOCK: &[u8] = &[
    0x88, // :status: 200
    0x0f, 0x10, // literal without indexing, name index 31 (content-type)
    16,   // value len = 16 (uncompressed)
    b'a', b'p', b'p', b'l', b'i', b'c', b'a', b't', b'i', b'o', b'n', b'/', b'g', b'r', b'p', b'c',
];

/// Pre-encoded HTTP/2 HPACK block for gRPC OK trailers (literal without indexing).
pub const GRPC_OK_TRAILERS_BLOCK: &[u8] = &[
    0x00, // literal without indexing, new name
    11,   // name len = 11
    b'g', b'r', b'p', b'c', b'-', b's', b't', b'a', b't', b'u', b's', // "grpc-status"
    1,    // value len = 1
    b'0', // "0"
];

/// Minimum peer `SETTINGS_HEADER_TABLE_SIZE` required to cache both
/// `content-type: application/grpc` (12+16+32=60B) and `grpc-status: 0` (11+1+32=44B) = 104B.
pub const GRPC_OK_PRIME_TABLE_BYTES: u32 = 104;

/// First-RPC priming HEADERS block (RFC 7541 §6.2.1): inserts `content-type: application/grpc`
/// into the peer's HPACK dynamic table (entry size 60B).
pub const GRPC_OK_HEADERS_PRIME: &[u8] = &[
    0x88, // :status: 200 (static index 8)
    0x5f, // literal with incremental indexing, static name index 31 (0x40 | 31)
    16,   // value len = 16
    b'a', b'p', b'p', b'l', b'i', b'c', b'a', b't', b'i', b'o', b'n', b'/', b'g', b'r', b'p', b'c',
];

/// First-RPC priming TRAILERS block (RFC 7541 §6.2.1): inserts `grpc-status: 0` (entry size 44B)
/// at dynamic index 62, shifting `content-type: application/grpc` to dynamic index 63.
pub const GRPC_OK_TRAILERS_PRIME: &[u8] = &[
    0x40, // literal with incremental indexing, new name
    11,   // name len = 11
    b'g', b'r', b'p', b'c', b'-', b's', b't', b'a', b't', b'u', b's', 1, // value len = 1
    b'0',
];

/// Steady-state indexed gRPC OK HEADERS block (2 bytes!):
/// `:status: 200` (static 8) + `content-type: application/grpc` (dynamic 63).
pub const GRPC_OK_HEADERS_INDEXED: &[u8] = &[0x88, 0xbf];

/// Steady-state indexed gRPC OK TRAILERS block (1 byte!):
/// `grpc-status: 0` (dynamic 62).
pub const GRPC_OK_TRAILERS_INDEXED: &[u8] = &[0xbe];

/// Encodes an RFC 7541 §6.3 Dynamic Table Size Update integer (3-bit prefix `001`, 5-bit value).
#[inline]
pub fn encode_hpack_table_size_update(dst: &mut BytesMut, max_size: u32) {
    if max_size < 31 {
        dst.put_u8(0x20 | (max_size as u8));
        return;
    }
    dst.put_u8(0x3f);
    let mut rem = max_size - 31;
    while rem >= 128 {
        dst.put_u8(((rem & 0x7f) as u8) | 0x80);
        rem >>= 7;
    }
    dst.put_u8(rem as u8);
}

/// Pre-encoded HTTP/2 HPACK block for `200 OK` + `content-type: application/json` (probes).
pub const HTTP_200_JSON_PREFIX: &[u8] = &[
    0x88, // :status: 200
    0x0f, 0x10, 16, b'a', b'p', b'p', b'l', b'i', b'c', b'a', b't', b'i', b'o', b'n', b'/', b'j',
    b's', b'o', b'n',
];

/// HPACK / HTTP/2 header validation error with exact RFC 7540 error semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HpackError {
    /// RFC 7541 / RFC 7540 §4.3 `COMPRESSION_ERROR` (connection error `0x09`).
    Compression(&'static str),
    /// RFC 7540 §8.1.2 malformed request/trailer header (`PROTOCOL_ERROR`, `0x01`).
    Protocol(&'static str),
    /// Exceeded advertised `SETTINGS_MAX_HEADER_LIST_SIZE`.
    HeaderListTooLarge,
}

/// Fast-path HTTP method classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MethodKind {
    Post,
    Get,
    Head,
    Other,
}

/// Pre-classified header hint stored inside HPACK dynamic table entries to avoid repeated
/// string matching on steady-state indexed lookups.
#[derive(Debug, Clone)]
enum HeaderHint {
    Method(MethodKind),
    Scheme(bool), // true = https, false = http/other
    Path {
        fast_kv: Option<FastKvMethod>,
        is_watch: bool,
    },
    Authority,
    ContentTypeGrpc,
    TeTrailers,
    GrpcEncodingIdentity,
    GrpcEncodingOther,
    HasLeaderTrue,
    HasLeaderOther,
    GrpcTimeout(Option<Duration>),
    AuthToken(Arc<str>),
    ContentLength(Option<u64>),
    Regular,
}

/// Reusable decoded request header summary for a single HTTP/2 stream.
///
/// On the hot unary KV path (`Range`/`Put`/`DeleteRange`/`Txn`, uncompressed), `raw_headers`
/// stays empty — zero `HeaderMap` / `Vec` allocations per RPC!
#[derive(Debug)]
pub struct DecodedHeaders {
    pub method: MethodKind,
    pub method_raw: Vec<u8>,
    pub scheme_https: bool,
    pub scheme_raw: Vec<u8>,
    pub path: Vec<u8>,
    pub authority: Vec<u8>,
    pub(crate) fast_kv: Option<FastKvMethod>,
    pub is_watch: bool,
    pub is_grpc_content_type: bool,
    pub has_leader: bool,
    pub timeout_present: bool,
    pub timeout: Option<Duration>,
    pub non_identity_encoding: bool,
    pub grpc_encoding: Vec<u8>,
    pub grpc_accept_encoding: Vec<u8>,
    pub auth_token: Option<Arc<str>>,
    pub content_length: Option<u64>,
    /// Populated ONLY for non-fast-path streams that bridge into `tonic::Routes`.
    pub extra_headers: Vec<(Bytes, Bytes)>,
}

impl Default for DecodedHeaders {
    fn default() -> Self {
        Self {
            method: MethodKind::Other,
            method_raw: Vec::with_capacity(8),
            scheme_https: false,
            scheme_raw: Vec::with_capacity(8),
            path: Vec::with_capacity(64),
            authority: Vec::with_capacity(32),
            fast_kv: None,
            is_watch: false,
            is_grpc_content_type: false,
            has_leader: false,
            timeout_present: false,
            timeout: None,
            non_identity_encoding: false,
            grpc_encoding: Vec::new(),
            grpc_accept_encoding: Vec::new(),
            auth_token: None,
            content_length: None,
            extra_headers: Vec::new(),
        }
    }
}

impl DecodedHeaders {
    #[inline]
    pub fn reset(&mut self) {
        self.method = MethodKind::Other;
        self.method_raw.clear();
        self.scheme_https = false;
        self.scheme_raw.clear();
        self.path.clear();
        self.authority.clear();
        self.fast_kv = None;
        self.is_watch = false;
        self.is_grpc_content_type = false;
        self.has_leader = false;
        self.timeout_present = false;
        self.timeout = None;
        self.non_identity_encoding = false;
        self.grpc_encoding.clear();
        self.grpc_accept_encoding.clear();
        self.auth_token = None;
        self.content_length = None;
        self.extra_headers.clear();
    }

    /// Returns true if this request can stay on the zero-alloc connection-owned fast path
    /// (uncompressed KV unary RPC or native Watch or HTTP GET/HEAD probe) without capturing
    /// arbitrary custom headers for `tonic::Routes`.
    #[inline]
    fn needs_extra_headers(&self) -> bool {
        self.non_identity_encoding
            || (self.fast_kv.is_none()
                && !self.is_watch
                && !matches!(self.method, MethodKind::Get | MethodKind::Head))
    }
}

struct DynEntry {
    name: Bytes,
    value: Bytes,
    hint: HeaderHint,
    size: usize,
}

/// Strictly RFC 7541-compliant per-connection HPACK decoder.
pub struct HpackDecoder {
    dyn_table: VecDeque<DynEntry>,
    dyn_size: usize,
    max_dyn_size: usize,
    settings_max_table_size: usize,
    scratch_name: Vec<u8>,
    scratch_val: Vec<u8>,
}

impl Default for HpackDecoder {
    fn default() -> Self {
        Self::new(DEFAULT_HPACK_TABLE_SIZE)
    }
}

impl HpackDecoder {
    pub fn new(settings_max_table_size: usize) -> Self {
        Self {
            dyn_table: VecDeque::with_capacity(64),
            dyn_size: 0,
            max_dyn_size: settings_max_table_size,
            settings_max_table_size,
            scratch_name: Vec::with_capacity(128),
            scratch_val: Vec::with_capacity(256),
        }
    }

    /// Decodes a complete HPACK header block (after reassembling any `CONTINUATION` frames),
    /// strictly enforcing RFC 7541 dynamic table rules and RFC 7540 §8.1.2 request/trailer
    /// validity rules.
    ///
    /// Note: HPACK dynamic table updates MUST complete even if a stream-level HTTP validation
    /// error (`HpackError::Protocol` or `HpackError::HeaderListTooLarge`) occurs, so the
    /// connection's HPACK compression state never desynchronizes on stream errors.
    pub fn decode_block(
        &mut self,
        block: &[u8],
        is_trailer: bool,
        max_header_list_size: usize,
        out: &mut DecodedHeaders,
    ) -> Result<(), HpackError> {
        if !is_trailer {
            out.reset();
        }
        let mut pos = 0usize;
        let mut seen_header_field = false;
        let mut seen_regular_header = false;
        let mut seen_method = false;
        let mut seen_scheme = false;
        let mut seen_path = false;
        let mut seen_authority = false;
        let mut header_list_size: usize = 0;
        // Track first stream-level protocol/size error while still decoding the rest of the
        // HPACK block so dynamic table state stays 100% synchronized with the peer!
        let mut deferred_stream_err: Option<HpackError> = None;

        while pos < block.len() {
            let b = block[pos];
            if (b & 0x80) != 0 {
                // 6.1 Indexed Header Field Representation
                seen_header_field = true;
                let idx = decode_int(block, &mut pos, 7)?;
                if idx == 0 {
                    return Err(HpackError::Compression("indexed header field index 0"));
                }
                if idx <= STATIC_TABLE.len() {
                    let (name, val) = STATIC_TABLE[idx - 1];
                    header_list_size = header_list_size.saturating_add(name.len() + val.len() + 32);
                    if header_list_size > max_header_list_size && deferred_stream_err.is_none() {
                        deferred_stream_err = Some(HpackError::HeaderListTooLarge);
                    }
                    if deferred_stream_err.is_none() {
                        if let Err(e) = apply_static_indexed(
                            idx,
                            name,
                            val,
                            is_trailer,
                            &mut seen_regular_header,
                            &mut seen_method,
                            &mut seen_scheme,
                            &mut seen_path,
                            &mut seen_authority,
                            out,
                        ) {
                            deferred_stream_err = Some(e);
                        }
                    }
                } else {
                    let dyn_idx = idx - STATIC_TABLE.len() - 1;
                    let Some(entry) = self.dyn_table.get(dyn_idx) else {
                        return Err(HpackError::Compression("dynamic table index out of range"));
                    };
                    header_list_size = header_list_size.saturating_add(entry.size);
                    if header_list_size > max_header_list_size && deferred_stream_err.is_none() {
                        deferred_stream_err = Some(HpackError::HeaderListTooLarge);
                    }
                    if deferred_stream_err.is_none() {
                        if let Err(e) = apply_dyn_entry(
                            entry,
                            is_trailer,
                            &mut seen_regular_header,
                            &mut seen_method,
                            &mut seen_scheme,
                            &mut seen_path,
                            &mut seen_authority,
                            out,
                        ) {
                            deferred_stream_err = Some(e);
                        }
                    }
                }
            } else if (b & 0xe0) == 0x20 {
                // 6.3 Dynamic Table Size Update (MUST precede all header fields in this block!)
                if seen_header_field {
                    return Err(HpackError::Compression(
                        "dynamic table size update after header field",
                    ));
                }
                let new_size = decode_int(block, &mut pos, 5)?;
                if new_size > self.settings_max_table_size {
                    return Err(HpackError::Compression(
                        "dynamic table size update exceeds SETTINGS_HEADER_TABLE_SIZE",
                    ));
                }
                self.max_dyn_size = new_size;
                self.evict_dyn();
            } else {
                // 6.2 Literal Header Field Representation
                seen_header_field = true;
                let (indexing, prefix_bits) = if (b & 0xc0) == 0x40 {
                    (true, 6u8)
                } else {
                    (false, 4u8)
                };
                let name_idx = decode_int(block, &mut pos, prefix_bits)?;

                // Decode header name into `self.scratch_name` (or reference static/dyn name).
                let name_from_index = name_idx > 0;
                self.scratch_name.clear();
                if name_from_index {
                    if name_idx <= STATIC_TABLE.len() {
                        self.scratch_name
                            .extend_from_slice(STATIC_TABLE[name_idx - 1].0);
                    } else {
                        let dyn_idx = name_idx - STATIC_TABLE.len() - 1;
                        let Some(entry) = self.dyn_table.get(dyn_idx) else {
                            return Err(HpackError::Compression(
                                "literal name dynamic index out of range",
                            ));
                        };
                        self.scratch_name.extend_from_slice(&entry.name);
                    }
                } else {
                    decode_hpack_string(block, &mut pos, &mut self.scratch_name)?;
                }

                // Decode header value into `self.scratch_val`.
                self.scratch_val.clear();
                decode_hpack_string(block, &mut pos, &mut self.scratch_val)?;

                let entry_size = self
                    .scratch_name
                    .len()
                    .saturating_add(self.scratch_val.len())
                    .saturating_add(32);
                header_list_size = header_list_size.saturating_add(entry_size);
                if header_list_size > max_header_list_size && deferred_stream_err.is_none() {
                    deferred_stream_err = Some(HpackError::HeaderListTooLarge);
                }

                let mut hint_opt: Option<HeaderHint> = None;
                if deferred_stream_err.is_none() {
                    match apply_raw_header(
                        &self.scratch_name,
                        &self.scratch_val,
                        is_trailer,
                        &mut seen_regular_header,
                        &mut seen_method,
                        &mut seen_scheme,
                        &mut seen_path,
                        &mut seen_authority,
                        out,
                    ) {
                        Ok(hint) => {
                            hint_opt = Some(hint);
                        }
                        Err(e) => {
                            deferred_stream_err = Some(e);
                        }
                    }
                }

                if indexing {
                    let hint = hint_opt
                        .unwrap_or_else(|| classify_header(&self.scratch_name, &self.scratch_val));
                    let name_bytes = Bytes::copy_from_slice(&self.scratch_name);
                    let val_bytes = Bytes::copy_from_slice(&self.scratch_val);
                    self.insert_dyn(name_bytes, val_bytes, hint, entry_size);
                }
            }
        }

        if let Some(err) = deferred_stream_err {
            return Err(err);
        }

        if !is_trailer {
            // RFC 7540 §8.1.2.3: All HTTP/2 requests MUST include `:method`, `:scheme`, and `:path`
            // (except CONNECT which omits `:scheme` and `:path`, not used by gRPC/HTTP probes).
            if !seen_method || !seen_scheme || !seen_path {
                return Err(HpackError::Protocol("missing mandatory pseudo-header"));
            }
            if out.path.is_empty() {
                return Err(HpackError::Protocol("empty :path pseudo-header"));
            }
        }
        Ok(())
    }

    fn insert_dyn(&mut self, name: Bytes, value: Bytes, hint: HeaderHint, entry_size: usize) {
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
            name,
            value,
            hint,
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

#[inline]
fn validate_header_name(name: &[u8]) -> Result<bool, HpackError> {
    if name.is_empty() {
        return Err(HpackError::Protocol("empty header name"));
    }
    let is_pseudo = name[0] == b':';
    let start = usize::from(is_pseudo);
    if is_pseudo && name.len() == 1 {
        return Err(HpackError::Protocol("bare colon header name"));
    }
    for &c in &name[start..] {
        // RFC 7540 §8.1.2: field names MUST be lowercase ASCII token bytes (no uppercase, no ':',
        // no whitespace/control characters).
        if c.is_ascii_uppercase() || c <= 0x20 || c >= 0x7f || c == b':' {
            return Err(HpackError::Protocol("invalid or uppercase header name"));
        }
    }
    Ok(is_pseudo)
}

#[inline]
fn classify_fast_kv_bytes(path: &[u8]) -> Option<FastKvMethod> {
    match path {
        b"/etcdserverpb.KV/Range" => Some(FastKvMethod::Range),
        b"/etcdserverpb.KV/Put" => Some(FastKvMethod::Put),
        b"/etcdserverpb.KV/Txn" => Some(FastKvMethod::Txn),
        b"/etcdserverpb.KV/DeleteRange" => Some(FastKvMethod::DeleteRange),
        _ => None,
    }
}

#[inline]
fn classify_method(val: &[u8]) -> MethodKind {
    match val {
        b"POST" => MethodKind::Post,
        b"GET" => MethodKind::Get,
        b"HEAD" => MethodKind::Head,
        _ => MethodKind::Other,
    }
}

#[inline]
fn parse_u64_ascii(val: &[u8]) -> Option<u64> {
    if val.is_empty() {
        return None;
    }
    let mut acc: u64 = 0;
    for &b in val {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    Some(acc)
}

fn classify_header(name: &[u8], val: &[u8]) -> HeaderHint {
    match name {
        b":method" => HeaderHint::Method(classify_method(val)),
        b":scheme" => HeaderHint::Scheme(val == b"https"),
        b":path" => HeaderHint::Path {
            fast_kv: classify_fast_kv_bytes(val),
            is_watch: val == b"/etcdserverpb.Watch/Watch",
        },
        b":authority" => HeaderHint::Authority,
        b"content-type" if val.starts_with(b"application/grpc") => HeaderHint::ContentTypeGrpc,
        b"te" if val == b"trailers" => HeaderHint::TeTrailers,
        b"grpc-encoding" => {
            if val.eq_ignore_ascii_case(b"identity") {
                HeaderHint::GrpcEncodingIdentity
            } else {
                HeaderHint::GrpcEncodingOther
            }
        }
        b"hasleader" => {
            if val == b"true" {
                HeaderHint::HasLeaderTrue
            } else {
                HeaderHint::HasLeaderOther
            }
        }
        b"grpc-timeout" => {
            let parsed = std::str::from_utf8(val).ok().and_then(parse_grpc_timeout);
            HeaderHint::GrpcTimeout(parsed)
        }
        b"token" | b"authorization" => {
            if let Ok(s) = std::str::from_utf8(val) {
                HeaderHint::AuthToken(Arc::from(s))
            } else {
                HeaderHint::Regular
            }
        }
        b"content-length" => HeaderHint::ContentLength(parse_u64_ascii(val)),
        _ => HeaderHint::Regular,
    }
}

#[allow(clippy::too_many_arguments)]
#[inline]
fn apply_static_indexed(
    idx: usize,
    name: &'static [u8],
    val: &'static [u8],
    is_trailer: bool,
    seen_regular_header: &mut bool,
    seen_method: &mut bool,
    seen_scheme: &mut bool,
    seen_path: &mut bool,
    seen_authority: &mut bool,
    out: &mut DecodedHeaders,
) -> Result<(), HpackError> {
    match idx {
        // 1: :authority (empty value)
        1 => {
            if is_trailer || *seen_regular_header || *seen_authority {
                return Err(HpackError::Protocol("invalid :authority placement"));
            }
            *seen_authority = true;
            Ok(())
        }
        // 2: :method GET
        2 => {
            if is_trailer || *seen_regular_header || *seen_method {
                return Err(HpackError::Protocol("invalid :method placement"));
            }
            *seen_method = true;
            out.method = MethodKind::Get;
            Ok(())
        }
        // 3: :method POST
        3 => {
            if is_trailer || *seen_regular_header || *seen_method {
                return Err(HpackError::Protocol("invalid :method placement"));
            }
            *seen_method = true;
            out.method = MethodKind::Post;
            Ok(())
        }
        // 4: :path /
        4 => {
            if is_trailer || *seen_regular_header || *seen_path {
                return Err(HpackError::Protocol("invalid :path placement"));
            }
            *seen_path = true;
            out.path.clear();
            out.path.push(b'/');
            Ok(())
        }
        // 5: :path /index.html
        5 => {
            if is_trailer || *seen_regular_header || *seen_path {
                return Err(HpackError::Protocol("invalid :path placement"));
            }
            *seen_path = true;
            out.path.clear();
            out.path.extend_from_slice(b"/index.html");
            Ok(())
        }
        // 6: :scheme http
        6 => {
            if is_trailer || *seen_regular_header || *seen_scheme {
                return Err(HpackError::Protocol("invalid :scheme placement"));
            }
            *seen_scheme = true;
            out.scheme_https = false;
            Ok(())
        }
        // 7: :scheme https
        7 => {
            if is_trailer || *seen_regular_header || *seen_scheme {
                return Err(HpackError::Protocol("invalid :scheme placement"));
            }
            *seen_scheme = true;
            out.scheme_https = true;
            Ok(())
        }
        // 8..=14: :status (response-only pseudo-header -> invalid in client requests!)
        8..=14 => Err(HpackError::Protocol(
            "request contains :status pseudo-header",
        )),
        // 57: transfer-encoding (forbidden connection-specific header in HTTP/2!)
        57 => Err(HpackError::Protocol("forbidden transfer-encoding header")),
        _ => {
            *seen_regular_header = true;
            if !is_trailer && out.needs_extra_headers() {
                out.extra_headers
                    .push((Bytes::from_static(name), Bytes::from_static(val)));
            }
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[inline]
fn apply_dyn_entry(
    entry: &DynEntry,
    is_trailer: bool,
    seen_regular_header: &mut bool,
    seen_method: &mut bool,
    seen_scheme: &mut bool,
    seen_path: &mut bool,
    seen_authority: &mut bool,
    out: &mut DecodedHeaders,
) -> Result<(), HpackError> {
    match &entry.hint {
        HeaderHint::Method(mk) => {
            if is_trailer || *seen_regular_header || *seen_method {
                return Err(HpackError::Protocol("invalid :method placement"));
            }
            *seen_method = true;
            out.method = *mk;
            if *mk == MethodKind::Other {
                out.method_raw.clear();
                out.method_raw.extend_from_slice(&entry.value);
            }
            Ok(())
        }
        HeaderHint::Scheme(https) => {
            if is_trailer || *seen_regular_header || *seen_scheme {
                return Err(HpackError::Protocol("invalid :scheme placement"));
            }
            *seen_scheme = true;
            out.scheme_https = *https;
            if !*https && entry.value.as_ref() != b"http" {
                out.scheme_raw.clear();
                out.scheme_raw.extend_from_slice(&entry.value);
            }
            Ok(())
        }
        HeaderHint::Path { fast_kv, is_watch } => {
            if is_trailer || *seen_regular_header || *seen_path {
                return Err(HpackError::Protocol("invalid :path placement"));
            }
            if entry.value.is_empty() {
                return Err(HpackError::Protocol("empty :path"));
            }
            *seen_path = true;
            out.fast_kv = *fast_kv;
            out.is_watch = *is_watch;
            if fast_kv.is_none() {
                out.path.clear();
                out.path.extend_from_slice(&entry.value);
            } else {
                // Keep a tiny non-empty sentinel for fast-path :path validation without copying!
                out.path.clear();
                out.path.push(b'/');
            }
            Ok(())
        }
        HeaderHint::Authority => {
            if is_trailer || *seen_regular_header || *seen_authority {
                return Err(HpackError::Protocol("invalid :authority placement"));
            }
            *seen_authority = true;
            if out.needs_extra_headers() {
                out.authority.clear();
                out.authority.extend_from_slice(&entry.value);
            }
            Ok(())
        }
        HeaderHint::ContentTypeGrpc => {
            *seen_regular_header = true;
            out.is_grpc_content_type = true;
            if !is_trailer && out.needs_extra_headers() {
                out.extra_headers
                    .push((entry.name.clone(), entry.value.clone()));
            }
            Ok(())
        }
        HeaderHint::TeTrailers => {
            *seen_regular_header = true;
            if !is_trailer && out.needs_extra_headers() {
                out.extra_headers
                    .push((entry.name.clone(), entry.value.clone()));
            }
            Ok(())
        }
        HeaderHint::GrpcEncodingIdentity => {
            *seen_regular_header = true;
            Ok(())
        }
        HeaderHint::GrpcEncodingOther => {
            *seen_regular_header = true;
            out.non_identity_encoding = true;
            out.grpc_encoding.clear();
            out.grpc_encoding.extend_from_slice(&entry.value);
            if !is_trailer {
                out.extra_headers
                    .push((entry.name.clone(), entry.value.clone()));
            }
            Ok(())
        }
        HeaderHint::HasLeaderTrue => {
            *seen_regular_header = true;
            out.has_leader = true;
            if !is_trailer && out.needs_extra_headers() {
                out.extra_headers
                    .push((entry.name.clone(), entry.value.clone()));
            }
            Ok(())
        }
        HeaderHint::HasLeaderOther => {
            *seen_regular_header = true;
            Ok(())
        }
        HeaderHint::GrpcTimeout(parsed) => {
            *seen_regular_header = true;
            out.timeout_present = true;
            out.timeout = *parsed;
            Ok(())
        }
        HeaderHint::AuthToken(tok) => {
            *seen_regular_header = true;
            if entry.name.as_ref() == b"token" || out.auth_token.is_none() {
                out.auth_token = Some(Arc::clone(tok));
            }
            if !is_trailer && out.needs_extra_headers() {
                out.extra_headers
                    .push((entry.name.clone(), entry.value.clone()));
            }
            Ok(())
        }
        HeaderHint::ContentLength(parsed) => {
            *seen_regular_header = true;
            let Some(cl) = *parsed else {
                return Err(HpackError::Protocol("invalid content-length header"));
            };
            if let Some(prev) = out.content_length {
                if prev != cl {
                    return Err(HpackError::Protocol("conflicting content-length headers"));
                }
            }
            out.content_length = Some(cl);
            if !is_trailer && out.needs_extra_headers() {
                out.extra_headers
                    .push((entry.name.clone(), entry.value.clone()));
            }
            Ok(())
        }
        HeaderHint::Regular => {
            // Re-validate in case a malformed name/connection header was inserted dynamically.
            let is_pseudo = validate_header_name(&entry.name)?;
            if is_pseudo {
                return Err(HpackError::Protocol("unknown pseudo-header"));
            }
            if is_forbidden_connection_header(&entry.name, &entry.value) {
                return Err(HpackError::Protocol("forbidden connection header"));
            }
            *seen_regular_header = true;
            if entry.name.as_ref() == b"grpc-accept-encoding" {
                out.grpc_accept_encoding.clear();
                out.grpc_accept_encoding.extend_from_slice(&entry.value);
            }
            if !is_trailer && out.needs_extra_headers() {
                out.extra_headers
                    .push((entry.name.clone(), entry.value.clone()));
            }
            Ok(())
        }
    }
}

#[inline]
fn is_forbidden_connection_header(name: &[u8], val: &[u8]) -> bool {
    match name {
        b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding" | b"upgrade" => {
            true
        }
        b"te" => val != b"trailers",
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_raw_header(
    name: &[u8],
    val: &[u8],
    is_trailer: bool,
    seen_regular_header: &mut bool,
    seen_method: &mut bool,
    seen_scheme: &mut bool,
    seen_path: &mut bool,
    seen_authority: &mut bool,
    out: &mut DecodedHeaders,
) -> Result<HeaderHint, HpackError> {
    let is_pseudo = validate_header_name(name)?;
    if is_pseudo {
        if is_trailer {
            return Err(HpackError::Protocol("pseudo-header in trailers"));
        }
        if *seen_regular_header {
            return Err(HpackError::Protocol("pseudo-header after regular header"));
        }
        match name {
            b":method" => {
                if *seen_method {
                    return Err(HpackError::Protocol("duplicate :method"));
                }
                *seen_method = true;
                let mk = classify_method(val);
                out.method = mk;
                if mk == MethodKind::Other {
                    out.method_raw.clear();
                    out.method_raw.extend_from_slice(val);
                }
                Ok(HeaderHint::Method(mk))
            }
            b":scheme" => {
                if *seen_scheme {
                    return Err(HpackError::Protocol("duplicate :scheme"));
                }
                *seen_scheme = true;
                let https = val == b"https";
                out.scheme_https = https;
                if !https && val != b"http" {
                    out.scheme_raw.clear();
                    out.scheme_raw.extend_from_slice(val);
                }
                Ok(HeaderHint::Scheme(https))
            }
            b":path" => {
                if *seen_path {
                    return Err(HpackError::Protocol("duplicate :path"));
                }
                if val.is_empty() {
                    return Err(HpackError::Protocol("empty :path"));
                }
                *seen_path = true;
                let fast_kv = classify_fast_kv_bytes(val);
                let is_watch = val == b"/etcdserverpb.Watch/Watch";
                out.fast_kv = fast_kv;
                out.is_watch = is_watch;
                out.path.clear();
                if fast_kv.is_none() {
                    out.path.extend_from_slice(val);
                } else {
                    out.path.push(b'/');
                }
                Ok(HeaderHint::Path { fast_kv, is_watch })
            }
            b":authority" => {
                if *seen_authority {
                    return Err(HpackError::Protocol("duplicate :authority"));
                }
                *seen_authority = true;
                out.authority.clear();
                out.authority.extend_from_slice(val);
                Ok(HeaderHint::Authority)
            }
            _ => Err(HpackError::Protocol("unknown pseudo-header")),
        }
    } else {
        if is_forbidden_connection_header(name, val) {
            return Err(HpackError::Protocol(
                "forbidden connection-specific header in HTTP/2",
            ));
        }
        *seen_regular_header = true;
        let hint = match name {
            b"content-type" => {
                if val.starts_with(b"application/grpc") {
                    out.is_grpc_content_type = true;
                    HeaderHint::ContentTypeGrpc
                } else {
                    HeaderHint::Regular
                }
            }
            b"te" => HeaderHint::TeTrailers,
            b"grpc-encoding" => {
                if val.eq_ignore_ascii_case(b"identity") {
                    HeaderHint::GrpcEncodingIdentity
                } else {
                    out.non_identity_encoding = true;
                    out.grpc_encoding.clear();
                    out.grpc_encoding.extend_from_slice(val);
                    HeaderHint::GrpcEncodingOther
                }
            }
            b"grpc-accept-encoding" => {
                out.grpc_accept_encoding.clear();
                out.grpc_accept_encoding.extend_from_slice(val);
                HeaderHint::Regular
            }
            b"hasleader" => {
                if val == b"true" {
                    out.has_leader = true;
                    HeaderHint::HasLeaderTrue
                } else {
                    HeaderHint::HasLeaderOther
                }
            }
            b"grpc-timeout" => {
                out.timeout_present = true;
                let parsed = std::str::from_utf8(val).ok().and_then(parse_grpc_timeout);
                out.timeout = parsed;
                HeaderHint::GrpcTimeout(parsed)
            }
            b"token" | b"authorization" => {
                if let Ok(s) = std::str::from_utf8(val) {
                    let arc: Arc<str> = Arc::from(s);
                    if name == b"token" || out.auth_token.is_none() {
                        out.auth_token = Some(Arc::clone(&arc));
                    }
                    HeaderHint::AuthToken(arc)
                } else {
                    HeaderHint::Regular
                }
            }
            b"content-length" => {
                let Some(cl) = parse_u64_ascii(val) else {
                    return Err(HpackError::Protocol("invalid content-length"));
                };
                if let Some(prev) = out.content_length {
                    if prev != cl {
                        return Err(HpackError::Protocol("conflicting content-length"));
                    }
                }
                out.content_length = Some(cl);
                HeaderHint::ContentLength(Some(cl))
            }
            _ => HeaderHint::Regular,
        };
        if !is_trailer && out.needs_extra_headers() {
            out.extra_headers
                .push((Bytes::copy_from_slice(name), Bytes::copy_from_slice(val)));
        }
        Ok(hint)
    }
}

/// Encodes a literal HPACK string without Huffman compression (RFC 7541 §5.2).
#[inline]
pub fn encode_hpack_str(dst: &mut BytesMut, s: &[u8]) {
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

/// Encodes a single literal-without-indexing header pair into `dst`.
#[inline]
pub fn encode_literal_header(dst: &mut BytesMut, name: &[u8], val: &[u8]) {
    dst.put_u8(0x00);
    encode_hpack_str(dst, name);
    encode_hpack_str(dst, val);
}

/// Encodes an HTTP/2 `:status` pseudo-header into `dst`.
#[inline]
pub fn encode_status_header(dst: &mut BytesMut, status: StatusCode) {
    match status.as_u16() {
        200 => dst.put_u8(0x88),
        204 => dst.put_u8(0x89),
        206 => dst.put_u8(0x8a),
        304 => dst.put_u8(0x8b),
        400 => dst.put_u8(0x8c),
        404 => dst.put_u8(0x8d),
        500 => dst.put_u8(0x8e),
        code => {
            // Static name index 8 (:status), literal without indexing
            dst.put_u8(0x08);
            let mut buf = [0u8; 3];
            buf[0] = b'0' + ((code / 100) % 10) as u8;
            buf[1] = b'0' + ((code / 10) % 10) as u8;
            buf[2] = b'0' + (code % 10) as u8;
            encode_hpack_str(dst, &buf);
        }
    }
}

/// Encodes a gRPC status error as a Trailers-Only (or trailing HEADERS) HPACK block.
pub fn encode_grpc_status_block(dst: &mut BytesMut, status: &Status, include_response_hdrs: bool) {
    if include_response_hdrs {
        dst.put_slice(GRPC_OK_HEADERS_BLOCK);
    }
    let code_u8 = status.code() as i32;
    let code_str = code_u8.to_string();
    encode_literal_header(dst, b"grpc-status", code_str.as_bytes());
    let msg = status.message();
    if !msg.is_empty() {
        let encoded_msg = percent_encode_grpc_message(msg);
        encode_literal_header(dst, b"grpc-message", encoded_msg.as_bytes());
    }
}

/// Encodes an arbitrary `http::Response` status + `HeaderMap` into an HPACK block (for `tonic` bridge).
pub fn encode_http_headers_block(dst: &mut BytesMut, status: Option<StatusCode>, map: &HeaderMap) {
    if let Some(st) = status {
        encode_status_header(dst, st);
    }
    for (name, val) in map {
        let nb = name.as_str().as_bytes();
        let vb = val.as_bytes();
        if nb == b"content-type" {
            dst.put_u8(0x0f);
            dst.put_u8(0x10);
            encode_hpack_str(dst, vb);
        } else {
            encode_literal_header(dst, nb, vb);
        }
    }
}

fn percent_encode_grpc_message(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len());
    for b in msg.bytes() {
        if (0x20..=0x7e).contains(&b) && b != b'%' {
            out.push(b as char);
        } else {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

#[inline]
fn decode_int(buf: &[u8], pos: &mut usize, prefix_bits: u8) -> Result<usize, HpackError> {
    if *pos >= buf.len() {
        return Err(HpackError::Compression("hpack int eof"));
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
            return Err(HpackError::Compression("hpack int continuation eof"));
        }
        let b = buf[*pos];
        *pos += 1;
        val = val
            .checked_add(
                ((b & 0x7f) as usize)
                    .checked_shl(shift)
                    .ok_or(HpackError::Compression("hpack int overflow"))?,
            )
            .ok_or(HpackError::Compression("hpack int overflow"))?;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
        if shift > 28 {
            return Err(HpackError::Compression("hpack int too large"));
        }
    }
}

#[inline]
fn decode_hpack_string(buf: &[u8], pos: &mut usize, dst: &mut Vec<u8>) -> Result<(), HpackError> {
    if *pos >= buf.len() {
        return Err(HpackError::Compression("hpack string eof"));
    }
    let huff = (buf[*pos] & 0x80) != 0;
    let len = decode_int(buf, pos, 7)?;
    let end = pos
        .checked_add(len)
        .ok_or(HpackError::Compression("hpack string len overflow"))?;
    if end > buf.len() {
        return Err(HpackError::Compression("hpack string truncated"));
    }
    let raw = &buf[*pos..end];
    *pos = end;
    if huff {
        huffman_decode(raw, dst)?;
    } else {
        dst.extend_from_slice(raw);
    }
    Ok(())
}

/// Complete RFC 7541 Appendix A Static Table (indices 1..=61, 0-based here).
const STATIC_TABLE: [(&[u8], &[u8]); 61] = [
    (b":authority", b""),
    (b":method", b"GET"),
    (b":method", b"POST"),
    (b":path", b"/"),
    (b":path", b"/index.html"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"200"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"304"),
    (b":status", b"400"),
    (b":status", b"404"),
    (b":status", b"500"),
    (b"accept-charset", b""),
    (b"accept-encoding", b"gzip, deflate"),
    (b"accept-language", b""),
    (b"accept-ranges", b""),
    (b"accept", b""),
    (b"access-control-allow-origin", b""),
    (b"age", b""),
    (b"allow", b""),
    (b"authorization", b""),
    (b"cache-control", b""),
    (b"content-disposition", b""),
    (b"content-encoding", b""),
    (b"content-language", b""),
    (b"content-length", b""),
    (b"content-location", b""),
    (b"content-range", b""),
    (b"content-type", b""),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"expect", b""),
    (b"expires", b""),
    (b"from", b""),
    (b"host", b""),
    (b"if-match", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"if-range", b""),
    (b"if-unmodified-since", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"max-forwards", b""),
    (b"proxy-authenticate", b""),
    (b"proxy-authorization", b""),
    (b"range", b""),
    (b"referer", b""),
    (b"refresh", b""),
    (b"retry-after", b""),
    (b"server", b""),
    (b"set-cookie", b""),
    (b"strict-transport-security", b""),
    (b"transfer-encoding", b""),
    (b"user-agent", b""),
    (b"vary", b""),
    (b"via", b""),
    (b"www-authenticate", b""),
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

/// Strictly decodes an RFC 7541 Huffman-encoded byte slice, rejecting explicit EOS symbols,
/// >7-bit padding, and non-all-1s padding with `HpackError::Compression`.
pub fn huffman_decode(src: &[u8], dst: &mut Vec<u8>) -> Result<(), HpackError> {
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
            bits_since_root = bits_since_root.saturating_add(1);
            let next = if bit == 0 {
                trie[cur].left as usize
            } else {
                trie[cur].right as usize
            };
            if next == 0 {
                return Err(HpackError::Compression("invalid huffman sequence or EOS"));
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
        return Err(HpackError::Compression("invalid huffman padding"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn huff_encode(input: &[u8]) -> Vec<u8> {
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
    fn test_hpack_rfc7541_strict_validation() {
        let mut dec = HpackDecoder::default();
        let mut out = DecodedHeaders::default();

        // 1. Valid fast-path Range request with dynamic indexing + Huffman path
        let path = b"/etcdserverpb.KV/Range";
        let huff = huff_encode(path);
        let mut blk = vec![0x83, 0x86, 0x44, 0x80 | (huff.len() as u8)];
        blk.extend_from_slice(&huff);
        dec.decode_block(&blk, false, 65536, &mut out)
            .expect("valid block");
        assert_eq!(out.method, MethodKind::Post);
        assert_eq!(out.fast_kv, Some(FastKvMethod::Range));
        assert!(out.extra_headers.is_empty());

        // 2. Indexed lookup on second request (zero alloc!)
        let blk2 = [0x83, 0x86, 0xbe];
        dec.decode_block(&blk2, false, 65536, &mut out)
            .expect("indexed lookup");
        assert_eq!(out.fast_kv, Some(FastKvMethod::Range));

        // 3. Dynamic table size update > SETTINGS_HEADER_TABLE_SIZE -> Compression error
        let bad_sz = [0x3f, 0xe0, 0xff, 0x03];
        assert!(matches!(
            dec.decode_block(&bad_sz, false, 65536, &mut out),
            Err(HpackError::Compression(_))
        ));

        // 4. Dynamic table size update AFTER header -> Compression error
        let bad_order = [0x82, 0x20];
        assert!(matches!(
            dec.decode_block(&bad_order, false, 65536, &mut out),
            Err(HpackError::Compression(_))
        ));

        // 5. Uppercase header name -> Protocol error
        let bad_upper = [0x82, 0x86, 0x84, 0x00, 3, b'F', b'o', b'o', 1, b'x'];
        assert!(matches!(
            dec.decode_block(&bad_upper, false, 65536, &mut out),
            Err(HpackError::Protocol(_))
        ));

        // 6. Connection-specific header -> Protocol error
        let mut bad_conn = vec![0x82, 0x86, 0x84, 0x00, 10];
        bad_conn.extend_from_slice(b"connection");
        bad_conn.push(5);
        bad_conn.extend_from_slice(b"close");
        assert!(matches!(
            dec.decode_block(&bad_conn, false, 65536, &mut out),
            Err(HpackError::Protocol(_))
        ));

        // 7. Huffman 8-bit 0xFF padding -> Compression error
        let mut buf = Vec::new();
        assert!(matches!(
            huffman_decode(&[0xff], &mut buf),
            Err(HpackError::Compression(_))
        ));
        // 8. Huffman explicit EOS (30 bits of 1s) -> Compression error
        assert!(matches!(
            huffman_decode(&[0xff, 0xff, 0xff, 0xff], &mut buf),
            Err(HpackError::Compression(_))
        ));
    }

    #[test]
    fn test_grpc_ok_dynamic_hpack_priming_and_indexed_roundtrip() {
        let mut dec = HpackDecoder::new(DEFAULT_HPACK_TABLE_SIZE);
        let mut out = DecodedHeaders::default();

        // decode_block updates the HPACK dynamic table per RFC 7541 even on response pseudo-headers!
        let _ = dec.decode_block(GRPC_OK_HEADERS_PRIME, false, 65536, &mut out);
        assert_eq!(dec.dyn_size, 60);
        assert_eq!(dec.dyn_table.len(), 1);
        assert_eq!(dec.dyn_table[0].name.as_ref(), b"content-type");
        assert_eq!(dec.dyn_table[0].value.as_ref(), b"application/grpc");

        let _ = dec.decode_block(GRPC_OK_TRAILERS_PRIME, true, 65536, &mut out);
        assert_eq!(dec.dyn_size, GRPC_OK_PRIME_TABLE_BYTES as usize);
        assert_eq!(dec.dyn_table.len(), 2);
        // Index 62 (dyn_table[0]) = grpc-status: 0
        assert_eq!(dec.dyn_table[0].name.as_ref(), b"grpc-status");
        assert_eq!(dec.dyn_table[0].value.as_ref(), b"0");
        // Index 63 (dyn_table[1]) = content-type: application/grpc
        assert_eq!(dec.dyn_table[1].name.as_ref(), b"content-type");
        assert_eq!(dec.dyn_table[1].value.as_ref(), b"application/grpc");

        // Verify indexed lookup indices match static+dynamic RFC 7541 layout:
        assert_eq!(GRPC_OK_HEADERS_INDEXED, &[0x88, 0x80 | 63]);
        assert_eq!(GRPC_OK_TRAILERS_INDEXED, &[0x80 | 62]);

        // Decode the indexed trailer block cleanly with ZERO errors:
        dec.decode_block(GRPC_OK_TRAILERS_INDEXED, true, 65536, &mut out)
            .expect("indexed grpc-status: 0 trailer must decode cleanly");

        // Verify table size update encoding for 0 and 128:
        let mut tsu = BytesMut::new();
        encode_hpack_table_size_update(&mut tsu, 0);
        assert_eq!(&tsu[..], &[0x20]);
        tsu.clear();
        encode_hpack_table_size_update(&mut tsu, 128);
        assert_eq!(&tsu[..], &[0x3f, 97]);
    }
}
