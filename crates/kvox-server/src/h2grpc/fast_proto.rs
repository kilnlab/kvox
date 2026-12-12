use super::*;

// ---------------------------------------------------------------------------
// Zero-allocation canonical protobuf wire encoders (100% prost wire-identical)
// ---------------------------------------------------------------------------

#[inline]
pub(super) fn header_encoded_len(
    cluster_id: u64,
    member_id: u64,
    revision: i64,
    raft_term: u64,
) -> usize {
    let mut len = 0usize;
    if cluster_id != 0 {
        len += 1 + encoded_len_varint(cluster_id);
    }
    if member_id != 0 {
        len += 1 + encoded_len_varint(member_id);
    }
    if revision != 0 {
        len += 1 + encoded_len_varint(revision as u64);
    }
    if raft_term != 0 {
        len += 1 + encoded_len_varint(raft_term);
    }
    len
}

#[inline]
pub(super) fn encode_header_fields(
    cluster_id: u64,
    member_id: u64,
    revision: i64,
    raft_term: u64,
    dst: &mut BytesMut,
) {
    if cluster_id != 0 {
        encode_key(1, WireType::Varint, dst);
        encode_varint(cluster_id, dst);
    }
    if member_id != 0 {
        encode_key(2, WireType::Varint, dst);
        encode_varint(member_id, dst);
    }
    if revision != 0 {
        encode_key(3, WireType::Varint, dst);
        encode_varint(revision as u64, dst);
    }
    if raft_term != 0 {
        encode_key(4, WireType::Varint, dst);
        encode_varint(raft_term, dst);
    }
}

#[inline]
pub(super) fn decode_varint_slice(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut out = 0u64;
    let mut shift = 0u32;
    while *pos < buf.len() {
        let b = buf[*pos];
        *pos += 1;
        out |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some(out);
        }
        shift += 7;
        if shift >= 63 {
            return None;
        }
    }
    None
}

/// Zero-allocation fast parser for simple single-key latest `RangeRequest` payloads containing
/// only `key` (tag 1), optional non-negative `limit` (tag 3), optional `serializable` (tag 7),
/// and optional `keys_only` (tag 8). Returns `None` for any complex query, empty key, negative
/// limit, or malformed wire encoding so the caller falls back to canonical `prost::Message::decode`.
#[inline]
pub fn parse_simple_range_payload(payload: &[u8]) -> Option<(&[u8], bool, bool)> {
    let mut pos = 0usize;
    let mut key: &[u8] = &[];
    let mut serializable = false;
    let mut keys_only = false;
    while pos < payload.len() {
        let tag = decode_varint_slice(payload, &mut pos)?;
        match tag {
            0x0a => {
                // field 1 (key), LengthDelimited
                let len = usize::try_from(decode_varint_slice(payload, &mut pos)?).ok()?;
                let end = pos.checked_add(len)?;
                if end > payload.len() {
                    return None;
                }
                key = &payload[pos..end];
                pos = end;
            }
            0x18 => {
                // field 3 (limit), Varint: for single-key queries (empty `range_end`),
                // any `limit >= 0` returns identical single-key output (e.g. kube-apiserver GET).
                let lim = decode_varint_slice(payload, &mut pos)? as i64;
                if lim < 0 {
                    return None;
                }
            }
            0x38 => {
                // field 7 (serializable), Varint
                serializable = decode_varint_slice(payload, &mut pos)? != 0;
            }
            0x40 => {
                // field 8 (keys_only), Varint
                keys_only = decode_varint_slice(payload, &mut pos)? != 0;
            }
            _ => return None,
        }
    }
    if key.is_empty() {
        return None;
    }
    Some((key, serializable, keys_only))
}

#[inline]
pub(super) fn kv_slice_encoded_len(kv: KvSliceRef<'_>, keys_only: bool) -> usize {
    let mut len = 0usize;
    if !kv.key.is_empty() {
        len += 1 + encoded_len_varint(kv.key.len() as u64) + kv.key.len();
    }
    if kv.create_revision != 0 {
        len += 1 + encoded_len_varint(kv.create_revision as u64);
    }
    if kv.mod_revision != 0 {
        len += 1 + encoded_len_varint(kv.mod_revision as u64);
    }
    if kv.version != 0 {
        len += 1 + encoded_len_varint(kv.version as u64);
    }
    if !keys_only && !kv.value.is_empty() {
        len += 1 + encoded_len_varint(kv.value.len() as u64) + kv.value.len();
    }
    if kv.lease != 0 {
        len += 1 + encoded_len_varint(kv.lease as u64);
    }
    len
}

#[inline]
pub(super) fn encode_kv_slice_fields(kv: KvSliceRef<'_>, keys_only: bool, dst: &mut BytesMut) {
    if !kv.key.is_empty() {
        encode_key(1, WireType::LengthDelimited, dst);
        encode_varint(kv.key.len() as u64, dst);
        dst.put_slice(kv.key);
    }
    if kv.create_revision != 0 {
        encode_key(2, WireType::Varint, dst);
        encode_varint(kv.create_revision as u64, dst);
    }
    if kv.mod_revision != 0 {
        encode_key(3, WireType::Varint, dst);
        encode_varint(kv.mod_revision as u64, dst);
    }
    if kv.version != 0 {
        encode_key(4, WireType::Varint, dst);
        encode_varint(kv.version as u64, dst);
    }
    if !keys_only && !kv.value.is_empty() {
        encode_key(5, WireType::LengthDelimited, dst);
        encode_varint(kv.value.len() as u64, dst);
        dst.put_slice(kv.value);
    }
    if kv.lease != 0 {
        encode_key(6, WireType::Varint, dst);
        encode_varint(kv.lease as u64, dst);
    }
}

#[inline]
pub(super) fn kv_encoded_len(kv: &StoredKv, keys_only: bool) -> usize {
    kv_slice_encoded_len(KvSliceRef::from_stored(kv), keys_only)
}

#[inline]
pub(super) fn encode_kv_fields(kv: &StoredKv, keys_only: bool, dst: &mut BytesMut) {
    encode_kv_slice_fields(KvSliceRef::from_stored(kv), keys_only, dst);
}

#[inline]
#[allow(clippy::too_many_arguments)]
pub(crate) fn encode_range_single_slice_into(
    cluster_id: u64,
    member_id: u64,
    revision: i64,
    raft_term: u64,
    kv: Option<KvSliceRef<'_>>,
    keys_only: bool,
    dst: &mut BytesMut,
) {
    let hdr_len = header_encoded_len(cluster_id, member_id, revision, raft_term);
    let mut msg_len = 1 + encoded_len_varint(hdr_len as u64) + hdr_len;
    let kv_len = if let Some(stored) = kv {
        let l = kv_slice_encoded_len(stored, keys_only);
        msg_len += 1 + encoded_len_varint(l as u64) + l;
        msg_len += 2; // count = 1 (field 4 varint: 0x20, 0x01)
        l
    } else {
        0
    };

    dst.reserve(5 + msg_len);
    dst.put_u8(0); // uncompressed gRPC frame
    dst.put_u32(msg_len as u32);

    // field 1: header
    encode_key(1, WireType::LengthDelimited, dst);
    encode_varint(hdr_len as u64, dst);
    encode_header_fields(cluster_id, member_id, revision, raft_term, dst);

    if let Some(stored) = kv {
        // field 2: kvs
        encode_key(2, WireType::LengthDelimited, dst);
        encode_varint(kv_len as u64, dst);
        encode_kv_slice_fields(stored, keys_only, dst);
        // field 4: count = 1
        encode_key(4, WireType::Varint, dst);
        encode_varint(1, dst);
    }
}

#[cfg(test)]
#[inline]
#[allow(clippy::too_many_arguments)]
pub(super) fn encode_range_single_slice_grpc_frame(
    cluster_id: u64,
    member_id: u64,
    revision: i64,
    raft_term: u64,
    kv: Option<KvSliceRef<'_>>,
    keys_only: bool,
    dst: &mut BytesMut,
) -> Bytes {
    encode_range_single_slice_into(
        cluster_id, member_id, revision, raft_term, kv, keys_only, dst,
    );
    dst.split().freeze()
}

#[cfg(test)]
#[inline]
#[allow(clippy::too_many_arguments)]
pub(super) fn encode_range_single_grpc_frame(
    cluster_id: u64,
    member_id: u64,
    revision: i64,
    raft_term: u64,
    kv: Option<&StoredKv>,
    keys_only: bool,
    dst: &mut BytesMut,
) -> Bytes {
    encode_range_single_slice_grpc_frame(
        cluster_id,
        member_id,
        revision,
        raft_term,
        kv.map(KvSliceRef::from_stored),
        keys_only,
        dst,
    )
}

pub(super) fn range_output_encoded_len(
    cluster_id: u64,
    member_id: u64,
    raft_term: u64,
    out: &RangeOutput,
    keys_only: bool,
) -> usize {
    let hdr_len = header_encoded_len(cluster_id, member_id, out.revision, raft_term);
    let mut msg_len = 1 + encoded_len_varint(hdr_len as u64) + hdr_len;
    for kv in &out.kvs {
        let l = kv_encoded_len(kv, keys_only);
        msg_len += 1 + encoded_len_varint(l as u64) + l;
    }
    if out.more {
        msg_len += 2;
    }
    if out.count != 0 {
        msg_len += 1 + encoded_len_varint(out.count as u64);
    }
    msg_len
}

pub(super) fn encode_range_output_fields(
    cluster_id: u64,
    member_id: u64,
    raft_term: u64,
    out: &RangeOutput,
    keys_only: bool,
    dst: &mut BytesMut,
) {
    let hdr_len = header_encoded_len(cluster_id, member_id, out.revision, raft_term);
    encode_key(1, WireType::LengthDelimited, dst);
    encode_varint(hdr_len as u64, dst);
    encode_header_fields(cluster_id, member_id, out.revision, raft_term, dst);
    for kv in &out.kvs {
        let l = kv_encoded_len(kv, keys_only);
        encode_key(2, WireType::LengthDelimited, dst);
        encode_varint(l as u64, dst);
        encode_kv_fields(kv, keys_only, dst);
    }
    if out.more {
        encode_key(3, WireType::Varint, dst);
        encode_varint(1, dst);
    }
    if out.count != 0 {
        encode_key(4, WireType::Varint, dst);
        encode_varint(out.count as u64, dst);
    }
}

#[inline]
#[allow(clippy::too_many_arguments)]
pub(crate) fn encode_range_slices_into(
    cluster_id: u64,
    member_id: u64,
    raft_term: u64,
    revision: i64,
    kvs: &[KvSliceRef<'_>],
    more: bool,
    count: i64,
    keys_only: bool,
    dst: &mut BytesMut,
) {
    let hdr_len = header_encoded_len(cluster_id, member_id, revision, raft_term);
    let mut msg_len = 1 + encoded_len_varint(hdr_len as u64) + hdr_len;
    let mut kv_lens: SmallVec<[usize; 64]> = SmallVec::with_capacity(kvs.len());
    for &kv in kvs {
        let l = kv_slice_encoded_len(kv, keys_only);
        kv_lens.push(l);
        msg_len += 1 + encoded_len_varint(l as u64) + l;
    }
    if more {
        msg_len += 2;
    }
    if count != 0 {
        msg_len += 1 + encoded_len_varint(count as u64);
    }

    dst.reserve(5 + msg_len);
    dst.put_u8(0);
    dst.put_u32(msg_len as u32);
    encode_key(1, WireType::LengthDelimited, dst);
    encode_varint(hdr_len as u64, dst);
    encode_header_fields(cluster_id, member_id, revision, raft_term, dst);
    for (&kv, &l) in kvs.iter().zip(kv_lens.iter()) {
        encode_key(2, WireType::LengthDelimited, dst);
        encode_varint(l as u64, dst);
        encode_kv_slice_fields(kv, keys_only, dst);
    }
    if more {
        encode_key(3, WireType::Varint, dst);
        encode_varint(1, dst);
    }
    if count != 0 {
        encode_key(4, WireType::Varint, dst);
        encode_varint(count as u64, dst);
    }
}

#[inline]
pub(crate) fn encode_range_output_into(
    cluster_id: u64,
    member_id: u64,
    raft_term: u64,
    out: &RangeOutput,
    keys_only: bool,
    dst: &mut BytesMut,
) {
    let msg_len = range_output_encoded_len(cluster_id, member_id, raft_term, out, keys_only);
    dst.reserve(5 + msg_len);
    dst.put_u8(0);
    dst.put_u32(msg_len as u32);
    encode_range_output_fields(cluster_id, member_id, raft_term, out, keys_only, dst);
}

#[cfg(test)]
#[inline]
pub(super) fn encode_range_output_grpc_frame(
    cluster_id: u64,
    member_id: u64,
    raft_term: u64,
    out: &RangeOutput,
    keys_only: bool,
    dst: &mut BytesMut,
) -> Bytes {
    encode_range_output_into(cluster_id, member_id, raft_term, out, keys_only, dst);
    dst.split().freeze()
}

#[inline]
pub(super) fn put_output_encoded_len(
    cluster_id: u64,
    member_id: u64,
    raft_term: u64,
    out: &PutOutput,
) -> usize {
    let hdr_len = header_encoded_len(cluster_id, member_id, out.revision, raft_term);
    let mut msg_len = 1 + encoded_len_varint(hdr_len as u64) + hdr_len;
    if let Some(ref prev) = out.prev_kv {
        let l = kv_encoded_len(prev, false);
        msg_len += 1 + encoded_len_varint(l as u64) + l;
    }
    msg_len
}

#[inline]
pub(super) fn encode_put_output_fields(
    cluster_id: u64,
    member_id: u64,
    raft_term: u64,
    out: &PutOutput,
    dst: &mut BytesMut,
) {
    let hdr_len = header_encoded_len(cluster_id, member_id, out.revision, raft_term);
    encode_key(1, WireType::LengthDelimited, dst);
    encode_varint(hdr_len as u64, dst);
    encode_header_fields(cluster_id, member_id, out.revision, raft_term, dst);
    if let Some(ref prev) = out.prev_kv {
        let l = kv_encoded_len(prev, false);
        encode_key(2, WireType::LengthDelimited, dst);
        encode_varint(l as u64, dst);
        encode_kv_fields(prev, false, dst);
    }
}

#[inline]
pub(crate) fn encode_put_output_into(
    cluster_id: u64,
    member_id: u64,
    raft_term: u64,
    out: &PutOutput,
    dst: &mut BytesMut,
) {
    let msg_len = put_output_encoded_len(cluster_id, member_id, raft_term, out);
    dst.reserve(5 + msg_len);
    dst.put_u8(0);
    dst.put_u32(msg_len as u32);
    encode_put_output_fields(cluster_id, member_id, raft_term, out, dst);
}

#[cfg(test)]
#[inline]
pub(super) fn encode_put_output_grpc_frame(
    cluster_id: u64,
    member_id: u64,
    raft_term: u64,
    out: &PutOutput,
    dst: &mut BytesMut,
) -> Bytes {
    encode_put_output_into(cluster_id, member_id, raft_term, out, dst);
    dst.split().freeze()
}

pub(super) fn delete_output_encoded_len(
    cluster_id: u64,
    member_id: u64,
    raft_term: u64,
    out: &DeleteRangeOutput,
) -> usize {
    let hdr_len = header_encoded_len(cluster_id, member_id, out.revision, raft_term);
    let mut msg_len = 1 + encoded_len_varint(hdr_len as u64) + hdr_len;
    if out.deleted != 0 {
        msg_len += 1 + encoded_len_varint(out.deleted as u64);
    }
    for kv in &out.prev_kvs {
        let l = kv_encoded_len(kv, false);
        msg_len += 1 + encoded_len_varint(l as u64) + l;
    }
    msg_len
}

pub(super) fn encode_delete_output_fields(
    cluster_id: u64,
    member_id: u64,
    raft_term: u64,
    out: &DeleteRangeOutput,
    dst: &mut BytesMut,
) {
    let hdr_len = header_encoded_len(cluster_id, member_id, out.revision, raft_term);
    encode_key(1, WireType::LengthDelimited, dst);
    encode_varint(hdr_len as u64, dst);
    encode_header_fields(cluster_id, member_id, out.revision, raft_term, dst);
    if out.deleted != 0 {
        encode_key(2, WireType::Varint, dst);
        encode_varint(out.deleted as u64, dst);
    }
    for kv in &out.prev_kvs {
        let l = kv_encoded_len(kv, false);
        encode_key(3, WireType::LengthDelimited, dst);
        encode_varint(l as u64, dst);
        encode_kv_fields(kv, false, dst);
    }
}

#[inline]
pub(crate) fn encode_delete_output_into(
    cluster_id: u64,
    member_id: u64,
    raft_term: u64,
    out: &DeleteRangeOutput,
    dst: &mut BytesMut,
) {
    let msg_len = delete_output_encoded_len(cluster_id, member_id, raft_term, out);
    dst.reserve(5 + msg_len);
    dst.put_u8(0);
    dst.put_u32(msg_len as u32);
    encode_delete_output_fields(cluster_id, member_id, raft_term, out, dst);
}

#[cfg(test)]
#[inline]
pub(super) fn encode_delete_output_grpc_frame(
    cluster_id: u64,
    member_id: u64,
    raft_term: u64,
    out: &DeleteRangeOutput,
    dst: &mut BytesMut,
) -> Bytes {
    encode_delete_output_into(cluster_id, member_id, raft_term, out, dst);
    dst.split().freeze()
}

pub(super) fn txn_output_encoded_len(
    cluster_id: u64,
    member_id: u64,
    raft_term: u64,
    out: &TxnOutput,
) -> usize {
    let hdr_len = header_encoded_len(cluster_id, member_id, out.revision, raft_term);
    let mut msg_len = 1 + encoded_len_varint(hdr_len as u64) + hdr_len;
    if out.succeeded {
        msg_len += 2;
    }
    for r in &out.responses {
        let inner_len = match r {
            TxnOpResult::Range(ro) => {
                range_output_encoded_len(cluster_id, member_id, raft_term, ro, false)
            }
            TxnOpResult::Put(po) => put_output_encoded_len(cluster_id, member_id, raft_term, po),
            TxnOpResult::DeleteRange(do_) => {
                delete_output_encoded_len(cluster_id, member_id, raft_term, do_)
            }
            TxnOpResult::Txn(to) => txn_output_encoded_len(cluster_id, member_id, raft_term, to),
        };
        let op_len = 1 + encoded_len_varint(inner_len as u64) + inner_len;
        msg_len += 1 + encoded_len_varint(op_len as u64) + op_len;
    }
    msg_len
}

pub(super) fn encode_txn_output_fields(
    cluster_id: u64,
    member_id: u64,
    raft_term: u64,
    out: &TxnOutput,
    dst: &mut BytesMut,
) {
    let hdr_len = header_encoded_len(cluster_id, member_id, out.revision, raft_term);
    encode_key(1, WireType::LengthDelimited, dst);
    encode_varint(hdr_len as u64, dst);
    encode_header_fields(cluster_id, member_id, out.revision, raft_term, dst);
    if out.succeeded {
        encode_key(2, WireType::Varint, dst);
        encode_varint(1, dst);
    }
    for r in &out.responses {
        let (tag, inner_len) = match r {
            TxnOpResult::Range(ro) => (
                1u32,
                range_output_encoded_len(cluster_id, member_id, raft_term, ro, false),
            ),
            TxnOpResult::Put(po) => (
                2u32,
                put_output_encoded_len(cluster_id, member_id, raft_term, po),
            ),
            TxnOpResult::DeleteRange(do_) => (
                3u32,
                delete_output_encoded_len(cluster_id, member_id, raft_term, do_),
            ),
            TxnOpResult::Txn(to) => (
                4u32,
                txn_output_encoded_len(cluster_id, member_id, raft_term, to),
            ),
        };
        let op_len = 1 + encoded_len_varint(inner_len as u64) + inner_len;
        encode_key(3, WireType::LengthDelimited, dst);
        encode_varint(op_len as u64, dst);
        encode_key(tag, WireType::LengthDelimited, dst);
        encode_varint(inner_len as u64, dst);
        match r {
            TxnOpResult::Range(ro) => {
                encode_range_output_fields(cluster_id, member_id, raft_term, ro, false, dst);
            }
            TxnOpResult::Put(po) => {
                encode_put_output_fields(cluster_id, member_id, raft_term, po, dst);
            }
            TxnOpResult::DeleteRange(do_) => {
                encode_delete_output_fields(cluster_id, member_id, raft_term, do_, dst);
            }
            TxnOpResult::Txn(to) => {
                encode_txn_output_fields(cluster_id, member_id, raft_term, to, dst);
            }
        }
    }
}

#[inline]
pub(crate) fn encode_txn_output_into(
    cluster_id: u64,
    member_id: u64,
    raft_term: u64,
    out: &TxnOutput,
    dst: &mut BytesMut,
) {
    let msg_len = txn_output_encoded_len(cluster_id, member_id, raft_term, out);
    dst.reserve(5 + msg_len);
    dst.put_u8(0);
    dst.put_u32(msg_len as u32);
    encode_txn_output_fields(cluster_id, member_id, raft_term, out, dst);
}

#[cfg(test)]
#[inline]
pub(super) fn encode_txn_output_grpc_frame(
    cluster_id: u64,
    member_id: u64,
    raft_term: u64,
    out: &TxnOutput,
    dst: &mut BytesMut,
) -> Bytes {
    encode_txn_output_into(cluster_id, member_id, raft_term, out, dst);
    dst.split().freeze()
}

// ---------------------------------------------------------------------------
// Per-connection batched Prometheus metrics (eliminates cross-core cache bounce)
// ---------------------------------------------------------------------------

#[derive(Default)]
pub(crate) struct LocalHistBatch {
    pub(super) count: u64,
    pub(super) sum_ns: u64,
    pub(super) buckets: [u64; 11],
    pub(super) overflow: u64,
}

impl LocalHistBatch {
    #[inline]
    pub(crate) fn record_ns(&mut self, ns: u64) {
        self.count += 1;
        self.sum_ns = self.sum_ns.saturating_add(ns);
        let idx = AtomicLatencyHistogram::bucket_index(ns);
        if idx < self.buckets.len() {
            self.buckets[idx] += 1;
        } else {
            self.overflow += 1;
        }
    }

    #[inline]
    pub(super) fn flush_to(&mut self, dst: &AtomicLatencyHistogram) {
        if self.count > 0 {
            dst.observe_batch(self.count, self.sum_ns, &self.buckets, self.overflow);
            self.count = 0;
            self.sum_ns = 0;
            self.buckets = [0; 11];
            self.overflow = 0;
        }
    }
}

#[derive(Default)]
pub(crate) struct ConnMetricsBatch {
    pub(crate) grpc_started: u64,
    pub(crate) grpc_ok: u64,
    pub(crate) grpc_err: u64,
    pub(crate) kv_range: u64,
    pub(crate) lease_hits: u64,
    pub(crate) read_index_fallbacks: u64,
    pub(crate) follower_read_index: u64,
    pub(crate) peer_forward_writes: u64,
    pub(crate) kv_put: u64,
    pub(crate) kv_delete: u64,
    pub(crate) kv_txn: u64,
    pub(crate) range_hist: LocalHistBatch,
    pub(crate) put_hist: LocalHistBatch,
    pub(crate) txn_hist: LocalHistBatch,
    pub(crate) grpc_hist: LocalHistBatch,
}

impl ConnMetricsBatch {
    #[inline]
    pub(crate) fn pending_ops(&self) -> u64 {
        self.grpc_started
    }

    #[inline]
    pub(crate) fn flush(&mut self, m: &crate::metrics::ServerMetrics) {
        if self.grpc_started > 0 {
            m.grpc_started_total
                .fetch_add(self.grpc_started, Ordering::Relaxed);
            self.grpc_started = 0;
        }
        if self.grpc_ok > 0 {
            m.grpc_handled_ok_total
                .fetch_add(self.grpc_ok, Ordering::Relaxed);
            self.grpc_ok = 0;
        }
        if self.grpc_err > 0 {
            m.grpc_handled_err_total
                .fetch_add(self.grpc_err, Ordering::Relaxed);
            self.grpc_err = 0;
        }
        if self.kv_range > 0 {
            m.kv_range_total.fetch_add(self.kv_range, Ordering::Relaxed);
            self.kv_range = 0;
        }
        if self.lease_hits > 0 {
            m.lease_read_hits_total
                .fetch_add(self.lease_hits, Ordering::Relaxed);
            self.lease_hits = 0;
        }
        if self.read_index_fallbacks > 0 {
            m.read_index_fallbacks_total
                .fetch_add(self.read_index_fallbacks, Ordering::Relaxed);
            self.read_index_fallbacks = 0;
        }
        if self.follower_read_index > 0 {
            m.follower_read_index_total
                .fetch_add(self.follower_read_index, Ordering::Relaxed);
            self.follower_read_index = 0;
        }
        if self.peer_forward_writes > 0 {
            m.peer_forward_writes_total
                .fetch_add(self.peer_forward_writes, Ordering::Relaxed);
            self.peer_forward_writes = 0;
        }
        if self.kv_put > 0 {
            m.kv_put_total.fetch_add(self.kv_put, Ordering::Relaxed);
            self.kv_put = 0;
        }
        if self.kv_delete > 0 {
            m.kv_delete_total
                .fetch_add(self.kv_delete, Ordering::Relaxed);
            self.kv_delete = 0;
        }
        if self.kv_txn > 0 {
            m.kv_txn_total.fetch_add(self.kv_txn, Ordering::Relaxed);
            self.kv_txn = 0;
        }
        self.range_hist.flush_to(&m.range_latency);
        self.put_hist.flush_to(&m.put_latency);
        self.txn_hist.flush_to(&m.txn_latency);
        self.grpc_hist.flush_to(&m.grpc_handling_latency);
    }
}

// ---------------------------------------------------------------------------
// Hot unary fast-path state structs (connection-owned, zero per-RPC spawn)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FastKvMethod {
    Range,
    Put,
    DeleteRange,
    Txn,
}

impl FastKvMethod {
    #[inline]
    pub(crate) fn as_path(self) -> &'static str {
        match self {
            Self::Range => "/etcdserverpb.KV/Range",
            Self::Put => "/etcdserverpb.KV/Put",
            Self::DeleteRange => "/etcdserverpb.KV/DeleteRange",
            Self::Txn => "/etcdserverpb.KV/Txn",
        }
    }
}

#[inline]
pub(crate) fn is_learner_allowed_path(path: &str) -> bool {
    matches!(
        path,
        "/etcdserverpb.KV/Range"
            | "/etcdserverpb.KV/RangeStream"
            | "/etcdserverpb.Maintenance/Status"
            | "/etcdserverpb.Maintenance/Snapshot"
            | "/grpc.health.v1.Health/Check"
            | "/grpc.health.v1.Health/Watch"
    )
}

#[inline]
pub(crate) fn is_pre_append_retryable_err(err: &NodeError) -> bool {
    matches!(
        err,
        NodeError::NoLeader
            | NodeError::Forward(_)
            | NodeError::Consensus(
                kvox_consensus::ConsensusError::NotLeader { .. }
                    | kvox_consensus::ConsensusError::TransferInProgress
                    | kvox_consensus::ConsensusError::LeaderNotReady
            )
    )
}

#[inline]
pub(crate) fn is_read_retryable_err(err: &NodeError) -> bool {
    is_pre_append_retryable_err(err) || matches!(err, NodeError::Canceled)
}
