use bytes::{BufMut, Bytes, BytesMut};
use kvox_proto::etcdserverpb;
use smallvec::SmallVec;

use crate::auth::{decode_auth_cmd, encode_auth_cmd, AuthCommand};
use crate::error::{MvccError, Result};
use crate::key_range::KeyRange;
use crate::store::{MvccEvent, StoredKv};

/// Alarm type matching `etcdserverpb.AlarmType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum AlarmType {
    None = 0,
    NoSpace = 1,
    Corrupt = 2,
}

impl AlarmType {
    pub fn from_i32(v: i32) -> Self {
        match v {
            1 => Self::NoSpace,
            2 => Self::Corrupt,
            _ => Self::None,
        }
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::NoSpace,
            2 => Self::Corrupt,
            _ => Self::None,
        }
    }
}

/// Alarm action matching `etcdserverpb.AlarmRequest.AlarmAction`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AlarmAction {
    Get = 0,
    Activate = 1,
    Deactivate = 2,
}

impl AlarmAction {
    pub fn from_i32(v: i32) -> Self {
        match v {
            1 => Self::Activate,
            2 => Self::Deactivate,
            _ => Self::Get,
        }
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Activate,
            2 => Self::Deactivate,
            _ => Self::Get,
        }
    }
}

/// Active alarm associated with a cluster member.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AlarmMember {
    pub member_id: u64,
    pub alarm: AlarmType,
}

/// Deterministic replicated state machine command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateMachineCommand {
    Put(PutCmd),
    DeleteRange(DeleteRangeCmd),
    Txn(TxnCmd),
    Compact {
        revision: i64,
    },
    LeaseGrant {
        id: i64,
        ttl: i64,
    },
    LeaseRevoke {
        id: i64,
    },
    LeaseCheckpoint {
        checkpoints: Vec<(i64, i64)>,
    },
    Alarm {
        action: AlarmAction,
        member_id: u64,
        alarm: AlarmType,
    },
    Auth(AuthCommand),
    Noop,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PutCmd {
    pub key: Bytes,
    pub value: Bytes,
    pub lease: i64,
    pub prev_kv: bool,
    pub ignore_value: bool,
    pub ignore_lease: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteRangeCmd {
    pub key: Bytes,
    pub range_end: Bytes,
    pub prev_kv: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangeCmd {
    pub key: Bytes,
    pub range_end: Bytes,
    pub limit: i64,
    pub revision: i64,
    pub sort_order: i32,
    pub sort_target: i32,
    pub keys_only: bool,
    pub count_only: bool,
    pub min_mod_revision: i64,
    pub max_mod_revision: i64,
    pub min_create_revision: i64,
    pub max_create_revision: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompareTargetValue {
    Version(i64),
    CreateRevision(i64),
    ModRevision(i64),
    Value(Bytes),
    Lease(i64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompareOp {
    Equal = 0,
    Greater = 1,
    Less = 2,
    NotEqual = 3,
}

impl CompareOp {
    pub fn from_i32(v: i32) -> Self {
        match v {
            1 => Self::Greater,
            2 => Self::Less,
            3 => Self::NotEqual,
            _ => Self::Equal,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompareCmd {
    pub op: CompareOp,
    pub key: Bytes,
    pub range_end: Bytes,
    pub target: CompareTargetValue,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxnOp {
    Range(RangeCmd),
    Put(PutCmd),
    DeleteRange(DeleteRangeCmd),
    Txn(TxnCmd),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxnCmd {
    pub compare: Vec<CompareCmd>,
    pub success: Vec<TxnOp>,
    pub failure: Vec<TxnOp>,
}

impl PutCmd {
    pub fn from_proto(req: etcdserverpb::PutRequest) -> Self {
        Self {
            key: req.key,
            value: req.value,
            lease: req.lease,
            prev_kv: req.prev_kv,
            ignore_value: req.ignore_value,
            ignore_lease: req.ignore_lease,
        }
    }
}

impl DeleteRangeCmd {
    pub fn from_proto(req: etcdserverpb::DeleteRangeRequest) -> Self {
        Self {
            key: req.key,
            range_end: req.range_end,
            prev_kv: req.prev_kv,
        }
    }
}

impl RangeCmd {
    pub fn from_proto(req: etcdserverpb::RangeRequest) -> Self {
        Self {
            key: req.key,
            range_end: req.range_end,
            limit: req.limit,
            revision: req.revision,
            sort_order: req.sort_order,
            sort_target: req.sort_target,
            keys_only: req.keys_only,
            count_only: req.count_only,
            min_mod_revision: req.min_mod_revision,
            max_mod_revision: req.max_mod_revision,
            min_create_revision: req.min_create_revision,
            max_create_revision: req.max_create_revision,
        }
    }
}

impl TxnCmd {
    /// Returns true if every branch (including nested txns) contains only `Range` operations.
    pub fn is_readonly(&self) -> bool {
        fn ops_readonly(ops: &[TxnOp]) -> bool {
            ops.iter().all(|op| match op {
                TxnOp::Range(_) => true,
                TxnOp::Txn(nested) => nested.is_readonly(),
                TxnOp::Put(_) | TxnOp::DeleteRange(_) => false,
            })
        }
        ops_readonly(&self.success) && ops_readonly(&self.failure)
    }

    /// Estimated write cost in bytes for backend space quota enforcement (matching etcd `costTxn`).
    pub fn estimated_write_bytes(&self) -> usize {
        fn ops_cost(ops: &[TxnOp]) -> usize {
            ops.iter()
                .map(|op| match op {
                    TxnOp::Put(p) => 256 + p.key.len() + p.value.len(),
                    TxnOp::Txn(nested) => nested.estimated_write_bytes(),
                    TxnOp::Range(_) | TxnOp::DeleteRange(_) => 0,
                })
                .sum()
        }
        ops_cost(&self.success).max(ops_cost(&self.failure))
    }

    /// Strictly parses a protobuf `TxnRequest` per etcd v3 semantics:
    /// - Branches `Compare` by `c.target` FIRST (defaulting to 0 / empty bytes when unset).
    /// - Rejects empty `RequestOp { request: None }` or unknown compare target/result codes.
    pub fn try_from_proto(
        req: etcdserverpb::TxnRequest,
    ) -> std::result::Result<Self, &'static str> {
        let mut compare = Vec::with_capacity(req.compare.len());
        for c in req.compare {
            if !(0..=3).contains(&c.result) {
                return Err("etcdserver: invalid compare result");
            }
            let target = match c.target {
                0 => {
                    let v = match c.target_union {
                        Some(etcdserverpb::compare::TargetUnion::Version(v)) => v,
                        _ => 0,
                    };
                    CompareTargetValue::Version(v)
                }
                1 => {
                    let v = match c.target_union {
                        Some(etcdserverpb::compare::TargetUnion::CreateRevision(v)) => v,
                        _ => 0,
                    };
                    CompareTargetValue::CreateRevision(v)
                }
                2 => {
                    let v = match c.target_union {
                        Some(etcdserverpb::compare::TargetUnion::ModRevision(v)) => v,
                        _ => 0,
                    };
                    CompareTargetValue::ModRevision(v)
                }
                3 => {
                    let v = match c.target_union {
                        Some(etcdserverpb::compare::TargetUnion::Value(v)) => v,
                        _ => Bytes::new(),
                    };
                    CompareTargetValue::Value(v)
                }
                4 => {
                    let v = match c.target_union {
                        Some(etcdserverpb::compare::TargetUnion::Lease(v)) => v,
                        _ => 0,
                    };
                    CompareTargetValue::Lease(v)
                }
                _ => return Err("etcdserver: invalid compare target"),
            };
            compare.push(CompareCmd {
                op: CompareOp::from_i32(c.result),
                key: c.key,
                range_end: c.range_end,
                target,
            });
        }

        fn convert_ops(
            ops: Vec<etcdserverpb::RequestOp>,
        ) -> std::result::Result<Vec<TxnOp>, &'static str> {
            let mut out = Vec::with_capacity(ops.len());
            for op in ops {
                match op.request {
                    Some(etcdserverpb::request_op::Request::RequestRange(r)) => {
                        out.push(TxnOp::Range(RangeCmd::from_proto(r)));
                    }
                    Some(etcdserverpb::request_op::Request::RequestPut(p)) => {
                        out.push(TxnOp::Put(PutCmd::from_proto(p)));
                    }
                    Some(etcdserverpb::request_op::Request::RequestDeleteRange(d)) => {
                        out.push(TxnOp::DeleteRange(DeleteRangeCmd::from_proto(d)));
                    }
                    Some(etcdserverpb::request_op::Request::RequestTxn(t)) => {
                        out.push(TxnOp::Txn(TxnCmd::try_from_proto(t)?));
                    }
                    None => return Err("etcdserver: request op is empty"),
                }
            }
            Ok(out)
        }

        Ok(Self {
            compare,
            success: convert_ops(req.success)?,
            failure: convert_ops(req.failure)?,
        })
    }

    pub fn from_proto(req: etcdserverpb::TxnRequest) -> Self {
        let compare = req
            .compare
            .into_iter()
            .map(|c| {
                let target = match c.target {
                    0 => CompareTargetValue::Version(match c.target_union {
                        Some(etcdserverpb::compare::TargetUnion::Version(v)) => v,
                        _ => 0,
                    }),
                    1 => CompareTargetValue::CreateRevision(match c.target_union {
                        Some(etcdserverpb::compare::TargetUnion::CreateRevision(v)) => v,
                        _ => 0,
                    }),
                    2 => CompareTargetValue::ModRevision(match c.target_union {
                        Some(etcdserverpb::compare::TargetUnion::ModRevision(v)) => v,
                        _ => 0,
                    }),
                    3 => CompareTargetValue::Value(match c.target_union {
                        Some(etcdserverpb::compare::TargetUnion::Value(v)) => v,
                        _ => Bytes::new(),
                    }),
                    4 => CompareTargetValue::Lease(match c.target_union {
                        Some(etcdserverpb::compare::TargetUnion::Lease(v)) => v,
                        _ => 0,
                    }),
                    _ => CompareTargetValue::Version(0),
                };
                CompareCmd {
                    op: CompareOp::from_i32(c.result),
                    key: c.key,
                    range_end: c.range_end,
                    target,
                }
            })
            .collect();

        fn convert_ops(ops: Vec<etcdserverpb::RequestOp>) -> Vec<TxnOp> {
            ops.into_iter()
                .filter_map(|op| match op.request? {
                    etcdserverpb::request_op::Request::RequestRange(r) => {
                        Some(TxnOp::Range(RangeCmd::from_proto(r)))
                    }
                    etcdserverpb::request_op::Request::RequestPut(p) => {
                        Some(TxnOp::Put(PutCmd::from_proto(p)))
                    }
                    etcdserverpb::request_op::Request::RequestDeleteRange(d) => {
                        Some(TxnOp::DeleteRange(DeleteRangeCmd::from_proto(d)))
                    }
                    etcdserverpb::request_op::Request::RequestTxn(t) => {
                        Some(TxnOp::Txn(TxnCmd::from_proto(t)))
                    }
                })
                .collect()
        }

        Self {
            compare,
            success: convert_ops(req.success),
            failure: convert_ops(req.failure),
        }
    }
}

impl StateMachineCommand {
    /// Returns the key ranges touched by this command for CURP conflict detection.
    pub fn key_ranges(&self) -> SmallVec<[KeyRange; 2]> {
        let mut out = SmallVec::new();
        match self {
            Self::Put(p) => out.push(KeyRange::single(p.key.clone())),
            Self::DeleteRange(d) => {
                out.push(KeyRange::from_etcd(d.key.clone(), d.range_end.clone()));
            }
            Self::Txn(t) => collect_txn_ranges(t, &mut out),
            Self::Compact { .. }
            | Self::LeaseGrant { .. }
            | Self::LeaseRevoke { .. }
            | Self::LeaseCheckpoint { .. }
            | Self::Alarm { .. }
            | Self::Auth(_) => {
                out.push(KeyRange::all());
            }
            Self::Noop => {}
        }
        out
    }

    /// Compact binary encoding optimized for Raft log & WAL frames (zero protobuf overhead).
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(64);
        self.encode_into(&mut buf);
        buf.freeze()
    }

    pub fn encode_into(&self, buf: &mut BytesMut) {
        match self {
            Self::Noop => buf.put_u8(0),
            Self::Put(p) => {
                buf.put_u8(1);
                encode_put(p, buf);
            }
            Self::DeleteRange(d) => {
                buf.put_u8(2);
                encode_del(d, buf);
            }
            Self::Txn(t) => {
                buf.put_u8(3);
                encode_txn(t, buf);
            }
            Self::Compact { revision } => {
                buf.put_u8(4);
                buf.put_i64_le(*revision);
            }
            Self::LeaseGrant { id, ttl } => {
                buf.put_u8(5);
                buf.put_i64_le(*id);
                buf.put_i64_le(*ttl);
            }
            Self::LeaseRevoke { id } => {
                buf.put_u8(6);
                buf.put_i64_le(*id);
            }
            Self::Alarm {
                action,
                member_id,
                alarm,
            } => {
                buf.put_u8(7);
                buf.put_u8(*action as u8);
                buf.put_u64_le(*member_id);
                buf.put_u8(*alarm as u8);
            }
            Self::Auth(a) => {
                buf.put_u8(8);
                encode_auth_cmd(a, buf);
            }
            Self::LeaseCheckpoint { checkpoints } => {
                buf.put_u8(9);
                buf.put_u32_le(checkpoints.len() as u32);
                for &(id, rem_ttl) in checkpoints {
                    buf.put_i64_le(id);
                    buf.put_i64_le(rem_ttl);
                }
            }
        }
    }

    pub fn decode(data: Bytes) -> Result<Self> {
        let mut cur = Cursor::new(data);
        let tag = cur.get_u8()?;
        match tag {
            0 => Ok(Self::Noop),
            1 => Ok(Self::Put(decode_put(&mut cur)?)),
            2 => Ok(Self::DeleteRange(decode_del(&mut cur)?)),
            3 => Ok(Self::Txn(decode_txn(&mut cur)?)),
            4 => Ok(Self::Compact {
                revision: cur.get_i64()?,
            }),
            5 => Ok(Self::LeaseGrant {
                id: cur.get_i64()?,
                ttl: cur.get_i64()?,
            }),
            6 => Ok(Self::LeaseRevoke { id: cur.get_i64()? }),
            7 => {
                let action = AlarmAction::from_u8(cur.get_u8()?);
                let member_id = cur.get_i64()? as u64;
                let alarm = AlarmType::from_u8(cur.get_u8()?);
                Ok(Self::Alarm {
                    action,
                    member_id,
                    alarm,
                })
            }
            8 => {
                let mut pos = cur.pos;
                let cmd = decode_auth_cmd(&cur.data, &mut pos)?;
                cur.pos = pos;
                Ok(Self::Auth(cmd))
            }
            9 => {
                let cnt = cur.get_u32()? as usize;
                let rem = cur.data.len().saturating_sub(cur.pos);
                if cnt > rem / 16 {
                    return Err(MvccError::Codec("truncated LeaseCheckpoint entries".into()));
                }
                let mut checkpoints = Vec::with_capacity(cnt);
                for _ in 0..cnt {
                    let id = cur.get_i64()?;
                    let rem_ttl = cur.get_i64()?;
                    checkpoints.push((id, rem_ttl));
                }
                Ok(Self::LeaseCheckpoint { checkpoints })
            }
            other => Err(MvccError::Codec(format!("unknown command tag {other}"))),
        }
    }
}

fn collect_txn_ranges(t: &TxnCmd, out: &mut SmallVec<[KeyRange; 2]>) {
    for c in &t.compare {
        out.push(KeyRange::from_etcd(c.key.clone(), c.range_end.clone()));
    }
    for op in t.success.iter().chain(t.failure.iter()) {
        match op {
            TxnOp::Range(r) => out.push(KeyRange::from_etcd(r.key.clone(), r.range_end.clone())),
            TxnOp::Put(p) => out.push(KeyRange::single(p.key.clone())),
            TxnOp::DeleteRange(d) => {
                out.push(KeyRange::from_etcd(d.key.clone(), d.range_end.clone()));
            }
            TxnOp::Txn(nested) => collect_txn_ranges(nested, out),
        }
    }
}

fn put_bytes(b: &[u8], buf: &mut BytesMut) {
    buf.put_u32_le(b.len() as u32);
    buf.put_slice(b);
}

fn encode_put(p: &PutCmd, buf: &mut BytesMut) {
    put_bytes(&p.key, buf);
    put_bytes(&p.value, buf);
    buf.put_i64_le(p.lease);
    let flags = (p.prev_kv as u8) | ((p.ignore_value as u8) << 1) | ((p.ignore_lease as u8) << 2);
    buf.put_u8(flags);
}

fn encode_del(d: &DeleteRangeCmd, buf: &mut BytesMut) {
    put_bytes(&d.key, buf);
    put_bytes(&d.range_end, buf);
    buf.put_u8(d.prev_kv as u8);
}

fn encode_range(r: &RangeCmd, buf: &mut BytesMut) {
    put_bytes(&r.key, buf);
    put_bytes(&r.range_end, buf);
    buf.put_i64_le(r.limit);
    buf.put_i64_le(r.revision);
    buf.put_i32_le(r.sort_order);
    buf.put_i32_le(r.sort_target);
    let flags = (r.keys_only as u8) | ((r.count_only as u8) << 1);
    buf.put_u8(flags);
    buf.put_i64_le(r.min_mod_revision);
    buf.put_i64_le(r.max_mod_revision);
    buf.put_i64_le(r.min_create_revision);
    buf.put_i64_le(r.max_create_revision);
}

fn encode_txn(t: &TxnCmd, buf: &mut BytesMut) {
    buf.put_u32_le(t.compare.len() as u32);
    for c in &t.compare {
        buf.put_u8(c.op as u8);
        put_bytes(&c.key, buf);
        put_bytes(&c.range_end, buf);
        match &c.target {
            CompareTargetValue::Version(v) => {
                buf.put_u8(0);
                buf.put_i64_le(*v);
            }
            CompareTargetValue::CreateRevision(v) => {
                buf.put_u8(1);
                buf.put_i64_le(*v);
            }
            CompareTargetValue::ModRevision(v) => {
                buf.put_u8(2);
                buf.put_i64_le(*v);
            }
            CompareTargetValue::Value(v) => {
                buf.put_u8(3);
                put_bytes(v, buf);
            }
            CompareTargetValue::Lease(v) => {
                buf.put_u8(4);
                buf.put_i64_le(*v);
            }
        }
    }
    encode_txn_ops(&t.success, buf);
    encode_txn_ops(&t.failure, buf);
}

fn encode_txn_ops(ops: &[TxnOp], buf: &mut BytesMut) {
    buf.put_u32_le(ops.len() as u32);
    for op in ops {
        match op {
            TxnOp::Range(r) => {
                buf.put_u8(0);
                encode_range(r, buf);
            }
            TxnOp::Put(p) => {
                buf.put_u8(1);
                encode_put(p, buf);
            }
            TxnOp::DeleteRange(d) => {
                buf.put_u8(2);
                encode_del(d, buf);
            }
            TxnOp::Txn(nested) => {
                buf.put_u8(3);
                encode_txn(nested, buf);
            }
        }
    }
}

struct Cursor {
    data: Bytes,
    pos: usize,
}

impl Cursor {
    fn new(data: Bytes) -> Self {
        Self { data, pos: 0 }
    }

    fn get_u8(&mut self) -> Result<u8> {
        if self.pos >= self.data.len() {
            return Err(MvccError::Codec("unexpected eof reading u8".into()));
        }
        let v = self.data[self.pos];
        self.pos += 1;
        Ok(v)
    }

    fn get_u32(&mut self) -> Result<u32> {
        if self.pos + 4 > self.data.len() {
            return Err(MvccError::Codec("unexpected eof reading u32".into()));
        }
        let v = u32::from_le_bytes(
            self.data[self.pos..self.pos + 4]
                .try_into()
                .unwrap_or([0; 4]),
        );
        self.pos += 4;
        Ok(v)
    }

    fn get_i32(&mut self) -> Result<i32> {
        Ok(self.get_u32()? as i32)
    }

    fn get_i64(&mut self) -> Result<i64> {
        if self.pos + 8 > self.data.len() {
            return Err(MvccError::Codec("unexpected eof reading i64".into()));
        }
        let v = i64::from_le_bytes(
            self.data[self.pos..self.pos + 8]
                .try_into()
                .unwrap_or([0; 8]),
        );
        self.pos += 8;
        Ok(v)
    }

    /// Zero-copy slice out of the backing `Bytes`!
    fn get_bytes(&mut self) -> Result<Bytes> {
        let len = self.get_u32()? as usize;
        if self.pos + len > self.data.len() {
            return Err(MvccError::Codec("unexpected eof reading bytes".into()));
        }
        let slice = self.data.slice(self.pos..self.pos + len);
        self.pos += len;
        Ok(slice)
    }
}

fn decode_put(cur: &mut Cursor) -> Result<PutCmd> {
    let key = cur.get_bytes()?;
    let value = cur.get_bytes()?;
    let lease = cur.get_i64()?;
    let flags = cur.get_u8()?;
    Ok(PutCmd {
        key,
        value,
        lease,
        prev_kv: (flags & 1) != 0,
        ignore_value: (flags & 2) != 0,
        ignore_lease: (flags & 4) != 0,
    })
}

fn decode_del(cur: &mut Cursor) -> Result<DeleteRangeCmd> {
    let key = cur.get_bytes()?;
    let range_end = cur.get_bytes()?;
    let prev_kv = cur.get_u8()? != 0;
    Ok(DeleteRangeCmd {
        key,
        range_end,
        prev_kv,
    })
}

fn decode_range(cur: &mut Cursor) -> Result<RangeCmd> {
    let key = cur.get_bytes()?;
    let range_end = cur.get_bytes()?;
    let limit = cur.get_i64()?;
    let revision = cur.get_i64()?;
    let sort_order = cur.get_i32()?;
    let sort_target = cur.get_i32()?;
    let flags = cur.get_u8()?;
    let min_mod_revision = cur.get_i64()?;
    let max_mod_revision = cur.get_i64()?;
    let min_create_revision = cur.get_i64()?;
    let max_create_revision = cur.get_i64()?;
    Ok(RangeCmd {
        key,
        range_end,
        limit,
        revision,
        sort_order,
        sort_target,
        keys_only: (flags & 1) != 0,
        count_only: (flags & 2) != 0,
        min_mod_revision,
        max_mod_revision,
        min_create_revision,
        max_create_revision,
    })
}

fn decode_txn(cur: &mut Cursor) -> Result<TxnCmd> {
    let cmp_len = cur.get_u32()? as usize;
    let mut compare = Vec::with_capacity(cmp_len);
    for _ in 0..cmp_len {
        let op = CompareOp::from_i32(cur.get_u8()? as i32);
        let key = cur.get_bytes()?;
        let range_end = cur.get_bytes()?;
        let target = match cur.get_u8()? {
            0 => CompareTargetValue::Version(cur.get_i64()?),
            1 => CompareTargetValue::CreateRevision(cur.get_i64()?),
            2 => CompareTargetValue::ModRevision(cur.get_i64()?),
            3 => CompareTargetValue::Value(cur.get_bytes()?),
            4 => CompareTargetValue::Lease(cur.get_i64()?),
            t => return Err(MvccError::Codec(format!("unknown compare target {t}"))),
        };
        compare.push(CompareCmd {
            op,
            key,
            range_end,
            target,
        });
    }
    let success = decode_txn_ops(cur)?;
    let failure = decode_txn_ops(cur)?;
    Ok(TxnCmd {
        compare,
        success,
        failure,
    })
}

fn decode_txn_ops(cur: &mut Cursor) -> Result<Vec<TxnOp>> {
    let n = cur.get_u32()? as usize;
    let mut ops = Vec::with_capacity(n);
    for _ in 0..n {
        match cur.get_u8()? {
            0 => ops.push(TxnOp::Range(decode_range(cur)?)),
            1 => ops.push(TxnOp::Put(decode_put(cur)?)),
            2 => ops.push(TxnOp::DeleteRange(decode_del(cur)?)),
            3 => ops.push(TxnOp::Txn(decode_txn(cur)?)),
            t => return Err(MvccError::Codec(format!("unknown txn op tag {t}"))),
        }
    }
    Ok(ops)
}

/// Output of a `Range` query.
#[derive(Debug, Clone)]
pub struct RangeOutput {
    pub revision: i64,
    pub kvs: Vec<StoredKv>,
    pub more: bool,
    pub count: i64,
}

#[derive(Debug, Clone)]
pub struct PutOutput {
    pub revision: i64,
    pub prev_kv: Option<StoredKv>,
}

#[derive(Debug, Clone)]
pub struct DeleteRangeOutput {
    pub revision: i64,
    pub deleted: i64,
    pub prev_kvs: Vec<StoredKv>,
}

#[derive(Debug, Clone)]
pub enum TxnOpResult {
    Range(RangeOutput),
    Put(PutOutput),
    DeleteRange(DeleteRangeOutput),
    Txn(TxnOutput),
}

#[derive(Debug, Clone)]
pub struct TxnOutput {
    pub revision: i64,
    pub succeeded: bool,
    pub responses: Vec<TxnOpResult>,
}

#[derive(Debug, Clone)]
pub enum CommandResult {
    Put(PutOutput),
    DeleteRange(DeleteRangeOutput),
    Txn(TxnOutput),
    Compact {
        revision: i64,
    },
    LeaseGrant {
        id: i64,
        ttl: i64,
        revision: i64,
    },
    LeaseRevoke {
        revision: i64,
    },
    LeaseCheckpoint {
        revision: i64,
    },
    Alarm {
        revision: i64,
        alarms: Vec<AlarmMember>,
    },
    Auth {
        revision: i64,
        auth_revision: u64,
    },
    Noop {
        revision: i64,
    },
}

#[derive(Debug, Clone)]
pub struct ApplyOutput {
    pub revision: i64,
    pub result: CommandResult,
    pub events: SmallVec<[MvccEvent; 2]>,
}

fn encode_stored_kv(kv: &StoredKv, buf: &mut BytesMut) {
    put_bytes(&kv.key, buf);
    put_bytes(&kv.value, buf);
    buf.put_i64_le(kv.create_revision);
    buf.put_i64_le(kv.mod_revision);
    buf.put_i64_le(kv.version);
    buf.put_i64_le(kv.lease);
}

fn decode_stored_kv(cur: &mut Cursor) -> Result<StoredKv> {
    let key = cur.get_bytes()?;
    let value = cur.get_bytes()?;
    let create_revision = cur.get_i64()?;
    let mod_revision = cur.get_i64()?;
    let version = cur.get_i64()?;
    let lease = cur.get_i64()?;
    Ok(StoredKv {
        key,
        value,
        create_revision,
        mod_revision,
        version,
        lease,
    })
}

fn encode_range_output(out: &RangeOutput, buf: &mut BytesMut) {
    buf.put_i64_le(out.revision);
    buf.put_u8(u8::from(out.more));
    buf.put_i64_le(out.count);
    buf.put_u32_le(out.kvs.len() as u32);
    for kv in &out.kvs {
        encode_stored_kv(kv, buf);
    }
}

fn decode_range_output(cur: &mut Cursor) -> Result<RangeOutput> {
    let revision = cur.get_i64()?;
    let more = cur.get_u8()? != 0;
    let count = cur.get_i64()?;
    let n = cur.get_u32()? as usize;
    let rem = cur.data.len().saturating_sub(cur.pos);
    if n > rem / 40 {
        return Err(MvccError::Codec(
            "range_output kvs count exceeds buffer".into(),
        ));
    }
    let mut kvs = Vec::with_capacity(n);
    for _ in 0..n {
        kvs.push(decode_stored_kv(cur)?);
    }
    Ok(RangeOutput {
        revision,
        kvs,
        more,
        count,
    })
}

fn encode_put_output(out: &PutOutput, buf: &mut BytesMut) {
    buf.put_i64_le(out.revision);
    match &out.prev_kv {
        Some(kv) => {
            buf.put_u8(1);
            encode_stored_kv(kv, buf);
        }
        None => buf.put_u8(0),
    }
}

fn decode_put_output(cur: &mut Cursor) -> Result<PutOutput> {
    let revision = cur.get_i64()?;
    let prev_kv = if cur.get_u8()? != 0 {
        Some(decode_stored_kv(cur)?)
    } else {
        None
    };
    Ok(PutOutput { revision, prev_kv })
}

fn encode_del_output(out: &DeleteRangeOutput, buf: &mut BytesMut) {
    buf.put_i64_le(out.revision);
    buf.put_i64_le(out.deleted);
    buf.put_u32_le(out.prev_kvs.len() as u32);
    for kv in &out.prev_kvs {
        encode_stored_kv(kv, buf);
    }
}

fn decode_del_output(cur: &mut Cursor) -> Result<DeleteRangeOutput> {
    let revision = cur.get_i64()?;
    let deleted = cur.get_i64()?;
    let n = cur.get_u32()? as usize;
    let rem = cur.data.len().saturating_sub(cur.pos);
    if n > rem / 40 {
        return Err(MvccError::Codec(
            "del_output prev_kvs count exceeds buffer".into(),
        ));
    }
    let mut prev_kvs = Vec::with_capacity(n);
    for _ in 0..n {
        prev_kvs.push(decode_stored_kv(cur)?);
    }
    Ok(DeleteRangeOutput {
        revision,
        deleted,
        prev_kvs,
    })
}

fn encode_txn_output(out: &TxnOutput, buf: &mut BytesMut) {
    buf.put_i64_le(out.revision);
    buf.put_u8(u8::from(out.succeeded));
    buf.put_u32_le(out.responses.len() as u32);
    for r in &out.responses {
        match r {
            TxnOpResult::Range(ro) => {
                buf.put_u8(0);
                encode_range_output(ro, buf);
            }
            TxnOpResult::Put(po) => {
                buf.put_u8(1);
                encode_put_output(po, buf);
            }
            TxnOpResult::DeleteRange(do_) => {
                buf.put_u8(2);
                encode_del_output(do_, buf);
            }
            TxnOpResult::Txn(to) => {
                buf.put_u8(3);
                encode_txn_output(to, buf);
            }
        }
    }
}

fn decode_txn_output(cur: &mut Cursor) -> Result<TxnOutput> {
    let revision = cur.get_i64()?;
    let succeeded = cur.get_u8()? != 0;
    let n = cur.get_u32()? as usize;
    let rem = cur.data.len().saturating_sub(cur.pos);
    if n > rem {
        return Err(MvccError::Codec(
            "txn_output responses count exceeds buffer".into(),
        ));
    }
    let mut responses = Vec::with_capacity(n);
    for _ in 0..n {
        match cur.get_u8()? {
            0 => responses.push(TxnOpResult::Range(decode_range_output(cur)?)),
            1 => responses.push(TxnOpResult::Put(decode_put_output(cur)?)),
            2 => responses.push(TxnOpResult::DeleteRange(decode_del_output(cur)?)),
            3 => responses.push(TxnOpResult::Txn(decode_txn_output(cur)?)),
            other => {
                return Err(MvccError::Codec(format!(
                    "unknown txn_op_result tag {other}"
                )));
            }
        }
    }
    Ok(TxnOutput {
        revision,
        succeeded,
        responses,
    })
}

impl CommandResult {
    /// Compact zero-protobuf wire encoder for Leader->Follower binary write forwarding
    /// (`Put`, `DeleteRange`, `Txn`).
    pub fn encode_wire(&self) -> Option<Bytes> {
        let mut buf = BytesMut::with_capacity(64);
        match self {
            Self::Put(po) => {
                buf.put_u8(1);
                encode_put_output(po, &mut buf);
            }
            Self::DeleteRange(do_) => {
                buf.put_u8(2);
                encode_del_output(do_, &mut buf);
            }
            Self::Txn(to) => {
                buf.put_u8(3);
                encode_txn_output(to, &mut buf);
            }
            _ => return None,
        }
        Some(buf.freeze())
    }

    pub fn decode_wire(data: Bytes) -> Result<Self> {
        let mut cur = Cursor::new(data);
        match cur.get_u8()? {
            1 => Ok(Self::Put(decode_put_output(&mut cur)?)),
            2 => Ok(Self::DeleteRange(decode_del_output(&mut cur)?)),
            3 => Ok(Self::Txn(decode_txn_output(&mut cur)?)),
            other => Err(MvccError::Codec(format!(
                "unknown command_result tag {other}"
            ))),
        }
    }
}

#[cfg(test)]
mod wire_tests {
    use super::*;

    #[test]
    fn test_command_result_wire_roundtrip() {
        let kv = StoredKv {
            key: Bytes::from_static(b"k1"),
            value: Bytes::from_static(b"v1"),
            create_revision: 2,
            mod_revision: 5,
            version: 3,
            lease: 42,
        };
        let put_res = CommandResult::Put(PutOutput {
            revision: 5,
            prev_kv: Some(kv.clone()),
        });
        let raw = put_res.encode_wire().expect("encode put");
        match CommandResult::decode_wire(raw).expect("decode put") {
            CommandResult::Put(po) => {
                assert_eq!(po.revision, 5);
                let pk = po.prev_kv.expect("prev_kv");
                assert_eq!(pk.key.as_ref(), b"k1");
                assert_eq!(pk.lease, 42);
            }
            other => panic!("unexpected {other:?}"),
        }

        let txn_res = CommandResult::Txn(TxnOutput {
            revision: 9,
            succeeded: true,
            responses: vec![
                TxnOpResult::Range(RangeOutput {
                    revision: 9,
                    kvs: vec![kv],
                    more: true,
                    count: 2,
                }),
                TxnOpResult::Put(PutOutput {
                    revision: 9,
                    prev_kv: None,
                }),
                TxnOpResult::DeleteRange(DeleteRangeOutput {
                    revision: 9,
                    deleted: 1,
                    prev_kvs: Vec::new(),
                }),
            ],
        });
        let raw_t = txn_res.encode_wire().expect("encode txn");
        match CommandResult::decode_wire(raw_t).expect("decode txn") {
            CommandResult::Txn(to) => {
                assert_eq!(to.revision, 9);
                assert!(to.succeeded);
                assert_eq!(to.responses.len(), 3);
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}
