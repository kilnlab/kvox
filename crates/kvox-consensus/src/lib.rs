//! Pipelined Raft, LeaseRead, Batched ReadIndex, and CURP 1-RTT consensus engine.

pub mod curp;
pub mod log;
pub mod raft;
pub mod traits;
pub mod types;
pub mod wire;

pub use curp::SpecPool;
pub use log::RaftLog;
pub use raft::RaftCore;
pub use traits::{Clock, ConsensusStorage, SystemClock, Transport, VirtualClock};
pub use types::{
    decode_snapshot_envelope, decode_snapshot_envelope_v2, encode_snapshot_envelope,
    encode_snapshot_envelope_v2, ClusterConfig, ConfChange, ConsensusError, CurpFastAck,
    CurpProposeOutcome, EntryType, HardState, KeySpan, LinearizableReadDecision, LogEntry,
    LogIndex, MemberInfo, NodeId, OutboundMessage, PersistBatch, ProposeId, RaftConfig,
    RaftMessage, Ready, Role, SpecEntry, Term,
};
pub use wire::{decode_message, encode_message};
