//! Pipelined Raft, LeaseRead, Batched ReadIndex, and CURP 1-RTT consensus engine.

pub mod curp;
pub mod log;
pub mod raft;
pub mod traits;
pub mod types;
pub mod wire;

pub use curp::{curp_fast_quorum, curp_recovery_threshold, SpecPool};
pub use log::RaftLog;
pub use raft::RaftCore;
pub use traits::{Clock, ConsensusStorage, LogPayloadReader, SystemClock, Transport, VirtualClock};
pub use types::{
    decode_snapshot_envelope, decode_snapshot_envelope_v2, decode_snapshot_envelope_v3,
    encode_snapshot_envelope, encode_snapshot_envelope_v2, encode_snapshot_envelope_v3,
    read_snapshot_envelope_v2_header, read_snapshot_envelope_v3_header,
    write_snapshot_envelope_v2_header, write_snapshot_envelope_v3_header, ChunkInstallAction,
    ClusterConfig, ConfChange, ConsensusError, CurpFastAck, CurpProposeOutcome, EntryType,
    HardState, KeySpan, LinearizableReadDecision, LogEntry, LogIndex, MemberInfo, NodeId,
    OutboundMessage, PersistBatch, ProposeId, RaftConfig, RaftMessage, Ready, Role,
    SnapshotEnvelopeMeta, SpecEntry, Term,
};
pub use wire::{
    decode_message, encode_message, negotiate_handshake, NegotiatedPeerCaps, PeerHandshake,
    PEER_FEAT_ALL, PEER_FEAT_MEMBER_ATTRS, PEER_FEAT_PEER_CLOCK_ECHO, PEER_FEAT_STREAM_SNAPSHOT,
    PEER_HANDSHAKE_LEN, PEER_WIRE_MAGIC, PEER_WIRE_MAX_VERSION, PEER_WIRE_MIN_VERSION,
};
