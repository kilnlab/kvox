use bytes::{BufMut, Bytes, BytesMut};
use smallvec::SmallVec;

use crate::types::{
    ConsensusError, EntryType, KeySpan, LogEntry, NodeId, ProposeId, RaftMessage, SpecEntry,
};

/// 4-byte magic prefix for v0.6.0+ internal Peer TCP/TLS protocol handshake (`"KVPX"`).
/// Interpreted as u32 LE (`1,481,660,000`), this is >> `MAX_FRAME_LEN` (64 MiB), enabling
/// zero-ambiguity backward-compatible fallback when talking to legacy v0.5.0 peers!
pub const PEER_WIRE_MAGIC: [u8; 4] = *b"KVPX";
pub const PEER_HANDSHAKE_LEN: usize = 32;
pub const PEER_WIRE_MIN_VERSION: u16 = 1;
pub const PEER_WIRE_MAX_VERSION: u16 = 2;

/// Feature capability bits negotiated during internal Peer wire handshake.
pub const PEER_FEAT_MEMBER_ATTRS: u64 = 1 << 0;
pub const PEER_FEAT_PEER_CLOCK_ECHO: u64 = 1 << 1;
pub const PEER_FEAT_STREAM_SNAPSHOT: u64 = 1 << 2;
pub const PEER_FEAT_ALL: u64 =
    PEER_FEAT_MEMBER_ATTRS | PEER_FEAT_PEER_CLOCK_ECHO | PEER_FEAT_STREAM_SNAPSHOT;

/// Explicit internal Peer connection version & capability handshake frame (32 bytes fixed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerHandshake {
    pub min_version: u16,
    pub max_version: u16,
    pub features: u64,
    pub sender_id: NodeId,
    pub cluster_id: u64,
}

impl PeerHandshake {
    pub fn current(sender_id: NodeId, cluster_id: u64) -> Self {
        Self {
            min_version: PEER_WIRE_MIN_VERSION,
            max_version: PEER_WIRE_MAX_VERSION,
            features: PEER_FEAT_ALL,
            sender_id,
            cluster_id,
        }
    }

    pub fn encode(&self) -> [u8; PEER_HANDSHAKE_LEN] {
        let mut out = [0u8; PEER_HANDSHAKE_LEN];
        out[0..4].copy_from_slice(&PEER_WIRE_MAGIC);
        out[4..6].copy_from_slice(&self.min_version.to_le_bytes());
        out[6..8].copy_from_slice(&self.max_version.to_le_bytes());
        out[8..16].copy_from_slice(&self.features.to_le_bytes());
        out[16..24].copy_from_slice(&self.sender_id.to_le_bytes());
        out[24..32].copy_from_slice(&self.cluster_id.to_le_bytes());
        out
    }

    pub fn decode(buf: &[u8; PEER_HANDSHAKE_LEN]) -> Result<Self, ConsensusError> {
        if buf[0..4] != PEER_WIRE_MAGIC {
            return Err(ConsensusError::Wire("invalid peer handshake magic".into()));
        }
        let min_version = u16::from_le_bytes([buf[4], buf[5]]);
        let max_version = u16::from_le_bytes([buf[6], buf[7]]);
        if min_version == 0 || min_version > max_version {
            return Err(ConsensusError::Wire(format!(
                "invalid peer wire version range {min_version}..={max_version}"
            )));
        }
        let features = u64::from_le_bytes(buf[8..16].try_into().unwrap_or([0; 8]));
        let sender_id = u64::from_le_bytes(buf[16..24].try_into().unwrap_or([0; 8]));
        let cluster_id = u64::from_le_bytes(buf[24..32].try_into().unwrap_or([0; 8]));
        Ok(Self {
            min_version,
            max_version,
            features,
            sender_id,
            cluster_id,
        })
    }
}

/// Negotiated protocol version and feature intersection for an active Peer connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NegotiatedPeerCaps {
    pub version: u16,
    pub features: u64,
    pub remote_id: NodeId,
}

impl NegotiatedPeerCaps {
    pub fn legacy_v1() -> Self {
        Self {
            version: 1,
            features: PEER_FEAT_MEMBER_ATTRS,
            remote_id: 0,
        }
    }

    #[inline]
    pub fn supports_stream_snapshot(&self) -> bool {
        (self.features & PEER_FEAT_STREAM_SNAPSHOT) != 0
    }

    #[inline]
    pub fn supports_peer_clock_echo(&self) -> bool {
        (self.features & PEER_FEAT_PEER_CLOCK_ECHO) != 0
    }
}

pub fn negotiate_handshake(
    local: PeerHandshake,
    remote: PeerHandshake,
) -> Result<NegotiatedPeerCaps, ConsensusError> {
    let low = local.min_version.max(remote.min_version);
    let high = local.max_version.min(remote.max_version);
    if low > high {
        return Err(ConsensusError::Wire(format!(
            "incompatible peer wire versions: local={}..={}, remote={}..={}",
            local.min_version, local.max_version, remote.min_version, remote.max_version
        )));
    }
    if local.cluster_id != 0 && remote.cluster_id != 0 && local.cluster_id != remote.cluster_id {
        return Err(ConsensusError::Wire(format!(
            "peer cluster_id mismatch: local={}, remote={}",
            local.cluster_id, remote.cluster_id
        )));
    }
    Ok(NegotiatedPeerCaps {
        version: high,
        features: local.features & remote.features,
        remote_id: remote.sender_id,
    })
}

/// Compact zero-protobuf binary wire codec for peer-to-peer Raft messages.
pub fn encode_message(msg: &RaftMessage, dst: &mut BytesMut) {
    match msg {
        RaftMessage::PreVoteReq {
            term,
            candidate_id,
            last_log_index,
            last_log_term,
        } => {
            dst.put_u8(1);
            dst.put_u64_le(*term);
            dst.put_u64_le(*candidate_id);
            dst.put_u64_le(*last_log_index);
            dst.put_u64_le(*last_log_term);
        }
        RaftMessage::PreVoteResp {
            term,
            from,
            vote_granted,
        } => {
            dst.put_u8(2);
            dst.put_u64_le(*term);
            dst.put_u64_le(*from);
            dst.put_u8(*vote_granted as u8);
        }
        RaftMessage::RequestVoteReq {
            term,
            candidate_id,
            last_log_index,
            last_log_term,
            is_leader_transfer,
        } => {
            dst.put_u8(3);
            dst.put_u64_le(*term);
            dst.put_u64_le(*candidate_id);
            dst.put_u64_le(*last_log_index);
            dst.put_u64_le(*last_log_term);
            dst.put_u8(u8::from(*is_leader_transfer));
        }
        RaftMessage::RequestVoteResp {
            term,
            from,
            vote_granted,
            spec_pool,
        } => {
            dst.put_u8(4);
            dst.put_u64_le(*term);
            dst.put_u64_le(*from);
            dst.put_u8(*vote_granted as u8);
            dst.put_u32_le(spec_pool.len() as u32);
            for s in spec_pool {
                encode_spec_entry(s, dst);
            }
        }
        RaftMessage::AppendEntriesReq {
            term,
            leader_id,
            prev_log_index,
            prev_log_term,
            entries,
            leader_commit,
            send_ms,
            read_round,
        } => {
            dst.put_u8(5);
            dst.put_u64_le(*term);
            dst.put_u64_le(*leader_id);
            dst.put_u64_le(*prev_log_index);
            dst.put_u64_le(*prev_log_term);
            dst.put_u64_le(*leader_commit);
            dst.put_u64_le(*send_ms);
            dst.put_u64_le(*read_round);
            dst.put_u32_le(entries.len() as u32);
            for e in entries {
                dst.put_u64_le(e.index);
                dst.put_u64_le(e.term);
                let mut flags = 0u8;
                if e.propose_id.is_some() {
                    flags |= 1;
                }
                if e.entry_type == EntryType::ConfChange {
                    flags |= 2;
                }
                dst.put_u8(flags);
                if let Some(pid) = e.propose_id {
                    dst.put_u64_le(pid.client_id);
                    dst.put_u64_le(pid.seq_num);
                }
                dst.put_u32_le(e.data.len() as u32);
                dst.put_slice(&e.data);
            }
        }
        RaftMessage::AppendEntriesResp {
            term,
            from,
            success,
            match_index,
            conflict_term,
            conflict_index,
            echo_send_ms,
            echo_read_round,
            peer_clock_ms,
        } => {
            dst.put_u8(6);
            dst.put_u64_le(*term);
            dst.put_u64_le(*from);
            dst.put_u8(*success as u8);
            dst.put_u64_le(*match_index);
            dst.put_u64_le(*conflict_term);
            dst.put_u64_le(*conflict_index);
            dst.put_u64_le(*echo_send_ms);
            dst.put_u64_le(*echo_read_round);
            dst.put_u64_le(*peer_clock_ms);
        }
        RaftMessage::InstallSnapshotReq {
            term,
            leader_id,
            last_included_index,
            last_included_term,
            data,
            send_ms,
        } => {
            dst.put_u8(7);
            dst.put_u64_le(*term);
            dst.put_u64_le(*leader_id);
            dst.put_u64_le(*last_included_index);
            dst.put_u64_le(*last_included_term);
            dst.put_u64_le(*send_ms);
            dst.put_u32_le(data.len() as u32);
            dst.put_slice(data);
        }
        RaftMessage::InstallSnapshotResp {
            term,
            from,
            success,
            match_index,
            echo_send_ms,
        } => {
            dst.put_u8(8);
            dst.put_u64_le(*term);
            dst.put_u64_le(*from);
            dst.put_u8(*success as u8);
            dst.put_u64_le(*match_index);
            dst.put_u64_le(*echo_send_ms);
        }
        RaftMessage::TimeoutNow { term, leader_id } => {
            dst.put_u8(9);
            dst.put_u64_le(*term);
            dst.put_u64_le(*leader_id);
        }
        RaftMessage::MemberAttrsAnnounce {
            from,
            name,
            client_urls,
        } => {
            dst.put_u8(10);
            dst.put_u64_le(*from);
            dst.put_u32_le(name.len() as u32);
            dst.put_slice(name.as_bytes());
            dst.put_u32_le(client_urls.len() as u32);
            for u in client_urls {
                dst.put_u32_le(u.len() as u32);
                dst.put_slice(u.as_bytes());
            }
        }
        RaftMessage::InstallSnapshotChunkReq {
            term,
            leader_id,
            snapshot_id,
            last_included_index,
            last_included_term,
            offset,
            data,
            done,
            send_ms,
        } => {
            dst.put_u8(11);
            dst.put_u64_le(*term);
            dst.put_u64_le(*leader_id);
            dst.put_u64_le(*snapshot_id);
            dst.put_u64_le(*last_included_index);
            dst.put_u64_le(*last_included_term);
            dst.put_u64_le(*offset);
            dst.put_u8(u8::from(*done));
            dst.put_u64_le(*send_ms);
            dst.put_u32_le(data.len() as u32);
            dst.put_slice(data);
        }
        RaftMessage::InstallSnapshotChunkResp {
            term,
            from,
            snapshot_id,
            accepted,
            next_offset,
            done,
            match_index,
            echo_send_ms,
        } => {
            dst.put_u8(12);
            dst.put_u64_le(*term);
            dst.put_u64_le(*from);
            dst.put_u64_le(*snapshot_id);
            dst.put_u8(u8::from(*accepted));
            dst.put_u64_le(*next_offset);
            dst.put_u8(u8::from(*done));
            dst.put_u64_le(*match_index);
            dst.put_u64_le(*echo_send_ms);
        }
    }
}

fn encode_spec_entry(s: &SpecEntry, dst: &mut BytesMut) {
    dst.put_u64_le(s.id.client_id);
    dst.put_u64_le(s.id.seq_num);
    dst.put_u64_le(s.term);
    dst.put_u32_le(s.data.len() as u32);
    dst.put_slice(&s.data);
    dst.put_u32_le(s.spans.len() as u32);
    for sp in &s.spans {
        match sp {
            KeySpan::Single(k) => {
                dst.put_u8(0);
                dst.put_u32_le(k.len() as u32);
                dst.put_slice(k);
            }
            KeySpan::Range { start, end } => {
                dst.put_u8(1);
                dst.put_u32_le(start.len() as u32);
                dst.put_slice(start);
                match end {
                    Some(e) => {
                        dst.put_u8(1);
                        dst.put_u32_le(e.len() as u32);
                        dst.put_slice(e);
                    }
                    None => dst.put_u8(0),
                }
            }
            KeySpan::All => dst.put_u8(2),
        }
    }
}

pub fn decode_message(data: Bytes) -> Result<RaftMessage, ConsensusError> {
    let mut c = Reader { data, pos: 0 };
    let tag = c.u8()?;
    match tag {
        1 => Ok(RaftMessage::PreVoteReq {
            term: c.u64()?,
            candidate_id: c.u64()?,
            last_log_index: c.u64()?,
            last_log_term: c.u64()?,
        }),
        2 => Ok(RaftMessage::PreVoteResp {
            term: c.u64()?,
            from: c.u64()?,
            vote_granted: c.u8()? != 0,
        }),
        3 => Ok(RaftMessage::RequestVoteReq {
            term: c.u64()?,
            candidate_id: c.u64()?,
            last_log_index: c.u64()?,
            last_log_term: c.u64()?,
            is_leader_transfer: c.u8()? != 0,
        }),
        4 => {
            let term = c.u64()?;
            let from = c.u64()?;
            let vote_granted = c.u8()? != 0;
            let n = c.u32()? as usize;
            let mut spec_pool = Vec::with_capacity(n);
            for _ in 0..n {
                spec_pool.push(decode_spec_entry(&mut c)?);
            }
            Ok(RaftMessage::RequestVoteResp {
                term,
                from,
                vote_granted,
                spec_pool,
            })
        }
        5 => {
            let term = c.u64()?;
            let leader_id = c.u64()?;
            let prev_log_index = c.u64()?;
            let prev_log_term = c.u64()?;
            let leader_commit = c.u64()?;
            let send_ms = c.u64()?;
            let read_round = c.u64()?;
            let n = c.u32()? as usize;
            let mut entries = Vec::with_capacity(n);
            for _ in 0..n {
                let index = c.u64()?;
                let eterm = c.u64()?;
                let flags = c.u8()?;
                let has_pid = (flags & 1) != 0;
                let entry_type = if (flags & 2) != 0 {
                    EntryType::ConfChange
                } else {
                    EntryType::Normal
                };
                let propose_id = if has_pid {
                    Some(ProposeId {
                        client_id: c.u64()?,
                        seq_num: c.u64()?,
                    })
                } else {
                    None
                };
                let edata = c.bytes()?;
                entries.push(LogEntry {
                    index,
                    term: eterm,
                    entry_type,
                    propose_id,
                    data: edata,
                });
            }
            Ok(RaftMessage::AppendEntriesReq {
                term,
                leader_id,
                prev_log_index,
                prev_log_term,
                entries,
                leader_commit,
                send_ms,
                read_round,
            })
        }
        6 => {
            let term = c.u64()?;
            let from = c.u64()?;
            let success = c.u8()? != 0;
            let match_index = c.u64()?;
            let conflict_term = c.u64()?;
            let conflict_index = c.u64()?;
            let echo_send_ms = c.u64()?;
            let echo_read_round = c.u64()?;
            // Backward compatible with v0.5.0 peers that omit trailing `peer_clock_ms`.
            let peer_clock_ms = if c.remaining() >= 8 { c.u64()? } else { 0 };
            Ok(RaftMessage::AppendEntriesResp {
                term,
                from,
                success,
                match_index,
                conflict_term,
                conflict_index,
                echo_send_ms,
                echo_read_round,
                peer_clock_ms,
            })
        }
        7 => Ok(RaftMessage::InstallSnapshotReq {
            term: c.u64()?,
            leader_id: c.u64()?,
            last_included_index: c.u64()?,
            last_included_term: c.u64()?,
            send_ms: c.u64()?,
            data: c.bytes()?,
        }),
        8 => Ok(RaftMessage::InstallSnapshotResp {
            term: c.u64()?,
            from: c.u64()?,
            success: c.u8()? != 0,
            match_index: c.u64()?,
            echo_send_ms: c.u64()?,
        }),
        9 => Ok(RaftMessage::TimeoutNow {
            term: c.u64()?,
            leader_id: c.u64()?,
        }),
        10 => {
            let from = c.u64()?;
            let name_b = c.bytes()?;
            let name = String::from_utf8(name_b.to_vec())
                .map_err(|e| ConsensusError::Wire(format!("invalid name utf8: {e}")))?;
            let n = c.u32()? as usize;
            let mut client_urls = Vec::with_capacity(n);
            for _ in 0..n {
                let ub = c.bytes()?;
                let u = String::from_utf8(ub.to_vec())
                    .map_err(|e| ConsensusError::Wire(format!("invalid url utf8: {e}")))?;
                client_urls.push(u);
            }
            Ok(RaftMessage::MemberAttrsAnnounce {
                from,
                name,
                client_urls,
            })
        }
        11 => Ok(RaftMessage::InstallSnapshotChunkReq {
            term: c.u64()?,
            leader_id: c.u64()?,
            snapshot_id: c.u64()?,
            last_included_index: c.u64()?,
            last_included_term: c.u64()?,
            offset: c.u64()?,
            done: c.u8()? != 0,
            send_ms: c.u64()?,
            data: c.bytes()?,
        }),
        12 => Ok(RaftMessage::InstallSnapshotChunkResp {
            term: c.u64()?,
            from: c.u64()?,
            snapshot_id: c.u64()?,
            accepted: c.u8()? != 0,
            next_offset: c.u64()?,
            done: c.u8()? != 0,
            match_index: c.u64()?,
            echo_send_ms: c.u64()?,
        }),
        other => Err(ConsensusError::Wire(format!("unknown message tag {other}"))),
    }
}

fn decode_spec_entry(c: &mut Reader) -> Result<SpecEntry, ConsensusError> {
    let client_id = c.u64()?;
    let seq_num = c.u64()?;
    let term = c.u64()?;
    let data = c.bytes()?;
    let n = c.u32()? as usize;
    let mut spans = SmallVec::with_capacity(n);
    for _ in 0..n {
        match c.u8()? {
            0 => spans.push(KeySpan::Single(c.bytes()?)),
            1 => {
                let start = c.bytes()?;
                let end = if c.u8()? != 0 { Some(c.bytes()?) } else { None };
                spans.push(KeySpan::Range { start, end });
            }
            2 => spans.push(KeySpan::All),
            t => return Err(ConsensusError::Wire(format!("unknown span tag {t}"))),
        }
    }
    Ok(SpecEntry {
        id: ProposeId { client_id, seq_num },
        term,
        data,
        spans,
    })
}

struct Reader {
    data: Bytes,
    pos: usize,
}

impl Reader {
    #[inline]
    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn u8(&mut self) -> Result<u8, ConsensusError> {
        if self.pos >= self.data.len() {
            return Err(ConsensusError::Wire("eof u8".into()));
        }
        let v = self.data[self.pos];
        self.pos += 1;
        Ok(v)
    }

    fn u32(&mut self) -> Result<u32, ConsensusError> {
        if self.pos + 4 > self.data.len() {
            return Err(ConsensusError::Wire("eof u32".into()));
        }
        let v = u32::from_le_bytes(
            self.data[self.pos..self.pos + 4]
                .try_into()
                .unwrap_or([0; 4]),
        );
        self.pos += 4;
        Ok(v)
    }

    fn u64(&mut self) -> Result<u64, ConsensusError> {
        if self.pos + 8 > self.data.len() {
            return Err(ConsensusError::Wire("eof u64".into()));
        }
        let v = u64::from_le_bytes(
            self.data[self.pos..self.pos + 8]
                .try_into()
                .unwrap_or([0; 8]),
        );
        self.pos += 8;
        Ok(v)
    }

    fn bytes(&mut self) -> Result<Bytes, ConsensusError> {
        let len = self.u32()? as usize;
        if self.pos + len > self.data.len() {
            return Err(ConsensusError::Wire("eof bytes".into()));
        }
        let b = self.data.slice(self.pos..self.pos + len);
        self.pos += len;
        Ok(b)
    }
}
