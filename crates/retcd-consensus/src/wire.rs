use bytes::{BufMut, Bytes, BytesMut};
use smallvec::SmallVec;

use crate::types::{ConsensusError, KeySpan, LogEntry, ProposeId, RaftMessage, SpecEntry};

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
        } => {
            dst.put_u8(3);
            dst.put_u64_le(*term);
            dst.put_u64_le(*candidate_id);
            dst.put_u64_le(*last_log_index);
            dst.put_u64_le(*last_log_term);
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
                match e.propose_id {
                    Some(pid) => {
                        dst.put_u8(1);
                        dst.put_u64_le(pid.client_id);
                        dst.put_u64_le(pid.seq_num);
                    }
                    None => dst.put_u8(0),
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
                let has_pid = c.u8()? != 0;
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
        6 => Ok(RaftMessage::AppendEntriesResp {
            term: c.u64()?,
            from: c.u64()?,
            success: c.u8()? != 0,
            match_index: c.u64()?,
            conflict_term: c.u64()?,
            conflict_index: c.u64()?,
            echo_send_ms: c.u64()?,
            echo_read_round: c.u64()?,
        }),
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
