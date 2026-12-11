use std::collections::VecDeque;
use std::sync::Arc;

use bytes::Bytes;

use crate::traits::LogPayloadReader;
use crate::types::{EntryType, LogEntry, LogIndex, ProposeId, Term};

const ENTRY_OVERHEAD_BYTES: usize = 48;

#[derive(Debug, Clone)]
struct LogSlot {
    index: LogIndex,
    term: Term,
    entry_type: EntryType,
    propose_id: Option<ProposeId>,
    data_len: usize,
    /// `Some(bytes)` while hot in RAM; `None` once evicted to on-demand WAL `pread`.
    data: Option<Bytes>,
}

impl LogSlot {
    fn from_entry(e: LogEntry) -> Self {
        let data_len = e.data.len();
        Self {
            index: e.index,
            term: e.term,
            entry_type: e.entry_type,
            propose_id: e.propose_id,
            data_len,
            data: Some(e.data),
        }
    }

    #[inline]
    fn total_bytes(&self) -> usize {
        self.data_len + ENTRY_OVERHEAD_BYTES
    }

    #[inline]
    fn in_memory_bytes(&self) -> usize {
        self.data.as_ref().map_or(0, Bytes::len) + ENTRY_OVERHEAD_BYTES
    }
}

/// In-memory Raft log anchored at `(snapshot_index, snapshot_term)` with exact byte-size
/// tracking and optional on-demand WAL `pread` eviction for cold persisted payloads.
///
/// Entries in `entries` have strictly contiguous indices:
/// `entries[i].index == snapshot_index + 1 + i as u64`.
#[derive(Default)]
pub struct RaftLog {
    snapshot_index: LogIndex,
    snapshot_term: Term,
    entries: VecDeque<LogSlot>,
    /// Total logical bytes across all entries currently retained since `snapshot_index`.
    total_bytes: usize,
    /// Actual RAM bytes currently pinned by resident payloads in `entries`.
    in_memory_bytes: usize,
    payload_reader: Option<Arc<dyn LogPayloadReader>>,
}

impl std::fmt::Debug for RaftLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RaftLog")
            .field("snapshot_index", &self.snapshot_index)
            .field("snapshot_term", &self.snapshot_term)
            .field("len", &self.entries.len())
            .field("total_bytes", &self.total_bytes)
            .field("in_memory_bytes", &self.in_memory_bytes)
            .field("has_payload_reader", &self.payload_reader.is_some())
            .finish()
    }
}

impl RaftLog {
    pub fn new(snapshot_index: LogIndex, snapshot_term: Term, initial: Vec<LogEntry>) -> Self {
        let mut log = Self {
            snapshot_index,
            snapshot_term,
            entries: VecDeque::with_capacity(initial.len().max(256)),
            total_bytes: 0,
            in_memory_bytes: 0,
            payload_reader: None,
        };
        for e in initial {
            if e.index > snapshot_index {
                let slot = LogSlot::from_entry(e);
                log.total_bytes += slot.total_bytes();
                log.in_memory_bytes += slot.in_memory_bytes();
                log.entries.push_back(slot);
            }
        }
        log
    }

    pub fn set_payload_reader(&mut self, reader: Arc<dyn LogPayloadReader>) {
        self.payload_reader = Some(reader);
    }

    #[inline]
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    #[inline]
    pub fn in_memory_bytes(&self) -> usize {
        self.in_memory_bytes
    }

    #[inline]
    pub fn snapshot_index(&self) -> LogIndex {
        self.snapshot_index
    }

    #[inline]
    pub fn snapshot_term(&self) -> Term {
        self.snapshot_term
    }

    #[inline]
    pub fn first_index(&self) -> LogIndex {
        self.snapshot_index + 1
    }

    #[inline]
    pub fn last_index(&self) -> LogIndex {
        self.snapshot_index + self.entries.len() as u64
    }

    #[inline]
    pub fn last_term(&self) -> Term {
        self.entries.back().map_or(self.snapshot_term, |e| e.term)
    }

    #[inline]
    pub fn term_at(&self, index: LogIndex) -> Option<Term> {
        if index == self.snapshot_index {
            return Some(self.snapshot_term);
        }
        if index < self.snapshot_index {
            return None;
        }
        let offset = (index - self.snapshot_index - 1) as usize;
        self.entries.get(offset).map(|e| e.term)
    }

    /// Zero-I/O metadata lookup (never triggers WAL `pread` even for evicted cold entries).
    #[inline]
    pub fn entry_meta_at(&self, index: LogIndex) -> Option<(Term, EntryType, Option<ProposeId>)> {
        if index <= self.snapshot_index {
            return None;
        }
        let offset = (index - self.snapshot_index - 1) as usize;
        self.entries
            .get(offset)
            .map(|e| (e.term, e.entry_type, e.propose_id))
    }

    fn hydrate_slot(&self, slot: &LogSlot) -> Option<LogEntry> {
        let data = match &slot.data {
            Some(b) => b.clone(),
            None => self.payload_reader.as_ref()?.read_entry_data(slot.index)?,
        };
        Some(LogEntry {
            index: slot.index,
            term: slot.term,
            entry_type: slot.entry_type,
            propose_id: slot.propose_id,
            data,
        })
    }

    #[inline]
    pub fn entry_at(&self, index: LogIndex) -> Option<LogEntry> {
        if index <= self.snapshot_index {
            return None;
        }
        let offset = (index - self.snapshot_index - 1) as usize;
        let slot = self.entries.get(offset)?;
        self.hydrate_slot(slot)
    }

    pub fn append(&mut self, entry: LogEntry) {
        debug_assert_eq!(entry.index, self.last_index() + 1);
        let slot = LogSlot::from_entry(entry);
        self.total_bytes += slot.total_bytes();
        self.in_memory_bytes += slot.in_memory_bytes();
        self.entries.push_back(slot);
    }

    /// Evicts in-memory payloads of already-persisted, already-applied entries (`<= max_evict_index`)
    /// until `in_memory_bytes <= max_hot_bytes`. ConfChange entries remain resident.
    /// Returns RAM bytes reclaimed.
    pub fn evict_persisted_payloads(
        &mut self,
        max_evict_index: LogIndex,
        max_hot_bytes: usize,
    ) -> usize {
        if self.payload_reader.is_none() || self.in_memory_bytes <= max_hot_bytes {
            return 0;
        }
        let mut freed = 0usize;
        for slot in &mut self.entries {
            if slot.index > max_evict_index || self.in_memory_bytes <= max_hot_bytes {
                break;
            }
            if slot.entry_type == EntryType::ConfChange || slot.data_len == 0 {
                continue;
            }
            if let Some(payload) = slot.data.take() {
                let sz = payload.len();
                self.in_memory_bytes = self.in_memory_bytes.saturating_sub(sz);
                freed += sz;
            }
        }
        freed
    }

    /// Truncates entries with `index > keep_through`. Returns true if any entries were removed.
    pub fn truncate_after(&mut self, keep_through: LogIndex) -> bool {
        if keep_through >= self.last_index() {
            return false;
        }
        let new_len = keep_through.saturating_sub(self.snapshot_index) as usize;
        while self.entries.len() > new_len {
            if let Some(removed) = self.entries.pop_back() {
                self.total_bytes = self.total_bytes.saturating_sub(removed.total_bytes());
                self.in_memory_bytes = self
                    .in_memory_bytes
                    .saturating_sub(removed.in_memory_bytes());
            }
        }
        true
    }

    /// Returns entries in `[start_index, end_index]` up to `max_bytes`, hydrating any
    /// evicted cold payloads transparently via `payload_reader`.
    pub fn slice(&self, start_index: LogIndex, max_bytes: usize) -> Vec<LogEntry> {
        if start_index <= self.snapshot_index || start_index > self.last_index() {
            return Vec::new();
        }
        let start_off = (start_index - self.snapshot_index - 1) as usize;
        let mut out = Vec::new();
        let mut bytes = 0usize;
        for slot in self.entries.iter().skip(start_off) {
            let sz = slot.data_len + 32;
            if !out.is_empty() && bytes + sz > max_bytes {
                break;
            }
            let Some(entry) = self.hydrate_slot(slot) else {
                break;
            };
            bytes += sz;
            out.push(entry);
        }
        out
    }

    /// Returns entries in inclusive range `[from, to]`.
    pub fn range_inclusive(&self, from: LogIndex, to: LogIndex) -> Vec<LogEntry> {
        if from > to || to <= self.snapshot_index {
            return Vec::new();
        }
        let actual_from = from.max(self.first_index());
        let actual_to = to.min(self.last_index());
        if actual_from > actual_to {
            return Vec::new();
        }
        let start_off = (actual_from - self.snapshot_index - 1) as usize;
        let count = (actual_to - actual_from + 1) as usize;
        let mut out = Vec::with_capacity(count);
        for slot in self.entries.iter().skip(start_off).take(count) {
            if let Some(entry) = self.hydrate_slot(slot) {
                out.push(entry);
            } else {
                break;
            }
        }
        out
    }

    /// Finds the first index whose term equals `target_term` (for fast AppendEntries backtrack).
    pub fn first_index_of_term(&self, target_term: Term) -> LogIndex {
        for e in &self.entries {
            if e.term == target_term {
                return e.index;
            }
        }
        self.first_index()
    }

    /// Finds the last index whose term equals `target_term` (leader backtrack optimization).
    pub fn last_index_of_term(&self, target_term: Term) -> Option<LogIndex> {
        for e in self.entries.iter().rev() {
            if e.term == target_term {
                return Some(e.index);
            }
        }
        if self.snapshot_term == target_term {
            Some(self.snapshot_index)
        } else {
            None
        }
    }

    /// Compacts log entries up through `compact_index` after a durable snapshot is taken.
    pub fn compact_to(&mut self, compact_index: LogIndex) {
        if compact_index <= self.snapshot_index || compact_index > self.last_index() {
            return;
        }
        let Some(term) = self.term_at(compact_index) else {
            return;
        };
        let drop_count = (compact_index - self.snapshot_index) as usize;
        for _ in 0..drop_count {
            if let Some(removed) = self.entries.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(removed.total_bytes());
                self.in_memory_bytes = self
                    .in_memory_bytes
                    .saturating_sub(removed.in_memory_bytes());
            }
        }
        if self.entries.capacity() > self.entries.len().saturating_mul(2).max(2048) {
            self.entries.shrink_to_fit();
        }
        self.snapshot_index = compact_index;
        self.snapshot_term = term;
    }

    /// Installs an external snapshot from a leader, resetting the log prefix if needed.
    pub fn install_snapshot(&mut self, last_index: LogIndex, last_term: Term) {
        if last_index <= self.snapshot_index {
            return;
        }
        if self.term_at(last_index) == Some(last_term) {
            self.compact_to(last_index);
            return;
        }
        self.entries.clear();
        self.total_bytes = 0;
        self.in_memory_bytes = 0;
        self.snapshot_index = last_index;
        self.snapshot_term = last_term;
    }

    pub fn is_up_to_date(&self, cand_last_index: LogIndex, cand_last_term: Term) -> bool {
        let my_term = self.last_term();
        let my_index = self.last_index();
        cand_last_term > my_term || (cand_last_term == my_term && cand_last_index >= my_index)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
