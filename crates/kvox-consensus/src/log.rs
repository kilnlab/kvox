use std::collections::VecDeque;

use crate::types::{LogEntry, LogIndex, Term};

/// In-memory Raft log anchored at `(snapshot_index, snapshot_term)`.
///
/// Entries in `entries` have strictly contiguous indices:
/// `entries[i].index == snapshot_index + 1 + i as u64`.
#[derive(Debug, Default)]
pub struct RaftLog {
    snapshot_index: LogIndex,
    snapshot_term: Term,
    entries: VecDeque<LogEntry>,
}

impl RaftLog {
    pub fn new(snapshot_index: LogIndex, snapshot_term: Term, initial: Vec<LogEntry>) -> Self {
        let mut log = Self {
            snapshot_index,
            snapshot_term,
            entries: VecDeque::with_capacity(initial.len().max(256)),
        };
        for e in initial {
            if e.index > snapshot_index {
                log.entries.push_back(e);
            }
        }
        log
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

    #[inline]
    pub fn entry_at(&self, index: LogIndex) -> Option<&LogEntry> {
        if index <= self.snapshot_index {
            return None;
        }
        let offset = (index - self.snapshot_index - 1) as usize;
        self.entries.get(offset)
    }

    pub fn append(&mut self, entry: LogEntry) {
        debug_assert_eq!(entry.index, self.last_index() + 1);
        self.entries.push_back(entry);
    }

    /// Truncates entries with `index > keep_through`. Returns true if any entries were removed.
    pub fn truncate_after(&mut self, keep_through: LogIndex) -> bool {
        if keep_through >= self.last_index() {
            return false;
        }
        let new_len = keep_through.saturating_sub(self.snapshot_index) as usize;
        self.entries.truncate(new_len);
        true
    }

    /// Returns entries in `[start_index, end_index]` up to `max_bytes`.
    pub fn slice(&self, start_index: LogIndex, max_bytes: usize) -> Vec<LogEntry> {
        if start_index <= self.snapshot_index || start_index > self.last_index() {
            return Vec::new();
        }
        let start_off = (start_index - self.snapshot_index - 1) as usize;
        let mut out = Vec::new();
        let mut bytes = 0usize;
        for entry in self.entries.iter().skip(start_off) {
            let sz = entry.data.len() + 32;
            if !out.is_empty() && bytes + sz > max_bytes {
                break;
            }
            bytes += sz;
            out.push(entry.clone());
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
        self.entries
            .iter()
            .skip(start_off)
            .take(count)
            .cloned()
            .collect()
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
            self.entries.pop_front();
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
