use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use bytes::Bytes;

use crate::types::{LogIndex, OutboundMessage, PersistBatch};

/// Optional on-demand WAL entry payload reader allowing [`crate::log::RaftLog`] to evict
/// payloads of already-persisted, already-applied entries from RAM and re-read them via
/// lock-free positional `pread` if a lagging follower requests them.
pub trait LogPayloadReader: Send + Sync {
    fn read_entry_data(&self, index: LogIndex) -> Option<Bytes>;
}

/// Deterministic monotonic clock abstraction (milliseconds).
///
/// Production uses [`SystemClock`] backed by `std::time::Instant`;
/// `kvox-sim` injects a virtual deterministic clock with configurable clock drift.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;
}

/// Real monotonic wall clock for production nodes.
#[derive(Debug)]
pub struct SystemClock {
    origin: Instant,
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemClock {
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Clock for SystemClock {
    #[inline]
    fn now_ms(&self) -> u64 {
        self.origin.elapsed().as_millis() as u64
    }
}

/// Virtual clock for unit tests and deterministic simulation.
#[derive(Debug, Default)]
pub struct VirtualClock {
    now: AtomicU64,
}

impl VirtualClock {
    pub fn new(initial_ms: u64) -> Self {
        Self {
            now: AtomicU64::new(initial_ms),
        }
    }

    pub fn set_ms(&self, ms: u64) {
        self.now.store(ms, Ordering::SeqCst);
    }

    pub fn advance_ms(&self, delta: u64) -> u64 {
        self.now.fetch_add(delta, Ordering::SeqCst) + delta
    }
}

impl Clock for VirtualClock {
    #[inline]
    fn now_ms(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }
}

/// Transport abstraction for sending peer consensus messages.
pub trait Transport: Send + Sync {
    type Error;
    fn send(&self, msg: OutboundMessage) -> Result<(), Self::Error>;
}

/// Storage abstraction for persisting consensus WAL/Snapshot batches.
pub trait ConsensusStorage: Send + Sync {
    type Error;
    fn submit_persist(&self, batch: PersistBatch) -> Result<(), Self::Error>;
}
