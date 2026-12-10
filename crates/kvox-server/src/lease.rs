use std::time::{Duration, Instant};

use parking_lot::RwLock;
use rustc_hash::FxHashMap;

/// Tracks lease expiration deadlines on the leader.
///
/// Actual lease creation, key attachment, and revocation/expiry are replicated
/// deterministically through Raft into `MvccStore`.
#[derive(Debug, Default)]
pub struct LeaseTracker {
    deadlines: RwLock<FxHashMap<i64, (i64, Instant)>>,
}

impl LeaseTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn on_grant(&self, id: i64, ttl_secs: i64) {
        let ttl = ttl_secs.max(1);
        let deadline = Instant::now() + Duration::from_secs(ttl as u64);
        self.deadlines.write().insert(id, (ttl, deadline));
    }

    pub fn on_revoke(&self, id: i64) {
        self.deadlines.write().remove(&id);
    }

    /// Re-seeds deadlines for all existing leases upon leader promotion or restart.
    pub fn reset_all_from_store(&self, leases: &[(i64, i64)]) {
        let now = Instant::now();
        let mut map = self.deadlines.write();
        map.clear();
        for &(id, ttl) in leases {
            let ttl = ttl.max(1);
            map.insert(id, (ttl, now + Duration::from_secs(ttl as u64)));
        }
    }

    /// Renews a lease deadline; returns granted TTL if active, or `None` if unknown.
    pub fn keep_alive(&self, id: i64) -> Option<i64> {
        let mut map = self.deadlines.write();
        let (ttl, deadline) = map.get_mut(&id)?;
        *deadline = Instant::now() + Duration::from_secs((*ttl).max(1) as u64);
        Some(*ttl)
    }

    /// Returns remaining TTL in seconds (clamped to `>= 0`), or `None` if not tracked.
    pub fn remaining_ttl(&self, id: i64) -> Option<i64> {
        let map = self.deadlines.read();
        let (_, deadline) = map.get(&id)?;
        let now = Instant::now();
        if *deadline <= now {
            Some(0)
        } else {
            Some(deadline.saturating_duration_since(now).as_secs() as i64)
        }
    }

    /// Returns all lease IDs whose deadline has passed.
    pub fn expired_leases(&self) -> Vec<i64> {
        let now = Instant::now();
        let map = self.deadlines.read();
        map.iter()
            .filter_map(|(&id, &(_, dl))| if now >= dl { Some(id) } else { None })
            .collect()
    }
}
