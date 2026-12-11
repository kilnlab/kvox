use std::time::{Duration, Instant};

use parking_lot::RwLock;
use rustc_hash::FxHashMap;

/// Default interval between replicated `LeaseCheckpoint` batches (matching stock etcd's 5m).
pub const DEFAULT_LEASE_CHECKPOINT_INTERVAL: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Copy)]
struct LeaseDeadline {
    granted_ttl: i64,
    deadline: Instant,
    expiring: bool,
    next_checkpoint_at: Instant,
}

/// Tracks lease expiration deadlines and checkpoint schedules on the leader.
///
/// Actual lease creation, key attachment, checkpoints, and revocation/expiry are replicated
/// deterministically through Raft into `MvccStore`.
#[derive(Debug)]
pub struct LeaseTracker {
    deadlines: RwLock<FxHashMap<i64, LeaseDeadline>>,
    checkpoint_interval: Duration,
}

impl Default for LeaseTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl LeaseTracker {
    pub fn new() -> Self {
        Self::with_checkpoint_interval(DEFAULT_LEASE_CHECKPOINT_INTERVAL)
    }

    pub fn with_checkpoint_interval(checkpoint_interval: Duration) -> Self {
        Self {
            deadlines: RwLock::new(FxHashMap::default()),
            checkpoint_interval: checkpoint_interval.max(Duration::from_millis(50)),
        }
    }

    pub fn on_grant(&self, id: i64, ttl_secs: i64) {
        let ttl = ttl_secs.max(1);
        let now = Instant::now();
        let deadline = now + Duration::from_secs(ttl as u64);
        self.deadlines.write().insert(
            id,
            LeaseDeadline {
                granted_ttl: ttl,
                deadline,
                expiring: false,
                next_checkpoint_at: now + self.checkpoint_interval,
            },
        );
    }

    pub fn on_revoke(&self, id: i64) {
        self.deadlines.write().remove(&id);
    }

    /// Updates a tracked lease deadline when a replicated `LeaseCheckpoint` applies.
    pub fn on_checkpoint(&self, id: i64, remaining_ttl: i64) {
        let now = Instant::now();
        let mut map = self.deadlines.write();
        if let Some(entry) = map.get_mut(&id) {
            if !entry.expiring {
                let rem = remaining_ttl.max(0) as u64;
                entry.deadline = now + Duration::from_secs(rem);
                entry.next_checkpoint_at = now + self.checkpoint_interval;
            }
        }
    }

    /// Re-seeds deadlines for all existing leases upon leader promotion or restart, honoring any
    /// replicated `remaining_ttl` checkpoints so long-lived leases do not reset to full TTL across
    /// leader elections.
    pub fn reset_all_from_store(&self, leases: &[(i64, i64, Option<i64>)]) {
        let now = Instant::now();
        let mut map = self.deadlines.write();
        map.clear();
        for &(id, granted_ttl, remaining_ttl) in leases {
            let granted = granted_ttl.max(1);
            let effective_rem = remaining_ttl.unwrap_or(granted).max(0) as u64;
            map.insert(
                id,
                LeaseDeadline {
                    granted_ttl: granted,
                    deadline: now + Duration::from_secs(effective_rem),
                    expiring: false,
                    next_checkpoint_at: now + self.checkpoint_interval,
                },
            );
        }
    }

    /// Renews a lease deadline; returns granted TTL if active, or `None` if unknown, expired,
    /// or already marked expiring for Raft revocation (preventing KeepAlive vs expiry resurrection).
    pub fn keep_alive(&self, id: i64) -> Option<i64> {
        let now = Instant::now();
        let mut map = self.deadlines.write();
        let entry = map.get_mut(&id)?;
        if entry.expiring || now >= entry.deadline {
            return None;
        }
        entry.deadline = now + Duration::from_secs(entry.granted_ttl.max(1) as u64);
        entry.next_checkpoint_at = now + self.checkpoint_interval;
        Some(entry.granted_ttl)
    }

    /// Returns remaining TTL in seconds (clamped to `>= 0`), or `None` if not tracked.
    pub fn remaining_ttl(&self, id: i64) -> Option<i64> {
        let map = self.deadlines.read();
        let entry = map.get(&id)?;
        if entry.expiring {
            return Some(0);
        }
        let now = Instant::now();
        if entry.deadline <= now {
            Some(0)
        } else {
            Some(entry.deadline.saturating_duration_since(now).as_secs() as i64)
        }
    }

    /// Atomically selects all newly expired lease IDs and marks them `expiring = true` under the
    /// write lock so concurrent `keep_alive` calls can NEVER resurrect an expired lease while
    /// `LeaseRevoke` is in flight through Raft.
    pub fn take_expired_for_revoke(&self) -> Vec<i64> {
        let now = Instant::now();
        let mut map = self.deadlines.write();
        let mut expired = Vec::new();
        for (&id, entry) in map.iter_mut() {
            if !entry.expiring && now >= entry.deadline {
                entry.expiring = true;
                expired.push(id);
            }
        }
        expired
    }

    /// Clears the `expiring` flag if a `LeaseRevoke` proposal failed before entering Raft
    /// (e.g. leader stepped down), allowing the next tick/leader to retry cleanly.
    pub fn clear_expiring(&self, ids: &[i64]) {
        let mut map = self.deadlines.write();
        for id in ids {
            if let Some(entry) = map.get_mut(id) {
                entry.expiring = false;
            }
        }
    }

    /// Returns up to `limit` leases due for periodic replicated `LeaseCheckpoint` persistence.
    pub fn take_due_checkpoints(&self, limit: usize) -> Vec<(i64, i64)> {
        let now = Instant::now();
        let mut map = self.deadlines.write();
        let mut due = Vec::new();
        for (&id, entry) in map.iter_mut() {
            if due.len() >= limit {
                break;
            }
            if !entry.expiring && now >= entry.next_checkpoint_at && entry.deadline > now {
                let rem = entry.deadline.saturating_duration_since(now).as_secs() as i64;
                entry.next_checkpoint_at = now + self.checkpoint_interval;
                due.push((id, rem));
            }
        }
        due
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_p1_lease_keep_alive_cannot_resurrect_expired_lease() {
        let tracker = LeaseTracker::new();
        tracker.on_grant(7, 1);
        // Simulate expiry by setting deadline in the past directly.
        {
            let mut map = tracker.deadlines.write();
            let entry = map.get_mut(&7).expect("lease present");
            entry.deadline = Instant::now() - Duration::from_secs(1);
        }
        let expired = tracker.take_expired_for_revoke();
        assert_eq!(expired, vec![7]);
        // Second call must not duplicate an already-expiring lease!
        assert!(tracker.take_expired_for_revoke().is_empty());
        // KeepAlive MUST NOT resurrect a lease whose deadline has passed / is expiring!
        assert_eq!(
            tracker.keep_alive(7),
            None,
            "expired/expiring lease must never be resurrected by keep_alive"
        );
    }

    #[test]
    fn test_p1_lease_checkpoint_preserved_across_leader_reset() {
        let tracker = LeaseTracker::with_checkpoint_interval(Duration::from_millis(50));
        tracker.reset_all_from_store(&[(42, 600, Some(12))]);
        let rem = tracker.remaining_ttl(42).expect("tracked");
        assert!(
            (10..=12).contains(&rem),
            "remaining TTL after leader failover must honor checkpointed 12s, not 600s (got {rem})"
        );
    }
}
