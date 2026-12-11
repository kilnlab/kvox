use std::ops::Bound;

use bytes::Bytes;

/// Exact etcd v3 key range specification.
///
/// Encoding rules (matching etcd):
/// - `range_end` empty => single key `[key, key]`
/// - `key == [0x00]` and `range_end == [0x00]` => all keys `[, +inf)`
/// - `range_end == [0x00]` => `[key, +inf)`
/// - otherwise => half-open `[key, range_end)`
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum KeyRange {
    Single(Bytes),
    /// Half-open `[start, end)` where `end = None` means unbounded `+inf`.
    Range {
        start: Bytes,
        end: Option<Bytes>,
    },
    /// Matches every key (used by global operations like Compact / LeaseRevoke).
    All,
}

impl KeyRange {
    pub fn from_etcd(key: Bytes, range_end: Bytes) -> Self {
        if range_end.is_empty() {
            Self::Single(key)
        } else if range_end.as_ref() == [0u8] {
            if key.as_ref() == [0u8] || key.is_empty() {
                Self::All
            } else {
                Self::Range {
                    start: key,
                    end: None,
                }
            }
        } else {
            Self::Range {
                start: key,
                end: Some(range_end),
            }
        }
    }

    pub fn single(key: Bytes) -> Self {
        Self::Single(key)
    }

    pub fn all() -> Self {
        Self::All
    }

    pub fn is_empty_range(&self) -> bool {
        match self {
            Self::Range {
                start,
                end: Some(end),
            } => start >= end,
            _ => false,
        }
    }

    pub fn contains(&self, k: &[u8]) -> bool {
        match self {
            Self::All => true,
            Self::Single(s) => s.as_ref() == k,
            Self::Range { start, end } => {
                if k < start.as_ref() {
                    return false;
                }
                match end {
                    Some(e) => k < e.as_ref(),
                    None => true,
                }
            }
        }
    }

    /// Returns true if `self` and `other` share at least one possible key.
    /// Used by CURP speculative pool for commutativity conflict detection.
    pub fn overlaps(&self, other: &Self) -> bool {
        if self.is_empty_range() || other.is_empty_range() {
            return false;
        }
        match (self, other) {
            (Self::All, _) | (_, Self::All) => true,
            (Self::Single(a), Self::Single(b)) => a == b,
            (Self::Single(k), r) | (r, Self::Single(k)) => r.contains(k),
            (Self::Range { start: s1, end: e1 }, Self::Range { start: s2, end: e2 }) => {
                let s1_lt_e2 = match e2 {
                    Some(e2) => s1 < e2,
                    None => true,
                };
                let s2_lt_e1 = match e1 {
                    Some(e1) => s2 < e1,
                    None => true,
                };
                s1_lt_e2 && s2_lt_e1
            }
        }
    }

    /// If this range is mathematically equivalent to a prefix match (`k.starts_with(prefix)`),
    /// returns `Some(prefix)` with zero allocations.
    ///
    /// Matches both standard etcd prefix ranges `[p, prefix_end(p))` and all-`0xff` prefixes
    /// `[0xff.., +inf)`.
    #[inline]
    pub fn as_prefix(&self) -> Option<&[u8]> {
        let Self::Range { start, end } = self else {
            return None;
        };
        if start.is_empty() {
            return None;
        }
        match start.iter().rposition(|&b| b < 0xff) {
            None => {
                if end.is_none() {
                    Some(start.as_ref())
                } else {
                    None
                }
            }
            Some(idx) => {
                let e = end.as_deref()?;
                if e.len() == idx + 1 && e[..idx] == start[..idx] && e[idx] == start[idx] + 1 {
                    Some(start.as_ref())
                } else {
                    None
                }
            }
        }
    }

    pub fn bounds(&self) -> (Bound<Bytes>, Bound<Bytes>) {
        match self {
            Self::All => (Bound::Unbounded, Bound::Unbounded),
            Self::Single(k) => (Bound::Included(k.clone()), Bound::Included(k.clone())),
            Self::Range { start, end } => {
                let lo = if start.is_empty() {
                    Bound::Unbounded
                } else {
                    Bound::Included(start.clone())
                };
                let hi = match end {
                    Some(e) => Bound::Excluded(e.clone()),
                    None => Bound::Unbounded,
                };
                (lo, hi)
            }
        }
    }
}

/// Computes the etcd prefix `range_end` for `prefix` (incrementing the last non-0xff byte).
pub fn prefix_end(prefix: &[u8]) -> Bytes {
    if prefix.is_empty() {
        return Bytes::from_static(&[0u8]);
    }
    let mut end = prefix.to_vec();
    while let Some(last) = end.last_mut() {
        if *last < 0xff {
            *last += 1;
            return Bytes::from(end);
        }
        end.pop();
    }
    Bytes::from_static(&[0u8])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_range_overlap_and_contains() {
        let a = KeyRange::single(Bytes::from_static(b"a"));
        let b = KeyRange::single(Bytes::from_static(b"b"));
        assert!(!a.overlaps(&b));
        assert!(a.overlaps(&a));

        let prefix_foo = KeyRange::from_etcd(Bytes::from_static(b"foo/"), prefix_end(b"foo/"));
        assert!(prefix_foo.contains(b"foo/1"));
        assert!(prefix_foo.contains(b"foo/z"));
        assert!(!prefix_foo.contains(b"foo0"));
        assert!(prefix_foo.overlaps(&KeyRange::single(Bytes::from_static(b"foo/bar"))));
        assert!(!prefix_foo.overlaps(&KeyRange::single(Bytes::from_static(b"bar/1"))));

        let all = KeyRange::from_etcd(Bytes::from_static(&[0]), Bytes::from_static(&[0]));
        assert_eq!(all, KeyRange::All);
        assert!(all.overlaps(&a));

        assert_eq!(prefix_foo.as_prefix(), Some(b"foo/".as_slice()));
        let prefix_ff =
            KeyRange::from_etcd(Bytes::from_static(&[b'a', 0xff]), prefix_end(&[b'a', 0xff]));
        assert_eq!(prefix_ff.as_prefix(), Some([b'a', 0xff].as_slice()));
        let prefix_all_ff =
            KeyRange::from_etcd(Bytes::from_static(&[0xff, 0xff]), prefix_end(&[0xff, 0xff]));
        assert_eq!(prefix_all_ff.as_prefix(), Some([0xff, 0xff].as_slice()));
        let arbitrary = KeyRange::from_etcd(Bytes::from_static(b"a"), Bytes::from_static(b"z"));
        assert_eq!(arbitrary.as_prefix(), None);
        assert_eq!(a.as_prefix(), None);
        assert_eq!(all.as_prefix(), None);
    }
}
