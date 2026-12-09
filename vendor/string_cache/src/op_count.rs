//! Per-thread counts of the creations of dynamic atoms: an insert into the
//! dynamic set (of a new or an existing entry, so every intern) or a clone of
//! a dynamic atom. Drops are not counted: every reference is dropped once, so
//! the operations on the entries are twice the creations. Static and inline
//! atoms never reach the counter.
//!
//! The counts are kept in total and per bucket of the entry's keyed hash, and
//! the busiest bucket is tracked, so a caller can bound the work on any one
//! entry. Two names that share a bucket share a count, which only
//! over-counts. Not part of the upstream package (see the README).

use std::cell::Cell;
use std::marker::PhantomData;

/// Buckets of the per-name counts, indexed by bits 12 to 21 of the keyed
/// hash, above the dynamic set's own bucket bits.
pub const BUCKETS: usize = 1024;

struct Counts {
    epoch: Cell<u32>,
    total: Cell<u32>,
    hottest: Cell<u32>,
    per: [Cell<u32>; BUCKETS],
}

thread_local! {
    static COUNTS: Counts = const {
        Counts {
            epoch: Cell::new(0),
            total: Cell::new(0),
            hottest: Cell::new(0),
            per: [const { Cell::new(0) }; BUCKETS],
        }
    };
}

/// Count one creation of the dynamic atom whose entry has the keyed hash
/// `hash`.
#[inline]
pub(crate) fn note(hash: u32) {
    let _ = COUNTS.try_with(|counts| {
        counts.total.set(counts.total.get().saturating_add(1));
        if let Some(bucket) = counts.per.get(((hash >> 12) as usize) & (BUCKETS - 1)) {
            let n = bucket.get().saturating_add(1);
            bucket.set(n);
            if n > counts.hottest.get() {
                counts.hottest.set(n);
            }
        }
    });
}

/// A counting session: the creations on this thread since [`begin`]. It
/// cannot leave the thread, and a later [`begin`] on the thread ends it.
#[derive(Debug)]
pub struct Session {
    epoch: u32,
    tls: usize,
    _thread: PhantomData<*const ()>,
}

/// Start a session on this thread: its counts are zeroed, and any earlier
/// session of the thread reads as ended from then on.
pub fn begin() -> Session {
    COUNTS
        .try_with(|counts| {
            let epoch = counts.epoch.get().wrapping_add(1);
            counts.epoch.set(epoch);
            counts.total.set(0);
            counts.hottest.set(0);
            for bucket in &counts.per {
                bucket.set(0);
            }
            Session {
                epoch,
                tls: counts as *const Counts as usize,
                _thread: PhantomData,
            }
        })
        .unwrap_or(Session {
            epoch: 0,
            tls: 0,
            _thread: PhantomData,
        })
}

/// The creations since `session` began: in total, and in the busiest bucket.
/// `None` if the session has ended or belongs to another thread, which a
/// caller must treat as over any limit.
pub fn read(session: &Session) -> Option<(u32, u32)> {
    COUNTS
        .try_with(|counts| {
            if counts as *const Counts as usize == session.tls && counts.epoch.get() == session.epoch {
                Some((counts.total.get(), counts.hottest.get()))
            } else {
                None
            }
        })
        .ok()
        .flatten()
}

/// The bucket a dynamic atom with the keyed hash `hash` is counted in.
pub fn bucket(hash: u32) -> usize {
    ((hash >> 12) as usize) & (BUCKETS - 1)
}
