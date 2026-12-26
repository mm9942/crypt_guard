//! Bounded replay cache of the server.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::error::{Error, Result};
use crate::peer::PeerId;
use crate::profile::{Profile, ReplayOverflow, NONCE_LEN};

/// Remembers `(client, client nonce)` of completed handshakes for the
/// replay window of the profile's [`Freshness`](crate::Freshness).
///
/// It has a fixed capacity and a per-client quota, so one known client
/// cannot fill it and lock out the others. What happens when either is
/// full is the profile's [`ReplayOverflow`]. Entries are recorded only
/// after the client's signature verified.
///
/// The per-client quota is an addition of this crate (the deployments it
/// is otherwise compatible with have one shared capacity); it is local
/// policy and not visible on the wire.
///
/// Entries expire in the order they were recorded. If the wall clock is set
/// back, entries recorded afterwards wait behind the older ones and are
/// therefore remembered longer than the window, never shorter.
///
/// This is a second line of defence: a proof is already bound to one TLS
/// session by the exporter value.
pub struct ReplayCache {
    state: Mutex<State>,
    capacity: usize,
    per_client: usize,
    overflow: ReplayOverflow,
    retention_ms: u64,
}

type Key = (PeerId, [u8; NONCE_LEN]);

/// Every operation is constant time (amortised), also the eviction of one
/// client's oldest entry: the cache is locked while a handshake commits,
/// so a client at its quota must not be able to make each of its
/// handshakes scan the whole cache.
#[derive(Default)]
struct State {
    /// Live entries, each with the serial number it was recorded under.
    seen: HashMap<Key, u64>,
    /// All entries in the order they were recorded: `(expiry, serial,
    /// client, nonce)`. An entry whose serial is not the one in `seen` was
    /// evicted through its client's queue and is skipped when it reaches
    /// the front.
    order: VecDeque<(u64, u64, PeerId, [u8; NONCE_LEN])>,
    /// The live entries of each client, oldest first.
    per_client: HashMap<PeerId, VecDeque<[u8; NONCE_LEN]>>,
    next_serial: u64,
}

impl State {
    fn is_live(&self, serial: u64, client: &PeerId, nonce: &[u8; NONCE_LEN]) -> bool {
        self.seen.get(&(client.clone(), *nonce)) == Some(&serial)
    }

    /// Takes the oldest record off the cache-wide order and forgets its
    /// entry if it is still live. `None`: the order is empty; `Some(false)`:
    /// the record was dead and nothing was forgotten.
    fn pop_oldest(&mut self) -> Option<bool> {
        let (_, serial, client, nonce) = self.order.pop_front()?;
        if !self.is_live(serial, &client, &nonce) {
            return Some(false);
        }
        // The oldest live entry of the cache is also the oldest live entry
        // of its client, so it is the front of that client's queue.
        if let Some(queue) = self.per_client.get_mut(&client) {
            queue.pop_front();
            if queue.is_empty() {
                self.per_client.remove(&client);
            }
        }
        self.seen.remove(&(client, nonce));
        Some(true)
    }

    fn purge(&mut self, now_ms: u64) {
        while let Some((expiry, _, _, _)) = self.order.front() {
            if *expiry > now_ms {
                break;
            }
            let _ = self.pop_oldest();
        }
    }

    /// Forgets the oldest live entry of the whole cache.
    fn evict_oldest(&mut self) {
        while let Some(removed) = self.pop_oldest() {
            if removed {
                break;
            }
        }
    }

    /// Forgets the oldest live entry of one client. Its record in `order`
    /// stays behind as a dead entry; see [`State::compact`].
    fn evict_oldest_of(&mut self, client: &PeerId) {
        let Some(queue) = self.per_client.get_mut(client) else {
            return;
        };
        let nonce = queue.pop_front();
        if queue.is_empty() {
            self.per_client.remove(client);
        }
        if let Some(nonce) = nonce {
            self.seen.remove(&(client.clone(), nonce));
        }
    }

    /// Drops dead entries from `order` once they outnumber the live ones,
    /// so its length stays below twice the capacity plus one. The cost is
    /// paid at most once per that many evictions.
    fn compact(&mut self) {
        if self.order.len() <= self.seen.len().saturating_mul(2).saturating_add(1) {
            return;
        }
        let seen = &self.seen;
        self.order.retain(|(_, serial, client, nonce)| {
            seen.get(&(client.clone(), *nonce)) == Some(serial)
        });
    }

    fn insert(&mut self, client: &PeerId, nonce: [u8; NONCE_LEN], expiry: u64) {
        let serial = self.next_serial;
        self.next_serial = self.next_serial.wrapping_add(1);
        self.seen.insert((client.clone(), nonce), serial);
        self.order
            .push_back((expiry, serial, client.clone(), nonce));
        self.per_client
            .entry(client.clone())
            .or_default()
            .push_back(nonce);
        self.compact();
    }
}

impl ReplayCache {
    /// A cache with the capacity, quota, overflow behaviour and retention of
    /// `profile`.
    #[must_use]
    pub fn for_profile(profile: &Profile) -> Self {
        Self {
            state: Mutex::new(State::default()),
            capacity: profile.replay_capacity(),
            per_client: profile.replay_per_client(),
            overflow: profile.replay_overflow(),
            retention_ms: profile.freshness().retention_ms(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // A poisoned lock only means another handshake panicked while
        // holding it; the set itself is still consistent.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Fails with [`Error::Replay`] if the pair was recorded.
    pub(crate) fn check(
        &self,
        client: &PeerId,
        nonce: &[u8; NONCE_LEN],
        now_ms: u64,
    ) -> Result<()> {
        let mut state = self.lock();
        state.purge(now_ms);
        if state.seen.contains_key(&(client.clone(), *nonce)) {
            return Err(Error::Replay);
        }
        Ok(())
    }

    /// Atomically checks and records the pair.
    pub(crate) fn commit(
        &self,
        client: &PeerId,
        nonce: &[u8; NONCE_LEN],
        now_ms: u64,
    ) -> Result<()> {
        let mut state = self.lock();
        state.purge(now_ms);
        if state.seen.contains_key(&(client.clone(), *nonce)) {
            return Err(Error::Replay);
        }
        let held = state.per_client.get(client).map_or(0, VecDeque::len);
        if held >= self.per_client {
            match self.overflow {
                ReplayOverflow::FailClosed => return Err(Error::ReplayCacheFull),
                ReplayOverflow::EvictOldest => state.evict_oldest_of(client),
            }
        }
        if state.seen.len() >= self.capacity {
            match self.overflow {
                ReplayOverflow::FailClosed => return Err(Error::ReplayCacheFull),
                ReplayOverflow::EvictOldest => state.evict_oldest(),
            }
        }
        state.insert(client, *nonce, now_ms.saturating_add(self.retention_ms));
        Ok(())
    }

    /// Number of live entries after expiring old ones at `now_ms`.
    #[must_use]
    pub fn live_entries(&self, now_ms: u64) -> usize {
        let mut state = self.lock();
        state.purge(now_ms);
        state.seen.len()
    }

    /// Length of the cache-wide order including dead entries (tests only).
    #[cfg(test)]
    pub(crate) fn order_len(&self) -> usize {
        self.lock().order.len()
    }
}

impl fmt::Debug for ReplayCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReplayCache")
            .field("capacity", &self.capacity)
            .field("per_client", &self.per_client)
            .field("overflow", &self.overflow)
            .field("retention_ms", &self.retention_ms)
            .finish_non_exhaustive()
    }
}
