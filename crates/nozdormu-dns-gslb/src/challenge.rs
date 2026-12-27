//! Ephemeral `ACME` `DNS-01` `_acme-challenge` `TXT` dynamic overlay with TTL expiration.

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use nozdormu_dns_wire::DnsName;
use nozdormu_proto::Dns01ChallengeLease;
use parking_lot::RwLock;

use crate::error::GslbError;

/// Active ephemeral `ACME` `DNS-01` challenge entry stored in the overlay map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveChallengeEntry {
    /// Unique challenge identifier used for withdrawal and quorum acknowledgement.
    pub challenge_id: String,
    /// Canonical lowercase `_acme-challenge.<domain>` owner name.
    pub fqdn: DnsName,
    /// `TXT` record value (`Base64url(SHA256(key_authorization))`).
    pub txt_value: String,
    /// Lease `TTL` in seconds returned on matching `TXT` answers.
    pub ttl_secs: u64,
    /// Unix timestamp (seconds) at or after which this lease expires and is purged.
    pub expires_at_unix: u64,
}

impl ActiveChallengeEntry {
    /// Returns `true` if this lease is expired at `now_unix` (`now_unix >= expires_at_unix`).
    #[must_use]
    pub const fn is_expired_at(&self, now_unix: u64) -> bool {
        now_unix >= self.expires_at_unix
    }
}

/// Thread-safe overlay storing active `_acme-challenge` `TXT` leases keyed by canonical [`DnsName`].
#[derive(Debug, Default)]
pub struct ChallengeOverlay {
    has_entries: AtomicBool,
    entries: RwLock<HashMap<DnsName, Vec<ActiveChallengeEntry>>>,
}

impl ChallengeOverlay {
    /// Creates an empty [`ChallengeOverlay`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            has_entries: AtomicBool::new(false),
            entries: RwLock::new(HashMap::new()),
        }
    }

    /// Lock-free check returning `false` when the overlay holds zero stored entries.
    #[must_use]
    #[inline]
    pub fn may_have_entries(&self) -> bool {
        self.has_entries.load(Ordering::Relaxed)
    }

    /// Inserts or refreshes an `ACME` `DNS-01` lease using the current system Unix timestamp.
    ///
    /// # Errors
    ///
    /// Returns [`GslbError::Wire`] if `lease.fqdn` is not a valid DNS domain name.
    pub fn upsert(&self, lease: Dns01ChallengeLease) -> Result<(), GslbError> {
        self.upsert_at(lease, current_unix_secs())
    }

    /// Inserts or refreshes an `ACME` `DNS-01` lease anchored at `now_unix` seconds.
    ///
    /// # Errors
    ///
    /// Returns [`GslbError::Wire`] if `lease.fqdn` is not a valid DNS domain name.
    pub fn upsert_at(&self, lease: Dns01ChallengeLease, now_unix: u64) -> Result<(), GslbError> {
        let fqdn = DnsName::from_str(&lease.fqdn)?.to_canonical();
        let expires_at_unix = now_unix.saturating_add(lease.ttl_secs);
        let entry = ActiveChallengeEntry {
            challenge_id: lease.challenge_id.clone(),
            fqdn: fqdn.clone(),
            txt_value: lease.txt_value,
            ttl_secs: lease.ttl_secs,
            expires_at_unix,
        };

        let mut guard = self.entries.write();
        guard.retain(|_, list| {
            list.retain(|e| e.challenge_id != entry.challenge_id && !e.is_expired_at(now_unix));
            !list.is_empty()
        });
        guard.entry(fqdn).or_default().push(entry);
        self.has_entries.store(true, Ordering::Release);
        Ok(())
    }

    /// Removes an active `ACME` `DNS-01` challenge lease by `challenge_id`.
    ///
    /// Returns `true` if at least one matching entry was removed.
    pub fn remove(&self, challenge_id: &str) -> bool {
        let mut removed = false;
        let mut guard = self.entries.write();
        guard.retain(|_, list| {
            let before = list.len();
            list.retain(|e| e.challenge_id != challenge_id);
            if list.len() != before {
                removed = true;
            }
            !list.is_empty()
        });
        self.has_entries.store(!guard.is_empty(), Ordering::Release);
        removed
    }

    /// Purges all entries expired at `now_unix` and returns the number of entries removed.
    pub fn cleanup_expired_at(&self, now_unix: u64) -> usize {
        let mut purged = 0usize;
        let mut guard = self.entries.write();
        guard.retain(|_, list| {
            let before = list.len();
            list.retain(|e| !e.is_expired_at(now_unix));
            purged += before - list.len();
            !list.is_empty()
        });
        self.has_entries.store(!guard.is_empty(), Ordering::Release);
        purged
    }

    /// Looks up all active (non-expired at `now_unix`) challenge entries for `qname`.
    ///
    /// Automatically purges expired entries when detected.
    #[must_use]
    pub fn lookup_active(&self, qname: &DnsName, now_unix: u64) -> Vec<ActiveChallengeEntry> {
        if !self.may_have_entries() {
            return Vec::new();
        }

        let (active, needs_cleanup) = {
            let guard = self.entries.read();
            if guard.is_empty() {
                return Vec::new();
            }
            let any_expired = guard
                .values()
                .any(|list| list.iter().any(|e| e.is_expired_at(now_unix)));
            let active = guard
                .get(qname)
                .map(|list| {
                    list.iter()
                        .filter(|e| !e.is_expired_at(now_unix))
                        .cloned()
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            (active, any_expired)
        };

        if needs_cleanup {
            self.cleanup_expired_at(now_unix);
        }
        active
    }

    /// Returns the total number of currently stored challenge entries (including unpurged expired ones).
    #[must_use]
    pub fn len(&self) -> usize {
        if !self.may_have_entries() {
            return 0;
        }
        self.entries.read().values().map(Vec::len).sum()
    }

    /// Returns `true` if no challenge entries are currently stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.may_have_entries() || self.entries.read().is_empty()
    }
}

/// Returns the current Unix timestamp in seconds (`0` if system clock is before Unix epoch).
#[must_use]
pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
