//! E08: offline routing contract. No socket, packet parser or kernel selector.
//! A first Initial is an explicit input; an unknown established DCID never implies it.
#![allow(clippy::unwrap_used)]

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use quinn::{ConnectionId, ConnectionIdGenerator, EndpointConfig};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Generation {
    number: u8,
    incarnation: u64,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Owner {
    generation: Generation,
    shard: u8,
}

// Deterministic fixture only. Real issuers require high entropy and unlinkability.
struct FixtureIds {
    owner: Owner,
    serial: u64,
}

impl ConnectionIdGenerator for FixtureIds {
    fn generate_cid(&mut self) -> ConnectionId {
        self.serial += 1;
        let mut bytes = [0; 18];
        bytes[0] = self.owner.generation.number;
        bytes[1..9].copy_from_slice(&self.owner.generation.incarnation.to_be_bytes());
        bytes[9] = self.owner.shard;
        bytes[10..].copy_from_slice(&self.serial.to_be_bytes());
        ConnectionId::new(&bytes)
    }

    fn cid_len(&self) -> usize {
        18
    }
    fn cid_lifetime(&self) -> Option<Duration> {
        Some(Duration::from_secs(60))
    }
}

#[derive(Default)]
struct Router {
    // Position models a mutable reuseport slot, never a persistent owner ID.
    slots: Vec<Owner>,
    ready: HashSet<Generation>,
    accepting: Option<Generation>,
    initials: HashMap<ConnectionId, Owner>,
    issued: HashMap<ConnectionId, ConnectionId>,
    completed: HashSet<ConnectionId>,
}

impl Router {
    fn switch(&mut self, generation: Generation) -> bool {
        if !self.ready.contains(&generation)
            || !self.slots.iter().any(|o| o.generation == generation)
        {
            return false;
        }
        self.accepting = Some(generation);
        true
    }

    fn initial(&mut self, dcid: ConnectionId) -> Option<Owner> {
        if self.completed.contains(&dcid) || self.issued.contains_key(&dcid) {
            return None;
        }
        if let Some(owner) = self.initials.get(&dcid) {
            return self.slots.contains(owner).then_some(*owner);
        }
        let generation = self.accepting?;
        let candidates: Vec<_> = self
            .slots
            .iter()
            .filter(|o| o.generation == generation)
            .collect();
        if candidates.is_empty() {
            return None;
        }
        let owner = *candidates[usize::from(*dcid.first()?) % candidates.len()];
        self.initials.insert(dcid, owner);
        Some(owner)
    }

    fn issue(&mut self, initial: ConnectionId, ids: &mut FixtureIds) -> ConnectionId {
        assert_eq!(self.initials.get(&initial), Some(&ids.owner));
        let cid = ids.generate_cid();
        assert_eq!(cid.len(), ids.cid_len());
        assert!(self.issued.insert(cid, initial).is_none());
        cid
    }

    fn established(&self, cid: ConnectionId, _peer_port: u16) -> Option<usize> {
        let initial = self.issued.get(&cid)?;
        let owner = self.initials.get(initial)?;
        self.slots.iter().position(|slot| slot == owner)
    }

    fn finish(&mut self, initial: ConnectionId) {
        assert!(self.initials.remove(&initial).is_some());
        self.completed.insert(initial);
    }

    fn drain(&mut self, generation: Generation) -> bool {
        if self.accepting == Some(generation)
            || self.initials.values().any(|o| o.generation == generation)
        {
            return false;
        }
        self.ready.remove(&generation);
        self.slots.retain(|o| o.generation != generation);
        true
    }
}

const A: Generation = Generation {
    number: 1,
    incarnation: 10,
};
const B: Generation = Generation {
    number: 2,
    incarnation: 11,
};

fn overlap() -> Router {
    let mut r = Router::default();
    for generation in [A, B] {
        for shard in 0..2 {
            r.slots.push(Owner { generation, shard });
        }
    }
    r.ready.insert(A);
    assert!(r.switch(A));
    r
}

#[test]
fn quinn_public_factory_and_rotated_ids_follow_owner_across_migration_and_reorder() {
    let mut r = overlap();
    let initial = ConnectionId::new(&[1; 8]);
    let owner = r.initial(initial).unwrap();
    assert_eq!(
        owner,
        Owner {
            generation: A,
            shard: 1
        }
    );
    let factory = move || FixtureIds { owner, serial: 0 };
    let mut config = EndpointConfig::default();
    config.cid_generator(move || Box::new(factory()));
    let mut ids = factory();
    let first = r.issue(initial, &mut ids);
    assert_eq!(r.established(first, 5000), Some(1));
    r.ready.insert(B);
    assert!(r.switch(B));
    r.slots.reverse();
    assert_eq!(r.initial(initial), Some(owner));
    let rotated = r.issue(initial, &mut ids);
    assert_ne!(first, rotated);
    for id in [first, rotated, first] {
        assert_eq!(r.established(id, 6000), Some(2));
    }
    assert!(!r.drain(A));
    r.finish(initial);
    assert!(r.drain(A));
    assert_eq!(r.initial(initial), None);
    assert_eq!(r.established(rotated, 6000), None);
}

#[test]
fn readiness_and_rollback_only_change_new_admissions() {
    let mut r = overlap();
    assert!(!r.switch(B));
    let old = ConnectionId::new(&[0; 8]);
    let new = ConnectionId::new(&[2; 8]);
    assert_eq!(r.initial(old).unwrap().generation, A);
    r.ready.insert(B);
    assert!(r.switch(B));
    assert_eq!(r.initial(new).unwrap().generation, B);
    assert!(r.switch(A));
    assert_eq!(r.initial(new).unwrap().generation, B);
    assert_eq!(r.initial(old).unwrap().generation, A);
    assert_eq!(r.initial(ConnectionId::new(&[3; 8])).unwrap().generation, A);
    assert!(!r.drain(B));
    r.finish(new);
    assert!(r.drain(B));
}

#[test]
fn legacy_unknown_exit_and_number_reuse_never_reassign_existing_traffic() {
    let mut r = overlap();
    assert_eq!(r.established(ConnectionId::new(&[9; 8]), 1), None);
    assert!(r.initials.is_empty());
    let initial = ConnectionId::new(&[4; 8]);
    let owner = r.initial(initial).unwrap();
    let stale = r.issue(initial, &mut FixtureIds { owner, serial: 0 });
    let reused = Generation {
        number: A.number,
        incarnation: 12,
    };
    r.slots.retain(|o| o.generation != A);
    assert_eq!(r.initial(initial), None);
    r.slots.push(Owner {
        generation: reused,
        shard: owner.shard,
    });
    r.ready.insert(reused);
    assert!(r.switch(reused));
    let fresh = ConnectionId::new(&[5; 8]);
    let replacement = r.initial(fresh).unwrap();
    let issued = r.issue(
        fresh,
        &mut FixtureIds {
            owner: replacement,
            serial: 0,
        },
    );
    assert_ne!(stale, issued);
    assert_eq!(r.established(issued, 2), Some(2));
    assert_eq!(r.established(stale, 2), None);
    assert_eq!(r.initial(initial), None);
    assert_eq!(r.established(ConnectionId::new(&[0; 18]), 2), None);
}
