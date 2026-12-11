#![allow(dead_code)]
use kryptn_core::crypto::{Keypair, PubKey};
use kryptn_core::model::*;
use kryptn_core::resource::*;

pub struct World {
    pub root: Keypair,
    pub anchor_key: Keypair,
    pub w: Vec<Keypair>, // witnesses: w0,w1 in domain d1/d2, w2 also in d1 (same domain as w0)
    pub res: Resource,
}
pub const AUD: &str = "resource-A";

pub fn kp(l: &str) -> Keypair {
    Keypair::from_synthetic_seed(l)
}

pub fn world(max_staleness: u64, quorum: usize) -> World {
    let root = kp("root");
    let anchor_key = kp("anchor");
    let w = vec![kp("w0"), kp("w1"), kp("w2")];
    let doms = ["d1", "d2", "d1"];
    let witnesses = w.iter().zip(doms.iter()).map(|(k, d)| WitnessReg { witness: k.public(), domain: d.to_string() }).collect();
    let cfg = ResourceConfig {
        audience: AUD.into(),
        policy_version: 1,
        trust_root: root.public(),
        anchor_key: anchor_key.public(),
        max_depth: 4,
        max_anchor_staleness: max_staleness,
        approval_required_ops: vec!["pay".into()],
        witnesses,
        quorum_domains: quorum,
    };
    World { root, anchor_key, w, res: Resource::new(cfg) }
}

pub fn spec(subject: &PubKey, ops: &[&str], prefix: &str, budget: u64, not_after: u64, serial: u64) -> CapSpec {
    CapSpec { subject: subject.clone(), ops: ops.iter().map(|s| s.to_string()).collect(), resource_prefix: prefix.into(), budget, not_after, generation: 0, executor: false, serial }
}

pub fn anchor(w: &World, epoch: u64, time: u64, revoked: Vec<kryptn_core::crypto::Digest>, actors: &[&PubKey]) -> Anchor {
    Anchor::sign(&w.anchor_key, epoch, time, revoked, actors.iter().map(|k| ((*k).clone(), 0)).collect())
}

pub fn intent(op: &str, resource: &str, amount: u64, nonce: u64) -> Intent {
    Intent { audience: AUD.into(), op: op.into(), resource: resource.into(), policy_version: 1, amount, nonce }
}

/// Deterministic xorshift64* PRNG (std only). NOT cryptographic; test-case generation only.
pub struct Rng(pub u64);
impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    pub fn chance(&mut self, num: u64, den: u64) -> bool {
        self.below(den) < num
    }
    pub fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len() as u64) as usize]
    }
    /// 0..n random bytes (length also random).
    pub fn bytes_upto(&mut self, n: u64) -> Vec<u8> {
        let l = self.below(n) as usize;
        self.bytes(l)
    }
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}
