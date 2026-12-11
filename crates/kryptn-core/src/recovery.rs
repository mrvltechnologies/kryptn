//! Recovery ceremony: delayed, vetoable root replacement by M-of-N custodians.
//! Limits (stated, tested): if >= M custodians are corrupt AND the legitimate authority is
//! lost or compromised, root capture is possible and no delay prevents it.
use crate::crypto::{verify, Keypair, PubKey};
use crate::enc::{Enc, Encoder};
use crate::error::Reject;
use std::collections::HashSet;

#[derive(Clone, Debug)]
pub struct RecoveryPolicy {
    pub custodians: Vec<PubKey>,
    pub m: usize,
    pub delay: u64,
    pub notify_bound: u64, // worst-case notification latency, through >= 2 independent channels
    pub react_bound: u64,
    pub channels: usize,
    pub authority: PubKey, // legitimate authority holding the veto
}
impl RecoveryPolicy {
    /// Delay must exceed notify + react; at least two independent notification channels.
    pub fn validate(&self) -> Result<(), Reject> {
        if self.m == 0 || self.m > self.custodians.len() {
            return Err(Reject::UnsoundPolicy("m out of range"));
        }
        if self.channels < 2 {
            return Err(Reject::UnsoundPolicy("need >= 2 independent notification channels"));
        }
        let response_bound = self.notify_bound.checked_add(self.react_bound)
            .ok_or(Reject::UnsoundPolicy("recovery timing overflow"))?;
        if self.delay <= response_bound {
            return Err(Reject::UnsoundPolicy("delay must exceed notify+react"));
        }
        Ok(())
    }
}

fn proposal_message(new_root: &PubKey, proposed_at: u64) -> Vec<u8> {
    let mut e = Enc::new("kryptn/recovery-proposal/v0");
    e.bytes(&new_root.0).u64(proposed_at);
    e.finish()
}
fn veto_message(new_root: &PubKey, proposed_at: u64) -> Vec<u8> {
    let mut e = Enc::new("kryptn/recovery-veto/v0");
    e.bytes(&new_root.0).u64(proposed_at);
    e.finish()
}

pub fn custodian_sign(k: &Keypair, new_root: &PubKey, proposed_at: u64) -> (PubKey, Vec<u8>) {
    (k.public(), k.sign(&proposal_message(new_root, proposed_at)))
}
pub fn authority_veto(k: &Keypair, new_root: &PubKey, proposed_at: u64) -> Vec<u8> {
    k.sign(&veto_message(new_root, proposed_at))
}

pub struct Ceremony {
    policy: RecoveryPolicy,
    new_root: PubKey,
    ready_at: u64,
    proposed_at: u64,
    vetoed: bool,
}

impl Ceremony {
    pub fn propose(policy: RecoveryPolicy, new_root: PubKey, now: u64, sigs: &[(PubKey, Vec<u8>)]) -> Result<Ceremony, Reject> {
        policy.validate()?;
        let msg = proposal_message(&new_root, now);
        let mut ok: HashSet<&PubKey> = HashSet::new();
        for (pk, s) in sigs {
            if policy.custodians.contains(pk) && verify(pk, &msg, s) {
                ok.insert(pk);
            }
        }
        if ok.len() < policy.m {
            return Err(Reject::RecoveryInsufficientCustodians);
        }
        let ready_at = now.checked_add(policy.delay).ok_or(Reject::UnsoundPolicy("recovery deadline overflow"))?;
        Ok(Ceremony { policy, new_root, ready_at, proposed_at: now, vetoed: false })
    }
    pub fn ready_at(&self) -> u64 {
        self.ready_at
    }
    pub fn veto(&mut self, now: u64, sig: &[u8]) -> Result<(), Reject> {
        if now < self.proposed_at { return Err(Reject::RecoveryNotReady); }
        if now >= self.ready_at {
            return Err(Reject::RecoveryNotReady); // too late: window closed
        }
        if !verify(&self.policy.authority, &veto_message(&self.new_root, self.proposed_at), sig) {
            return Err(Reject::BadSignature("veto"));
        }
        self.vetoed = true;
        Ok(())
    }
    /// Returns the new root. The caller MUST configure resources with it; every delegation
    /// chain rooted at the old root then fails `UntrustedRoot` (re-delegation required).
    pub fn execute(&self, now: u64) -> Result<PubKey, Reject> {
        if self.vetoed {
            return Err(Reject::RecoveryVetoed);
        }
        if now < self.ready_at {
            return Err(Reject::RecoveryNotReady);
        }
        Ok(self.new_root.clone())
    }
}
