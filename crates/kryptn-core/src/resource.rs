//! Resource-side enforcement. This is the only place authority is decided: scope, budget and
//! expiry are checked HERE, not in the issuer or in any executor. Budget reservation and the
//! replay-reservation key (audience, intent digest) are committed under ONE lock, so concurrent
//! requests cannot jointly exceed a budget or reuse an intent.
use crate::crypto::{sha256, verify, Digest, PubKey};
use crate::enc::{Dec, Enc, Encoder};
use crate::error::Reject;
use crate::model::{request_message, verify_approval, Anchor, Capability, Request, AUTHORITY_OPS};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

#[derive(Clone, Debug)]
pub struct WitnessReg {
    pub witness: PubKey,
    pub domain: String, // registry-assigned failure domain, NOT witness-claimed
}

#[derive(Clone, Debug)]
pub struct ResourceConfig {
    pub audience: String,
    pub policy_version: u64,
    pub trust_root: PubKey,
    pub anchor_key: PubKey,
    pub max_depth: usize,
    pub max_anchor_staleness: u64, // bound on revocation exposure
    pub approval_required_ops: Vec<String>,
    pub witnesses: Vec<WitnessReg>,
    pub quorum_domains: usize, // K distinct registry domains
}

#[derive(Default)]
struct State {
    spent: HashMap<Digest, u64>,
    reserved: HashSet<(String, Digest)>,
    last_epoch: u64,
    journal: Option<crate::durable::Journal>,
    /// In-memory state is ahead of the last durable record (a newer epoch could not be written).
    unpersisted: bool,
}

pub struct Resource {
    cfg: ResourceConfig,
    state: Mutex<State>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    pub reservation: (String, Digest),
    pub op: String,
    pub amount: u64,
}

impl Resource {
    pub fn new(cfg: ResourceConfig) -> Resource {
        Resource { cfg, state: Mutex::new(State::default()) }
    }
    /// Experimental durable, exclusive single-host reservation store. New path only.
    pub fn create_persistent(cfg: ResourceConfig, path: &std::path::Path) -> Result<Self, Reject> {
        let (journal, _) = crate::durable::Journal::open(path, true)?;
        let mut st = State { journal: Some(journal), ..State::default() };
        persist(&cfg, &mut st)?;
        Ok(Self { cfg, state: Mutex::new(st) })
    }
    /// Restore requires the exact externally retained state digest. Missing or stale anchors
    /// fail closed. This does not make anchoring atomic with an external business operation.
    pub fn open_persistent(cfg: ResourceConfig, path: &std::path::Path, expected: Digest) -> Result<Self, Reject> {
        let (journal, records) = crate::durable::Journal::open(path, false)?;
        let bytes = records.last().ok_or(Reject::StorageUnavailable)?;
        if sha256(bytes) != expected { return Err(Reject::AnchorRollback); }
        let mut state = decode_state(&cfg, bytes)?;
        state.journal = Some(journal);
        Ok(Self { cfg, state: Mutex::new(state) })
    }
    /// Only for explicit fenced reconciliation: validate the retained committed prefix and
    /// EVERY suffix snapshot. No reservation, spent budget or adopted epoch may disappear.
    pub(crate) fn open_extension(cfg: ResourceConfig, path: &std::path::Path, prior: Digest) -> Result<Self, Reject> {
        let (journal, records) = crate::durable::Journal::open(path, false)?;
        let index = records.iter().position(|b| sha256(b) == prior).ok_or(Reject::AnchorRollback)?;
        if index + 1 >= records.len() || records.last().map(|b| sha256(b)) == Some(prior) { return Err(Reject::RecoveryNotReady); }
        let mut previous = decode_state(&cfg, &records[index])?;
        for bytes in &records[index+1..] {
            let next = decode_state(&cfg, bytes)?;
            if next.last_epoch < previous.last_epoch
                || !previous.reserved.is_subset(&next.reserved)
                || previous.spent.iter().any(|(key,value)| next.spent.get(key).copied().unwrap_or(0) < *value) {
                return Err(Reject::AnchorRollback);
            }
            previous = next;
        }
        previous.journal = Some(journal);
        Ok(Self { cfg, state: Mutex::new(previous) })
    }

    /// Retain outside the state file to detect restore/rollback. Digest includes configuration,
    /// epoch, all reservations and every ancestor's consumed budget.
    pub fn state_digest(&self) -> Digest {
        sha256(&state_bytes(&self.cfg, &self.state.lock().unwrap()))
    }
    /// Authenticate and time-bound the externally obtained latest restore reference.
    pub fn open_anchored(cfg: ResourceConfig, path: &std::path::Path, reference: &crate::restore::RestoreAnchor, now: u64) -> Result<Self, Reject> {
        reference.verify(&cfg.anchor_key, &format!("resource:{}", cfg.audience), now, cfg.max_anchor_staleness)?;
        Self::open_persistent(cfg, path, reference.state)
    }
    pub fn journal_usage(&self) -> Result<Option<(u64, u64)>, Reject> {
        self.state.lock().unwrap().journal.as_ref().map(|j| j.usage().map(|n| (n, j.capacity()))).transpose()
    }
    /// Checkpoint generation export only. Old path remains locked/live; no authority, replay
    /// record or spend is discarded. A fresh external reference is required to activate a copy.
    pub fn checkpoint_to(&self, path: &std::path::Path) -> Result<Digest, Reject> {
        let st = self.state.lock().unwrap();
        let bytes = state_bytes(&self.cfg, &st);
        let journal = st.journal.as_ref().ok_or(Reject::StorageUnavailable)?;
        let exported = journal.checkpoint_to(path, &[bytes.clone()])?;
        drop(exported);
        Ok(sha256(&bytes))
    }
    /// Export to a NEW generation with ONLY the trust root changed. All restrictive state is
    /// copied exactly; old cap identifiers retain spend, new delegations inherit no allowance.
    pub(crate) fn checkpoint_with_root(&self,new_root:PubKey,path:&std::path::Path)->Result<Digest,Reject> {
        let st=self.state.lock().unwrap();let mut cfg=self.cfg.clone();cfg.trust_root=new_root;
        let bytes=state_bytes(&cfg,&st);let journal=st.journal.as_ref().ok_or(Reject::StorageUnavailable)?;
        let exported=journal.checkpoint_to(path,&[bytes.clone()])?;drop(exported);Ok(sha256(&bytes))
    }
    pub fn configuration_digest(&self) -> Digest { config_digest(&self.cfg) }
    pub fn config(&self) -> &ResourceConfig {
        &self.cfg
    }
    pub fn spent(&self, c: &Digest) -> u64 {
        *self.state.lock().unwrap().spent.get(c).unwrap_or(&0)
    }
    /// Diagnostic only. A reservation is not evidence of a downstream business effect.
    pub(crate) fn has_reservation(&self, intent: &crate::model::Intent) -> bool {
        self.state.lock().unwrap().reserved.contains(&(self.cfg.audience.clone(), intent.digest()))
    }
    /// Adopt a signature-verified anchor's epoch WITHOUT an operation request. Restrictive only:
    /// it can only raise the rollback high-water mark (an older epoch is refused) and grants
    /// nothing. Used to apply a revocation epoch immediately at containment time.
    pub fn observe_anchor(&self, anchor: &Anchor) -> Result<(), Reject> {
        if !anchor.verify_sig(&self.cfg.anchor_key) {
            return Err(Reject::BadSignature("anchor"));
        }
        let mut st = self.state.lock().unwrap();
        if anchor.epoch < st.last_epoch {
            return Err(Reject::AnchorRollback);
        }
        if anchor.epoch > st.last_epoch {
            st.last_epoch = anchor.epoch; // never forgotten in memory, as in authorize
            persist_epoch(&self.cfg, &mut st)?;
        }
        Ok(())
    }
    /// Whether the in-memory state equals the last durable record (always true in memory-only
    /// mode). `false` after a newer epoch could not be written; a refused operation that rolled
    /// back its own reservation and spend leaves this `true`.
    pub fn durable_is_current(&self) -> bool {
        !self.state.lock().unwrap().unpersisted
    }
    pub fn last_epoch(&self) -> u64 {
        self.state.lock().unwrap().last_epoch
    }

    /// Verify the chain, intent, approvals and freshness, then atomically reserve.
    pub fn authorize(&self, req: &Request, chain: &[Capability], now: u64, anchor: &Anchor) -> Result<Receipt, Reject> {
        let c = &self.cfg;
        // 1. freshness anchor: signature, monotone epoch (rollback detection), bounded staleness.
        if !anchor.verify_sig(&c.anchor_key) {
            return Err(Reject::BadSignature("anchor"));
        }
        // The lock is held from here to the commit, so the epoch high-water mark, replay
        // reservation and budget are one atomic step. The high-water mark advances for EVERY
        // signature-verified anchor regardless of how the request is later decided; otherwise a
        // request denied as Revoked under epoch N would let an older epoch < N anchor (which omits
        // the revocation) be accepted again (revocation-epoch rollback).
        let mut st = self.state.lock().unwrap();
        if anchor.epoch < st.last_epoch {
            return Err(Reject::AnchorRollback);
        }
        if anchor.epoch > st.last_epoch {
            // Never forget a verified newer epoch in memory, even if the disk is full. A new
            // generation can carry this restrictive high-water mark; uncertain I/O stays poisoned.
            st.last_epoch = anchor.epoch;
            persist_epoch(c, &mut st)?;
        }
        if now < anchor.time || now - anchor.time > c.max_anchor_staleness {
            return Err(Reject::StaleAnchor);
        }
        // 2. chain
        let leaf = verify_chain(c, chain, now, anchor)?;
        // 3. intent
        let i = &req.intent;
        if i.audience != c.audience {
            return Err(Reject::WrongAudience);
        }
        if i.policy_version != c.policy_version {
            return Err(Reject::WrongPolicyVersion);
        }
        if !leaf.ops.contains(&i.op) || !crate::model::within_scope(&leaf.resource_prefix, &i.resource) || i.amount == 0 {
            return Err(Reject::OutOfScope);
        }
        if leaf.executor && AUTHORITY_OPS.contains(&i.op.as_str()) {
            return Err(Reject::AuthorityOpForbiddenToExecutor);
        }
        if !verify(&leaf.subject, &request_message(i), &req.requester_sig) {
            return Err(Reject::BadSignature("request"));
        }
        // 4. approvals: K distinct REGISTRY domains, each witness counted once
        if c.approval_required_ops.contains(&i.op) {
            // A zero quorum would authorise approval-required operations with no approvals: fail closed.
            if c.quorum_domains == 0 {
                return Err(Reject::UnsoundPolicy("approval quorum must be at least one domain"));
            }
            let mut domains: HashSet<&str> = HashSet::new();
            let mut seen: HashSet<&PubKey> = HashSet::new();
            for a in &req.approvals {
                // Count a witness only after its approval verifies, so an invalid approval naming a
                // witness cannot shadow that witness's valid approval.
                if let Some(w) = c.witnesses.iter().find(|w| w.witness == a.witness) {
                    if verify_approval(a, i) && seen.insert(&a.witness) {
                        domains.insert(w.domain.as_str());
                    }
                }
            }
            if domains.len() < c.quorum_domains {
                return Err(Reject::ApprovalQuorumNotMet);
            }
        }
        // 5. ATOMIC commit (same lock as the epoch step): replay reservation and budget for every chain link.
        let key = (c.audience.clone(), i.digest());
        if st.reserved.contains(&key) {
            return Err(Reject::Replay);
        }
        for cap in chain {
            let spent = *st.spent.get(&cap.digest()).unwrap_or(&0);
            if spent.checked_add(i.amount).map_or(true, |t| t > cap.budget) {
                return Err(Reject::BudgetExceeded);
            }
        }
        let previous_spent = st.spent.clone();
        for cap in chain {
            *st.spent.entry(cap.digest()).or_insert(0) += i.amount;
        }
        st.reserved.insert(key.clone());
        if let Err(e) = persist_operation(c, &mut st) {
            st.spent = previous_spent;
            st.reserved.remove(&key);
            return Err(e);
        }
        Ok(Receipt { reservation: key, op: i.op.clone(), amount: i.amount })
    }
}

/// Pure chain verification. Returns the leaf capability.
pub fn verify_chain<'a>(c: &ResourceConfig, chain: &'a [Capability], now: u64, anchor: &Anchor) -> Result<&'a Capability, Reject> {
    let first = chain.first().ok_or(Reject::BrokenChain("empty"))?;
    if chain.len() > c.max_depth {
        return Err(Reject::DepthExceeded);
    }
    if first.issuer != c.trust_root || first.parent.is_some() {
        return Err(Reject::UntrustedRoot);
    }
    for (idx, cap) in chain.iter().enumerate() {
        // The executor rule applies to EVERY executor link, including a root-issued ancestor.
        // A non-executor customer administrator retains its separately granted authority.
        if cap.executor && cap.ops.iter().any(|op| AUTHORITY_OPS.contains(&op.as_str())) {
            return Err(Reject::AuthorityOpForbiddenToExecutor);
        }
        if !cap.verify_sig() {
            return Err(Reject::BadSignature("capability"));
        }
        if now > cap.not_after {
            return Err(Reject::Expired);
        }
        if anchor.revoked.contains(&cap.digest()) {
            return Err(Reject::Revoked);
        }
        match anchor.generation_of(&cap.subject) {
            Some(g) if g == cap.generation => {}
            _ => return Err(Reject::StaleGeneration),
        }
        if idx > 0 {
            let p = &chain[idx - 1];
            if cap.issuer != p.subject || cap.parent != Some(p.digest()) {
                return Err(Reject::BrokenChain("link"));
            }
            crate::model::check_attenuation(p, cap)?;
        }
    }
    Ok(chain.last().unwrap())
}

fn config_digest(c: &ResourceConfig) -> Digest {
    let mut e = Enc::new("kryptn/resource-config/v0");
    e.str(&c.audience).u64(c.policy_version).bytes(&c.trust_root.0).bytes(&c.anchor_key.0)
        .u64(c.max_depth as u64).u64(c.max_anchor_staleness).strs(&c.approval_required_ops)
        .u64(c.quorum_domains as u64).u64(c.witnesses.len() as u64);
    for w in &c.witnesses { e.bytes(&w.witness.0).str(&w.domain); }
    sha256(&e.finish())
}
fn state_bytes(cfg: &ResourceConfig, st: &State) -> Vec<u8> {
    let mut e = Enc::new("kryptn/resource-state/v0");
    e.bytes(&config_digest(cfg)).u64(st.last_epoch).u64(st.spent.len() as u64);
    let mut spent: Vec<_> = st.spent.iter().collect(); spent.sort();
    for (cap, amount) in spent { e.bytes(cap).u64(*amount); }
    e.u64(st.reserved.len() as u64);
    let mut reserved: Vec<_> = st.reserved.iter().collect(); reserved.sort();
    for (aud, digest) in reserved { e.str(aud).bytes(digest); }
    e.finish()
}
/// Number of state records kept free for restrictive epoch adoption once operations exhaust a
/// journal. Without this margin a newer anchor arriving at capacity could not be persisted and
/// would leave the fenced head permanently blocked. The margin is finite: after this many epoch
/// changes on a full journal the old fail-closed block still applies. Checkpoint before then.
pub const EPOCH_RESERVE_RECORDS: u64 = 8;
fn persist(cfg: &ResourceConfig, st: &mut State) -> Result<(), Reject> {
    persist_leaving(cfg, st, 0)
}
/// Operation records keep `EPOCH_RESERVE_RECORDS` records of headroom. Epoch records never grow
/// the state, so each later epoch record fits in one reserved slot.
fn persist_operation(cfg: &ResourceConfig, st: &mut State) -> Result<(), Reject> {
    let slot = (state_bytes(cfg, st).len() as u64).saturating_add(8);
    persist_leaving(cfg, st, slot.saturating_mul(EPOCH_RESERVE_RECORDS))
}
/// Epoch adoption may use the reserved margin. If even that fails, memory keeps the restrictive
/// epoch but is marked ahead of the durable record, so the fenced head blocks (fail closed).
fn persist_epoch(cfg: &ResourceConfig, st: &mut State) -> Result<(), Reject> {
    let result = persist(cfg, st);
    if result.is_err() { st.unpersisted = true; }
    result
}
fn persist_leaving(cfg: &ResourceConfig, st: &mut State, headroom: u64) -> Result<(), Reject> {
    if st.journal.is_some() {
        let bytes = state_bytes(cfg, st);
        st.journal.as_mut().unwrap().append_leaving(&bytes, headroom)?;
    }
    st.unpersisted = false;
    Ok(())
}

fn decode_state(cfg: &ResourceConfig, bytes: &[u8]) -> Result<State, Reject> {
    let mut d = Dec::new(bytes, "kryptn/resource-state/v0")?;
    if d.digest()? != config_digest(cfg) { return Err(Reject::UntrustedRoot); }
    let last_epoch = d.u64()?;
    let mut spent = HashMap::new();
    for _ in 0..d.count(48)? {
        if spent.insert(d.digest()?, d.u64()?).is_some() { return Err(Reject::Malformed("duplicate spend")); }
    }
    let mut reserved = HashSet::new();
    for _ in 0..d.count(48)? {
        let key = (d.str()?.to_string(), d.digest()?);
        if key.0 != cfg.audience || !reserved.insert(key) { return Err(Reject::Malformed("reservation")); }
    }
    d.finish()?;
    Ok(State { spent, reserved, last_epoch, journal: None, unpersisted: false })
}
