//! Data model: capabilities (attenuating delegations), intents, approvals, freshness anchors.
use crate::crypto::{sha256, verify, Digest, Keypair, PubKey};
use crate::enc::{Dec, Enc, Encoder};
use crate::error::Reject;

/// Operations that change authority. An EXECUTOR capability can never carry or exercise these.
/// Independently authorised executors act only within a delegated non-authority scope.
pub const AUTHORITY_OPS: &[&str] = &["delegate", "revoke", "recover", "rotate-root"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capability {
    pub issuer: PubKey,
    pub subject: PubKey,
    pub ops: Vec<String>,
    pub resource_prefix: String,
    pub budget: u64,
    pub not_after: u64,
    pub generation: u64,
    pub executor: bool,
    pub parent: Option<Digest>,
    pub serial: u64,
    pub sig: Vec<u8>,
}

impl Capability {
    fn body(&self) -> Vec<u8> {
        let mut e = Enc::new("kryptn/cap/v0");
        e.bytes(&self.issuer.0).bytes(&self.subject.0).strs(&self.ops).str(&self.resource_prefix);
        e.u64(self.budget).u64(self.not_after).u64(self.generation).bool(self.executor);
        match &self.parent {
            Some(d) => e.bool(true).bytes(d),
            None => e.bool(false),
        };
        e.u64(self.serial);
        e.finish()
    }
    pub fn digest(&self) -> Digest {
        sha256(&self.body())
    }
    pub fn verify_sig(&self) -> bool {
        verify(&self.issuer, &self.body(), &self.sig)
    }
    /// TEMPORARY wire form: signed body followed by the length-prefixed signature.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = self.body();
        b.extend_from_slice(&(self.sig.len() as u64).to_be_bytes());
        b.extend_from_slice(&self.sig);
        b
    }
    /// Strict, panic-free decode of [`Capability::to_bytes`]. Decoding does NOT verify anything.
    pub fn from_bytes(buf: &[u8]) -> Result<Capability, Reject> {
        let mut d = Dec::new(buf, "kryptn/cap/v0")?;
        let issuer = PubKey(d.bytes()?.to_vec());
        let subject = PubKey(d.bytes()?.to_vec());
        let ops = d.strs()?;
        let resource_prefix = d.str()?.to_string();
        let (budget, not_after, generation) = (d.u64()?, d.u64()?, d.u64()?);
        let executor = d.bool()?;
        let parent = if d.bool()? { Some(d.digest()?) } else { None };
        let serial = d.u64()?;
        let sig = d.bytes()?.to_vec();
        d.finish()?;
        Ok(Capability { issuer, subject, ops, resource_prefix, budget, not_after, generation, executor, parent, serial, sig })
    }
}

/// Parameters for issuing a capability (root-issued when `parent` is None).
pub struct CapSpec {
    pub subject: PubKey,
    pub ops: Vec<String>,
    pub resource_prefix: String,
    pub budget: u64,
    pub not_after: u64,
    pub generation: u64,
    pub executor: bool,
    pub serial: u64,
}

/// Issue a capability. Attenuation against the parent is ENFORCED HERE (issuer-side convenience)
/// and RE-CHECKED by the resource (the only enforcement that counts).
pub fn issue(issuer: &Keypair, parent: Option<&Capability>, s: CapSpec) -> Result<Capability, Reject> {
    if s.executor && s.ops.iter().any(|o| AUTHORITY_OPS.contains(&o.as_str())) {
        return Err(Reject::AuthorityOpForbiddenToExecutor);
    }
    let mut c = Capability {
        issuer: issuer.public(),
        subject: s.subject,
        ops: s.ops,
        resource_prefix: s.resource_prefix,
        budget: s.budget,
        not_after: s.not_after,
        generation: s.generation,
        executor: s.executor,
        parent: parent.map(|p| p.digest()),
        serial: s.serial,
        sig: vec![],
    };
    if let Some(p) = parent {
        check_attenuation(p, &c)?;
    }
    c.sig = issuer.sign(&c.body());
    Ok(c)
}

/// CONFORMANCE-TEST ONLY: builds a correctly SIGNED capability without any issuer-side checks, so
/// resource-side enforcement can be tested against well-signed but non-conforming inputs.
#[doc(hidden)]
pub fn issue_unchecked(issuer: &Keypair, parent: Option<&Capability>, s: CapSpec) -> Capability {
    let mut c = Capability {
        issuer: issuer.public(), subject: s.subject, ops: s.ops, resource_prefix: s.resource_prefix,
        budget: s.budget, not_after: s.not_after, generation: s.generation, executor: s.executor,
        parent: parent.map(|p| p.digest()), serial: s.serial, sig: vec![],
    };
    c.sig = issuer.sign(&c.body());
    c
}

/// Segment-aware resource scope test. `prefix` covers `resource` when the prefix is empty, or the
/// resource starts with it AND the match ends at a `/` boundary (`acct/7` covers `acct/7` and
/// `acct/7/x`, never `acct/70`). Resources containing `.` or `..` segments are never covered, so
/// path-traversal spellings cannot escape a prefix in consumers that normalise paths.
pub fn within_scope(prefix: &str, resource: &str) -> bool {
    if resource.split('/').any(|s| s == "." || s == "..") {
        return false;
    }
    if prefix.is_empty() {
        return true;
    }
    resource.starts_with(prefix)
        && (prefix.ends_with('/') || resource.len() == prefix.len() || resource.as_bytes()[prefix.len()] == b'/')
}

pub fn check_attenuation(parent: &Capability, child: &Capability) -> Result<(), Reject> {
    if !child.ops.iter().all(|o| parent.ops.contains(o)) {
        return Err(Reject::NotAttenuated("ops"));
    }
    if !within_scope(&parent.resource_prefix, &child.resource_prefix) {
        return Err(Reject::NotAttenuated("resource"));
    }
    if child.budget > parent.budget {
        return Err(Reject::NotAttenuated("budget"));
    }
    if child.not_after > parent.not_after {
        return Err(Reject::NotAttenuated("expiry"));
    }
    if parent.executor && !child.executor {
        return Err(Reject::NotAttenuated("executor flag cannot be dropped"));
    }
    if child.executor && child.ops.iter().any(|o| AUTHORITY_OPS.contains(&o.as_str())) {
        return Err(Reject::AuthorityOpForbiddenToExecutor);
    }
    Ok(())
}

/// What an approval and a request bind. Every field is signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Intent {
    pub audience: String,
    pub op: String,
    pub resource: String,
    pub policy_version: u64,
    pub amount: u64,
    pub nonce: u64,
}

impl Intent {
    /// TEMPORARY canonical encoding; the intent digest is SHA-256 of exactly these bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new("kryptn/intent/v0");
        e.str(&self.audience).str(&self.op).str(&self.resource);
        e.u64(self.policy_version).u64(self.amount).u64(self.nonce);
        e.finish()
    }
    pub fn decode(buf: &[u8]) -> Result<Intent, Reject> {
        let mut d = Dec::new(buf, "kryptn/intent/v0")?;
        let (audience, op, resource) = (d.str()?.to_string(), d.str()?.to_string(), d.str()?.to_string());
        let (policy_version, amount, nonce) = (d.u64()?, d.u64()?, d.u64()?);
        d.finish()?;
        Ok(Intent { audience, op, resource, policy_version, amount, nonce })
    }
    pub fn digest(&self) -> Digest {
        sha256(&self.encode())
    }
}

/// The exact bytes a witness signs for an approval (exposed so the format can be pinned by tests
/// and by conformance vectors; TEMPORARY, changes with the encoding).
pub fn approval_message(i: &Intent) -> Vec<u8> {
    let mut e = Enc::new("kryptn/approval/v0");
    e.str(&i.audience).str(&i.op).str(&i.resource).u64(i.policy_version).bytes(&i.digest());
    e.finish()
}

#[derive(Clone, Debug)]
pub struct Approval {
    pub witness: PubKey,
    pub sig: Vec<u8>,
}

pub fn approve(witness: &Keypair, i: &Intent) -> Approval {
    Approval { witness: witness.public(), sig: witness.sign(&approval_message(i)) }
}
pub fn verify_approval(a: &Approval, i: &Intent) -> bool {
    verify(&a.witness, &approval_message(i), &a.sig)
}

/// Request signed by the leaf subject over the intent digest.
#[derive(Clone, Debug)]
pub struct Request {
    pub intent: Intent,
    pub approvals: Vec<Approval>,
    pub requester_sig: Vec<u8>,
}
pub fn request_message(i: &Intent) -> Vec<u8> {
    let mut e = Enc::new("kryptn/request/v0");
    e.bytes(&i.digest());
    e.finish()
}
pub fn make_request(requester: &Keypair, intent: Intent, approvals: Vec<Approval>) -> Request {
    let requester_sig = requester.sign(&request_message(&intent));
    Request { intent, approvals, requester_sig }
}

/// Freshness anchor: signed by the customer-controlled anchor key. Carries the revocation epoch,
/// revoked capability digests and the current credential generation per actor key.
#[derive(Clone, Debug)]
pub struct Anchor {
    pub epoch: u64,
    pub time: u64,
    pub revoked: Vec<Digest>,
    pub generations: Vec<(PubKey, u64)>,
    pub sig: Vec<u8>,
}
impl Anchor {
    fn body(&self) -> Vec<u8> {
        let mut e = Enc::new("kryptn/anchor/v0");
        e.u64(self.epoch).u64(self.time).u64(self.revoked.len() as u64);
        for d in &self.revoked {
            e.bytes(d);
        }
        e.u64(self.generations.len() as u64);
        for (k, g) in &self.generations {
            e.bytes(&k.0).u64(*g);
        }
        e.finish()
    }
    pub fn sign(anchor_key: &Keypair, epoch: u64, time: u64, revoked: Vec<Digest>, generations: Vec<(PubKey, u64)>) -> Anchor {
        let mut a = Anchor { epoch, time, revoked, generations, sig: vec![] };
        a.sig = anchor_key.sign(&a.body());
        a
    }
    pub fn verify_sig(&self, anchor_pk: &PubKey) -> bool {
        verify(anchor_pk, &self.body(), &self.sig)
    }
    /// TEMPORARY wire form: signed body followed by the length-prefixed signature.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = self.body();
        b.extend_from_slice(&(self.sig.len() as u64).to_be_bytes());
        b.extend_from_slice(&self.sig);
        b
    }
    /// Strict, panic-free decode of [`Anchor::to_bytes`]. Does not verify the signature.
    pub fn from_bytes(buf: &[u8]) -> Result<Anchor, Reject> {
        let mut d = Dec::new(buf, "kryptn/anchor/v0")?;
        let (epoch, time) = (d.u64()?, d.u64()?);
        let n = d.count(8)?;
        let mut revoked = Vec::with_capacity(n);
        for _ in 0..n {
            revoked.push(d.digest()?);
        }
        let n = d.count(16)?;
        let mut generations = Vec::with_capacity(n);
        for _ in 0..n {
            generations.push((PubKey(d.bytes()?.to_vec()), d.u64()?));
        }
        let sig = d.bytes()?.to_vec();
        d.finish()?;
        Ok(Anchor { epoch, time, revoked, generations, sig })
    }
    pub fn generation_of(&self, k: &PubKey) -> Option<u64> {
        self.generations.iter().find(|(p, _)| p == k).map(|(_, g)| *g)
    }
}
