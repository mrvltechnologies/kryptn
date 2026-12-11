//! Experimental customer-gated update verification. Rebuilding shows source/binary
//! agreement, not source safety. No installation, network, or key management in this module.
use crate::{crypto::{sha256, verify, Digest, Keypair, PubKey}, enc::{Enc, Encoder}, Reject};
use std::collections::HashSet;
#[derive(Clone)]
pub struct Release {
    pub version: u64,
    pub source: Digest,
    pub binary: Digest,
}
impl Release {
    pub fn message(&self, role: &str) -> Vec<u8> {
        let mut e = Enc::new("kryptn/update/v0");
        e.str(role).u64(self.version).bytes(&self.source).bytes(&self.binary);
        e.finish()
    }
    pub fn sign(&self, role: &str, key: &Keypair) -> (PubKey, Vec<u8>) {
        (key.public(), key.sign(&self.message(role)))
    }
}
pub struct UpdatePolicy {
    pub vendor: PubKey,
    pub customer: PubKey,
    pub reviewer: PubKey,
    /// Domains are assigned by customer policy, not attester claims.
    pub rebuilders: Vec<(PubKey, String)>,
    pub required_domains: usize,
    pub current_version: u64,
}
pub struct UpdateEvidence {
    pub vendor: Vec<u8>,
    pub customer: Vec<u8>,
    pub reviewer: Vec<u8>,
    pub rebuilders: Vec<(PubKey, Vec<u8>)>,
}
pub fn verify_release(p: &UpdatePolicy, r: &Release, binary: &[u8], e: &UpdateEvidence) -> Result<(), Reject> {
    let mut keys = HashSet::new();
    for key in [&p.vendor, &p.customer, &p.reviewer] {
        if !keys.insert(key) { return Err(Reject::UnsoundPolicy("update role overlap")); }
    }
    let mut configured_domains = HashSet::new();
    for (key, domain) in &p.rebuilders {
        if !keys.insert(key) || domain.is_empty() { return Err(Reject::UnsoundPolicy("rebuilder registry")); }
        configured_domains.insert(domain);
    }
    if p.required_domains < 2 || p.required_domains > configured_domains.len() {
        return Err(Reject::UnsoundPolicy("independent rebuilders"));
    }
    if r.version <= p.current_version { return Err(Reject::RollbackDetected); }
    if sha256(binary) != r.binary { return Err(Reject::Malformed("binary digest")); }
    for (key, signature, role) in [(&p.vendor, &e.vendor, "vendor"), (&p.customer, &e.customer, "customer"), (&p.reviewer, &e.reviewer, "reviewer")] {
        if !verify(key, &r.message(role), signature) { return Err(Reject::BadSignature("update role")); }
    }
    let mut domains = HashSet::new();
    for (key, signature) in &e.rebuilders {
        if let Some((_, domain)) = p.rebuilders.iter().find(|(registered, _)| registered == key) {
            if verify(key, &r.message("rebuilder"), signature) { domains.insert(domain); }
        }
    }
    if domains.len() < p.required_domains { return Err(Reject::ApprovalQuorumNotMet); }
    Ok(())
}
