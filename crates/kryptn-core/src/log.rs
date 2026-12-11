//! Append-only evidence log, cosigned checkpoints, inclusion promises.
//! TEMPORARY: a hash chain with entry-supplied consistency proofs stands in for RFC 9162-style
//! Merkle proofs / C2SP checkpoint formats (provisional).
use crate::crypto::{sha256, verify, Digest, Keypair, PubKey};
use crate::enc::{Dec, Enc, Encoder};
use crate::error::Reject;
use std::collections::HashSet;

fn step(prev: &Digest, entry: &[u8]) -> Digest {
    let mut e = Enc::new("kryptn/log/v0");
    e.bytes(prev).bytes(&sha256(entry));
    sha256(&e.finish())
}

/// Log-proof seam. Everything that needs to relate a
/// checkpoint to log contents goes through this trait. The current implementation
/// ([`HashChainProofs`]) needs the FULL entry list, which is why it is only a stand-in; an
/// RFC 9162 / C2SP implementation would replace `extends`/`matches` with Merkle consistency and
/// inclusion proof verification (different inputs: proofs, not entry lists), so this trait WILL
/// change shape when standard proofs land. It is a seam, not an approved interface.
pub trait LogProofs {
    /// Commitment to the whole log.
    fn head(entries: &[Vec<u8>]) -> Digest;
    /// Does `entries` extend the log committed to by `old`?
    fn extends(old: &Checkpoint, entries: &[Vec<u8>]) -> bool;
    /// Do `entries` exactly realise `cp`?
    fn matches(cp: &Checkpoint, entries: &[Vec<u8>]) -> bool {
        entries.len() as u64 == cp.size && Self::head(entries) == cp.head
    }
}

/// TEMPORARY hash-chain proofs (default implementation of [`LogProofs`]).
pub struct HashChainProofs;
impl LogProofs for HashChainProofs {
    fn head(entries: &[Vec<u8>]) -> Digest {
        entries.iter().fold([0u8; 32], |h, e| step(&h, e))
    }
    fn extends(old: &Checkpoint, entries: &[Vec<u8>]) -> bool {
        if (entries.len() as u64) < old.size {
            return false;
        }
        Self::head(&entries[..old.size as usize]) == old.head
    }
}

pub fn head_of(entries: &[Vec<u8>]) -> Digest {
    HashChainProofs::head(entries)
}

/// TEMPORARY wire form of a log: count, then length-prefixed entries.
pub fn encode_entries(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut e = Enc::new("kryptn/log-entries/v0");
    e.u64(entries.len() as u64);
    for x in entries {
        e.bytes(x);
    }
    e.finish()
}
pub fn decode_entries(buf: &[u8]) -> Result<Vec<Vec<u8>>, Reject> {
    let mut d = Dec::new(buf, "kryptn/log-entries/v0")?;
    let n = d.count(8)?;
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        v.push(d.bytes()?.to_vec());
    }
    d.finish()?;
    Ok(v)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub size: u64,
    pub head: Digest,
    pub time: u64,
}
impl Checkpoint {
    fn body(&self) -> Vec<u8> {
        let mut e = Enc::new("kryptn/checkpoint/v0");
        e.u64(self.size).bytes(&self.head).u64(self.time);
        e.finish()
    }
    /// TEMPORARY wire form (identical to the signed body).
    pub fn to_bytes(&self) -> Vec<u8> {
        self.body()
    }
    pub fn from_bytes(buf: &[u8]) -> Result<Checkpoint, Reject> {
        let mut d = Dec::new(buf, "kryptn/checkpoint/v0")?;
        let (size, head, time) = (d.u64()?, d.digest()?, d.u64()?);
        d.finish()?;
        Ok(Checkpoint { size, head, time })
    }
}

/// Policy: N cosigners, K required, f tolerated corrupt. Requires 2K - N > f: any two
/// K-sets intersect in more than f cosigners, so some honest cosigner signed both.
/// This is a condition on the ASSUMED corruption bound f; it says nothing about whether the
/// cosigners are actually operationally independent.
#[derive(Clone, Debug)]
pub struct CosignerPolicy {
    pub cosigners: Vec<PubKey>,
    pub k: usize,
    pub f: usize,
}
impl CosignerPolicy {
    pub fn validate(&self) -> Result<(), Reject> {
        let n = self.cosigners.len();
        if self.k == 0 || self.k > n {
            return Err(Reject::UnsoundPolicy("k out of range"));
        }
        if (2 * self.k) as i64 - n as i64 <= self.f as i64 {
            return Err(Reject::UnsoundPolicy("2K-N must exceed f"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct CosignedCheckpoint {
    pub cp: Checkpoint,
    pub sigs: Vec<(PubKey, Vec<u8>)>,
}
impl CosignedCheckpoint {
    /// TEMPORARY wire form: checkpoint fields then (key, signature) pairs.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut e = Enc::new("kryptn/cosigned-checkpoint/v0");
        e.bytes(&self.cp.to_bytes()).u64(self.sigs.len() as u64);
        for (k, s) in &self.sigs {
            e.bytes(&k.0).bytes(s);
        }
        e.finish()
    }
    /// Strict, panic-free decode. Does NOT verify signatures or policy.
    pub fn from_bytes(buf: &[u8]) -> Result<CosignedCheckpoint, Reject> {
        let mut d = Dec::new(buf, "kryptn/cosigned-checkpoint/v0")?;
        let cp = Checkpoint::from_bytes(d.bytes()?)?;
        let n = d.count(16)?;
        let mut sigs = Vec::with_capacity(n);
        for _ in 0..n {
            sigs.push((PubKey(d.bytes()?.to_vec()), d.bytes()?.to_vec()));
        }
        d.finish()?;
        Ok(CosignedCheckpoint { cp, sigs })
    }
}

/// Honest cosigner: ALWAYS verifies that a new checkpoint extends the last one it signed
/// (no configuration switch: the check is essential).
pub struct Cosigner {
    key: Keypair,
    last: Option<Checkpoint>,
    journal: Option<crate::durable::Journal>,
}
impl Cosigner {
    pub fn new(key: Keypair) -> Cosigner {
        Cosigner { key, last: None, journal: None }
    }
    /// Explicitly initialise a NEW journal; never replaces an existing file.
    pub fn create_persistent(key: Keypair, path: &std::path::Path) -> Result<Self, Reject> {
        let (journal, _) = crate::durable::Journal::open(path, true)?;
        let mut signer = Self { key, last: None, journal: Some(journal) };
        // A signed empty checkpoint binds the file to this key, even before first use.
        signer.cosign(&Checkpoint { size: 0, head: head_of(&[]), time: 0 }, &[])?;
        Ok(signer)
    }
    /// Resume only existing, valid state. `anchor` must occur in the journal; retain it outside
    /// this file to detect whole-file rollback. None trusts the local disk against rollback.
    pub fn open_persistent(key: Keypair, path: &std::path::Path, anchor: Option<&Checkpoint>) -> Result<Self, Reject> {
        let (journal, records) = crate::durable::Journal::open(path, false)?;
        if records.is_empty() { return Err(Reject::StorageUnavailable); }
        let mut last: Option<Checkpoint> = None;
        let mut found = anchor.is_none();
        for record in records {
            let signed = CosignedCheckpoint::from_bytes(&record)?;
            if signed.sigs.len() != 1 || signed.sigs[0].0 != key.public()
                || !verify(&key.public(), &signed.cp.body(), &signed.sigs[0].1) {
                return Err(Reject::BadSignature("cosigner state"));
            }
            if let Some(old) = &last {
                if signed.cp.size < old.size { return Err(Reject::RollbackDetected); }
                if signed.cp.size == old.size && signed.cp.head != old.head { return Err(Reject::NotAnExtension); }
            }
            if anchor == Some(&signed.cp) { found = true; }
            last = Some(signed.cp);
        }
        if !found { return Err(Reject::RollbackDetected); }
        Ok(Self { key, last, journal: Some(journal) })
    }
    pub fn state_digest(&self) -> Option<Digest> { self.last.as_ref().map(|cp| sha256(&cp.to_bytes())) }
    /// Stronger restore entry: a customer reference, authenticated context, age, and exact last
    /// checkpoint. The reference service is still assumed to return its latest value.
    pub fn open_anchored(key: Keypair, path: &std::path::Path, customer_key: &PubKey, log_id: &str,
        reference: &crate::restore::RestoreAnchor, now: u64, max_age: u64) -> Result<Self, Reject> {
        reference.verify(customer_key, &format!("cosigner:{log_id}"), now, max_age)?;
        let signer = Self::open_persistent(key, path, None)?;
        if signer.state_digest() != Some(reference.state) { return Err(Reject::RollbackDetected); }
        Ok(signer)
    }
    pub fn checkpoint_to(&self, path: &std::path::Path) -> Result<Digest, Reject> {
        let cp = self.last.as_ref().ok_or(Reject::StorageUnavailable)?;
        let bytes = CosignedCheckpoint { cp:cp.clone(), sigs:vec![(self.key.public(),self.key.sign(&cp.body()))] }.to_bytes();
        let exported = self.journal.as_ref().ok_or(Reject::StorageUnavailable)?.checkpoint_to(path, &[bytes])?;
        drop(exported); Ok(sha256(&cp.to_bytes()))
    }
    pub fn public(&self) -> PubKey {
        self.key.public()
    }
    /// `entries` is the full log claimed by the operator up to `cp.size`.
    pub fn cosign(&mut self, cp: &Checkpoint, entries: &[Vec<u8>]) -> Result<(PubKey, Vec<u8>), Reject> {
        self.cosign_with::<HashChainProofs>(cp, entries)
    }
    /// As [`Cosigner::cosign`] with an explicit [`LogProofs`] implementation.
    pub fn cosign_with<P: LogProofs>(&mut self, cp: &Checkpoint, entries: &[Vec<u8>]) -> Result<(PubKey, Vec<u8>), Reject> {
        if !P::matches(cp, entries) {
            return Err(Reject::CheckpointNotAccepted("entries do not match checkpoint"));
        }
        if let Some(l) = &self.last {
            if cp.size < l.size {
                return Err(Reject::RollbackDetected);
            }
            if !P::extends(l, entries) {
                return Err(Reject::NotAnExtension);
            }
        }
        let signature = (self.key.public(), self.key.sign(&cp.body()));
        if let Some(journal) = &mut self.journal {
            journal.append(&CosignedCheckpoint { cp: cp.clone(), sigs: vec![signature.clone()] }.to_bytes())?;
        }
        self.last = Some(cp.clone());
        Ok(signature)
    }
}

/// Accept iff the policy is sound, at least K DISTINCT listed cosigners signed, and the
/// checkpoint is not older than what the verifier has already accepted.
pub fn accept_checkpoint(policy: &CosignerPolicy, c: &CosignedCheckpoint, last_accepted: Option<&Checkpoint>) -> Result<(), Reject> {
    policy.validate()?;
    let mut ok: HashSet<&PubKey> = HashSet::new();
    for (pk, sig) in &c.sigs {
        if policy.cosigners.contains(pk) && verify(pk, &c.cp.body(), sig) {
            ok.insert(pk);
        }
    }
    if ok.len() < policy.k {
        return Err(Reject::CheckpointNotAccepted("fewer than K valid cosignatures"));
    }
    if let Some(l) = last_accepted {
        // Fresh external rollback anchor: the verifier's own last-accepted checkpoint.
        if c.cp.size < l.size {
            return Err(Reject::RollbackDetected);
        }
        if c.cp.size == l.size && c.cp.head != l.head {
            return Err(Reject::NotAnExtension);
        }
    }
    Ok(())
}

/// Signed inclusion promise. A PROMISE IS NOT INCLUSION: it only enables detection later.
#[derive(Clone, Debug)]
pub struct Promise {
    pub entry_digest: Digest,
    pub deadline: u64,
    pub operator: PubKey,
    pub sig: Vec<u8>,
}
impl Promise {
    fn body(entry_digest: &Digest, deadline: u64) -> Vec<u8> {
        let mut e = Enc::new("kryptn/promise/v0");
        e.bytes(entry_digest).u64(deadline);
        e.finish()
    }
    /// TEMPORARY wire form: body fields, operator key, signature.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut e = Enc::new("kryptn/promise-wire/v0");
        e.bytes(&self.entry_digest).u64(self.deadline).bytes(&self.operator.0).bytes(&self.sig);
        e.finish()
    }
    /// Strict, panic-free decode. Does not verify the signature.
    pub fn from_bytes(buf: &[u8]) -> Result<Promise, Reject> {
        let mut d = Dec::new(buf, "kryptn/promise-wire/v0")?;
        let entry_digest = d.digest()?;
        let deadline = d.u64()?;
        let operator = PubKey(d.bytes()?.to_vec());
        let sig = d.bytes()?.to_vec();
        d.finish()?;
        Ok(Promise { entry_digest, deadline, operator, sig })
    }
    pub fn issue(operator: &Keypair, entry: &[u8], deadline: u64) -> Promise {
        let d = sha256(entry);
        Promise { entry_digest: d, deadline, operator: operator.public(), sig: operator.sign(&Self::body(&d, deadline)) }
    }
    pub fn verify_sig(&self) -> bool {
        verify(&self.operator, &Self::body(&self.entry_digest, self.deadline), &self.sig)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Inclusion {
    Included,
    /// Not yet due, or no post-deadline accepted checkpoint exists: omission cannot be judged.
    Undetermined,
    /// Evidence: a signed promise and an ACCEPTED post-deadline checkpoint lacking the entry.
    Omitted,
}

/// `entries` must hash to the accepted checkpoint's head (otherwise the check is refused).
pub fn check_promise(p: &Promise, accepted: &CosignedCheckpoint, entries: &[Vec<u8>]) -> Result<Inclusion, Reject> {
    if !p.verify_sig() {
        return Err(Reject::BadSignature("promise"));
    }
    if !HashChainProofs::matches(&accepted.cp, entries) {
        return Err(Reject::Malformed("entries do not match checkpoint"));
    }
    if entries.iter().any(|e| sha256(e) == p.entry_digest) {
        return Ok(Inclusion::Included);
    }
    if accepted.cp.time > p.deadline {
        Ok(Inclusion::Omitted)
    } else {
        Ok(Inclusion::Undetermined)
    }
}
