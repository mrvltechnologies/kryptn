//! KRYPTN developer-preview SDK (EXPERIMENTAL, NO SECURITY CLAIM).
//!
//! Thin, ergonomic builders over `kryptn-core`. The SDK adds **no** authority logic: every check is
//! still made by the core verifier at the resource. Keys in the examples are deterministic
//! SYNTHETIC test keys derived from a label; never use them for anything real.
//!
//! The wire encoding underneath is TEMPORARY (see the core crate docs) and this API is not stable.
//!
//! # End-to-end example
//! ```
//! use kryptn_sdk::*;
//!
//! // Synthetic actors.
//! let root = Keypair::from_synthetic_seed("root");
//! let anchor_key = Keypair::from_synthetic_seed("anchor");
//! let alice = Keypair::from_synthetic_seed("alice");
//! let bot = Keypair::from_synthetic_seed("bot");
//! let (w0, w1) = (Keypair::from_synthetic_seed("w0"), Keypair::from_synthetic_seed("w1"));
//!
//! // The verifier at the resource: who it trusts, which ops need approval, and registry-assigned witness domains.
//! let resource = ResourceBuilder::new("ledger", &root.public(), &anchor_key.public())
//!     .require_approval_for(&["pay"])
//!     .witness(&w0.public(), "dom-a")
//!     .witness(&w1.public(), "dom-b")
//!     .quorum_domains(2)
//!     .max_anchor_staleness(100)
//!     .build();
//!
//! // Issue root -> alice (100) -> bot (25, one sub-tree). The bot's capability can only narrow.
//! let c1 = CapabilityBuilder::for_subject(&alice.public())
//!     .ops(&["pay"]).prefix("acct/").budget(100).expires_at(1_000).issue_root(&root)?;
//! let c2 = CapabilityBuilder::for_subject(&bot.public())
//!     .ops(&["pay"]).prefix("acct/7/").budget(25).expires_at(500).attenuate(&alice, &c1)?;
//! let chain = Chain::new(c1).then(c2);
//!
//! // A fresh anchor from the (customer-controlled) anchor key.
//! let anchor = AnchorBuilder::new(&anchor_key, 1, 40)
//!     .actor(&alice.public(), 0).actor(&bot.public(), 0).sign();
//!
//! // Build and send a request; approvals are bound to the exact intent.
//! let request = RequestBuilder::to("ledger").op("pay").resource("acct/7/inv-1").amount(10).nonce(1)
//!     .approved_by(&w0).approved_by(&w1).sign(&bot);
//! let receipt = resource.authorize(&request, &chain, 50, &anchor)?;
//! assert_eq!(receipt.amount, 10);
//!
//! // Replaying the identical request is refused.
//! assert_eq!(resource.authorize(&request, &chain, 51, &anchor).unwrap_err(), Reject::Replay);
//! # Ok::<(), Reject>(())
//! ```
//!
//! # Widening is refused at issue time (and again at the resource)
//! ```
//! use kryptn_sdk::*;
//! let root = Keypair::from_synthetic_seed("root");
//! let alice = Keypair::from_synthetic_seed("alice");
//! let bot = Keypair::from_synthetic_seed("bot");
//! let c1 = CapabilityBuilder::for_subject(&alice.public()).ops(&["read"]).prefix("a/").budget(10).expires_at(100).issue_root(&root).unwrap();
//! let too_big = CapabilityBuilder::for_subject(&bot.public()).ops(&["read"]).prefix("a/").budget(11).expires_at(100).attenuate(&alice, &c1);
//! assert!(matches!(too_big, Err(Reject::NotAttenuated("budget"))));
//! ```
#![forbid(unsafe_code)]

pub use kryptn_core::crypto::{Digest, Keypair, PubKey};
pub use kryptn_core::error::Reject;
pub use kryptn_core::restore::RestoreAnchor;
pub use kryptn_core::generation::PreparedGeneration;
pub use kryptn_core::model::{Anchor, Approval, Capability, Intent, Request};
pub use kryptn_core::resource::Receipt;

use kryptn_core::model::{approve, issue, make_request, CapSpec};
use kryptn_core::resource::{Resource, ResourceConfig, WitnessReg};
use std::sync::atomic::{AtomicU64, Ordering};

/// Builder for a [`Capability`]. Required: `ops`, `expires_at` (a capability with no operations or
/// an expiry of 0 is useless, so `issue_*` refuses it with [`Reject::Malformed`]).
#[derive(Clone, Debug)]
pub struct CapabilityBuilder {
    subject: PubKey,
    ops: Vec<String>,
    prefix: String,
    budget: u64,
    not_after: u64,
    generation: u64,
    executor: bool,
    serial: u64,
}

impl CapabilityBuilder {
    /// Start a capability for `subject` (the public key that will hold and exercise it).
    pub fn for_subject(subject: &PubKey) -> Self {
        CapabilityBuilder { subject: subject.clone(), ops: vec![], prefix: String::new(), budget: 0, not_after: 0, generation: 0, executor: false, serial: 0 }
    }
    /// Operations the capability permits, for example `&["pay"]`. A child may only keep a subset of its parent's operations.
    pub fn ops(mut self, ops: &[&str]) -> Self {
        self.ops = ops.iter().map(|s| s.to_string()).collect();
        self
    }
    /// Resource prefix the capability applies to (matched per path segment; a child's prefix must lie within its parent's).
    pub fn prefix(mut self, p: &str) -> Self {
        self.prefix = p.to_string();
        self
    }
    /// Maximum total amount that may be charged against this capability. A child's budget may not exceed its parent's.
    pub fn budget(mut self, b: u64) -> Self {
        self.budget = b;
        self
    }
    /// Last time unit at which the capability is valid (inclusive).
    pub fn expires_at(mut self, t: u64) -> Self {
        self.not_after = t;
        self
    }
    /// Credential generation of the subject. The resource refuses the capability unless the freshness [`Anchor`] declares the same generation for the subject, so raising an actor's generation in the anchor retires older capabilities.
    pub fn generation(mut self, g: u64) -> Self {
        self.generation = g;
        self
    }
    /// Mark the subject an EXECUTOR: it can never hold or exercise authority operations.
    pub fn executor(mut self, yes: bool) -> Self {
        self.executor = yes;
        self
    }
    /// Issuer-chosen serial number signed into the capability. It distinguishes otherwise identical capabilities so each has its own digest and can be revoked individually.
    pub fn serial(mut self, s: u64) -> Self {
        self.serial = s;
        self
    }
    fn spec(self) -> Result<CapSpec, Reject> {
        if self.ops.is_empty() {
            return Err(Reject::Malformed("capability needs at least one operation"));
        }
        if self.not_after == 0 {
            return Err(Reject::Malformed("capability needs an expiry"));
        }
        Ok(CapSpec { subject: self.subject, ops: self.ops, resource_prefix: self.prefix, budget: self.budget, not_after: self.not_after, generation: self.generation, executor: self.executor, serial: self.serial })
    }
    /// Issue a root capability signed by the trust-root key.
    pub fn issue_root(self, root: &Keypair) -> Result<Capability, Reject> {
        issue(root, None, self.spec()?)
    }
    /// Issue a child of `parent`, signed by `issuer` (the parent's subject). Widening is refused.
    pub fn attenuate(self, issuer: &Keypair, parent: &Capability) -> Result<Capability, Reject> {
        issue(issuer, Some(parent), self.spec()?)
    }
}

/// An ordered delegation chain, root first.
#[derive(Clone, Debug)]
pub struct Chain(Vec<Capability>);
impl Chain {
    /// Start a chain with the root capability (issued by the trust root).
    pub fn new(root: Capability) -> Chain {
        Chain(vec![root])
    }
    /// Append the next (child) link.
    pub fn then(mut self, cap: Capability) -> Chain {
        self.0.push(cap);
        self
    }
    /// All links, root first, as passed to the core verifier.
    pub fn links(&self) -> &[Capability] {
        &self.0
    }
    /// The last (most attenuated) capability; its subject is the expected requester.
    pub fn leaf(&self) -> &Capability {
        self.0.last().expect("a Chain always has a root")
    }
}

static NEXT_NONCE: AtomicU64 = AtomicU64::new(1);

/// Builder for a signed [`Request`]. If `nonce` is not set a process-local counter is used; across
/// processes you must supply your own nonces (a repeated intent is refused as a replay).
/// Witness keys are borrowed for the lifetime of the builder (the core `Keypair` is not `Clone`).
pub struct RequestBuilder<'a> {
    intent: Intent,
    nonce_set: bool,
    witnesses: Vec<&'a Keypair>,
}
impl<'a> RequestBuilder<'a> {
    /// Start a request addressed to `audience`, which must equal the resource's audience. Defaults: policy version 1, amount 1, nonce assigned at signing.
    pub fn to(audience: &str) -> Self {
        RequestBuilder { intent: Intent { audience: audience.into(), op: String::new(), resource: String::new(), policy_version: 1, amount: 1, nonce: 0 }, nonce_set: false, witnesses: vec![] }
    }
    /// Policy version the request is made under; it must equal the resource's configured policy version.
    pub fn policy_version(mut self, v: u64) -> Self {
        self.intent.policy_version = v;
        self
    }
    /// Operation being requested; must be permitted by every capability in the chain.
    pub fn op(mut self, op: &str) -> Self {
        self.intent.op = op.into();
        self
    }
    /// Exact resource identifier; must lie within every capability's resource prefix, matched per path segment (`.` and `..` segments are refused).
    pub fn resource(mut self, r: &str) -> Self {
        self.intent.resource = r.into();
        self
    }
    /// Amount to charge; reserved atomically against the budget of every capability in the chain.
    pub fn amount(mut self, a: u64) -> Self {
        self.intent.amount = a;
        self
    }
    /// Explicit nonce. Required when requests are created in more than one process: a repeated (audience, intent) is refused as a replay.
    pub fn nonce(mut self, n: u64) -> Self {
        self.intent.nonce = n;
        self.nonce_set = true;
        self
    }
    /// Collect an approval from `witness`, bound to the exact intent as finally built at signing time.
    pub fn approved_by(mut self, witness: &'a Keypair) -> Self {
        self.witnesses.push(witness);
        self
    }
    /// The intent as built so far (the nonce may still be unassigned).
    pub fn intent(&self) -> &Intent {
        &self.intent
    }
    /// Sign as `requester` (must be the leaf capability's subject). Finalises the nonce, then signs
    /// every approval over the identical intent.
    pub fn sign(mut self, requester: &Keypair) -> Request {
        if !self.nonce_set {
            self.intent.nonce = NEXT_NONCE.fetch_add(1, Ordering::Relaxed);
        }
        let approvals: Vec<Approval> = self.witnesses.iter().map(|w| approve(w, &self.intent)).collect();
        make_request(requester, self.intent, approvals)
    }
}

/// Builder for the signed freshness [`Anchor`].
pub struct AnchorBuilder<'a> {
    key: &'a Keypair,
    epoch: u64,
    time: u64,
    revoked: Vec<Digest>,
    generations: Vec<(PubKey, u64)>,
}
impl<'a> AnchorBuilder<'a> {
    /// Start an anchor signed by `anchor_key` at `epoch` and issue `time`. A resource refuses anchors older than the newest epoch it has seen and anchors older than its staleness bound.
    pub fn new(anchor_key: &'a Keypair, epoch: u64, time: u64) -> Self {
        AnchorBuilder { key: anchor_key, epoch, time, revoked: vec![], generations: vec![] }
    }
    /// Declare the current credential generation of an actor (actors absent here are refused).
    pub fn actor(mut self, k: &PubKey, generation: u64) -> Self {
        self.generations.push((k.clone(), generation));
        self
    }
    /// Revoke a capability by digest. Revocation takes effect at a resource only once it receives this (or a newer) anchor.
    pub fn revoke(mut self, cap: &Capability) -> Self {
        self.revoked.push(cap.digest());
        self
    }
    /// Sign the anchor.
    pub fn sign(self) -> Anchor {
        Anchor::sign(self.key, self.epoch, self.time, self.revoked, self.generations)
    }
}

/// Builder for a [`Verifier`] (the resource-side enforcement point).
pub struct ResourceBuilder {
    cfg: ResourceConfig,
}
impl ResourceBuilder {
    /// Configure a resource-side verifier for `audience` that trusts capabilities issued by `trust_root` and freshness anchors signed by `anchor_key`. Defaults: policy version 1, chain depth 4, anchor staleness 100, quorum 1, no approvals required.
    pub fn new(audience: &str, trust_root: &PubKey, anchor_key: &PubKey) -> Self {
        ResourceBuilder {
            cfg: ResourceConfig {
                audience: audience.into(),
                policy_version: 1,
                trust_root: trust_root.clone(),
                anchor_key: anchor_key.clone(),
                max_depth: 4,
                max_anchor_staleness: 100,
                approval_required_ops: vec![],
                witnesses: vec![],
                quorum_domains: 1,
            },
        }
    }
    /// Policy version requests must carry; changing it refuses requests built for another version.
    pub fn policy_version(mut self, v: u64) -> Self {
        self.cfg.policy_version = v;
        self
    }
    /// Maximum number of capabilities in a delegation chain (default 4).
    pub fn max_depth(mut self, d: usize) -> Self {
        self.cfg.max_depth = d;
        self
    }
    /// Maximum age, in the caller's time units, of an anchor relative to `now` (default 100). This bounds revocation staleness.
    pub fn max_anchor_staleness(mut self, s: u64) -> Self {
        self.cfg.max_anchor_staleness = s;
        self
    }
    /// Operations that need approvals from the configured witnesses before they are authorised.
    pub fn require_approval_for(mut self, ops: &[&str]) -> Self {
        self.cfg.approval_required_ops = ops.iter().map(|s| s.to_string()).collect();
        self
    }
    /// Register a witness with its REGISTRY-ASSIGNED failure domain (never witness-claimed).
    pub fn witness(mut self, w: &PubKey, domain: &str) -> Self {
        self.cfg.witnesses.push(WitnessReg { witness: w.clone(), domain: domain.into() });
        self
    }
    /// Number of distinct registry domains that must approve (K).
    pub fn quorum_domains(mut self, k: usize) -> Self {
        self.cfg.quorum_domains = k;
        self
    }
    /// Experimental durable verifier. Caller owns an existing, trusted local directory.
    pub fn create_persistent(self, path: &std::path::Path) -> Result<Verifier, Reject> {
        Ok(Verifier { inner: Resource::create_persistent(self.cfg, path)? })
    }
    /// Resume with the exact state digest retained independently of this file.
    pub fn open_persistent(self, path: &std::path::Path, expected: Digest) -> Result<Verifier, Reject> {
        Ok(Verifier { inner: Resource::open_persistent(self.cfg, path, expected)? })
    }
    /// Open a persistent verifier after authenticating an externally retained, signed restore reference and bounding its age. The reference is assumed to be the latest one you issued; this call cannot prove latestness.
    pub fn open_anchored(self, path: &std::path::Path, reference: &RestoreAnchor, now: u64) -> Result<Verifier, Reject> {
        Ok(Verifier { inner: Resource::open_anchored(self.cfg, path, reference, now)? })
    }
    /// Experimental: create a fenced (generation-controlled) persistent verifier in a new directory for authority identifier `authority`.
    pub fn create_fenced(self,path:&std::path::Path,authority:&str)->Result<FencedVerifier,Reject> {
        Ok(FencedVerifier { inner:kryptn_core::generation::FencedResource::create(self.cfg,path,authority)?,authority:authority.into() })
    }
    /// Experimental: open an existing fenced verifier, checking the signed restore reference and the generation control journal.
    pub fn open_fenced(self,path:&std::path::Path,authority:&str,reference:&RestoreAnchor,now:u64)->Result<FencedVerifier,Reject> {
        Ok(FencedVerifier { inner:kryptn_core::generation::FencedResource::open(self.cfg,path,authority,reference,now)?,authority:authority.into() })
    }
    /// Inspect an intact forward extension; cannot authorise operations until customer approval.
    pub fn inspect_reconciliation(self,path:&std::path::Path,authority:&str,reference:&RestoreAnchor,now:u64)->Result<PendingReconciliation,Reject> {
        Ok(PendingReconciliation {inner:kryptn_core::generation::FencedResource::inspect_reconciliation(self.cfg,path,authority,reference,now)?,authority:authority.into()})
    }
    /// Build an in-memory verifier. State (replay records, spend) is lost when it is dropped.
    pub fn build(self) -> Verifier {
        Verifier { inner: Resource::new(self.cfg) }
    }
}

/// Resource-side verifier: a thin wrapper over the core `Resource`.
pub struct Verifier {
    inner: Resource,
}
impl Verifier {
    /// Export a checkpoint of persistent state to a NEW path and return its state digest. Nothing is discarded and the current path stays live.
    pub fn checkpoint_to(&self, path: &std::path::Path) -> Result<Digest, Reject> { self.inner.checkpoint_to(path) }
    /// For persistent verifiers, `(bytes used, capacity in bytes)` of the journal; `None` for in-memory verifiers.
    pub fn journal_usage(&self) -> Result<Option<(u64,u64)>, Reject> { self.inner.journal_usage() }
    /// Digest of the current verifier state, for use in signed restore references.
    pub fn state_digest(&self) -> Digest { self.inner.state_digest() }
    /// Authorise `req` under `chain` at time `now` with freshness `anchor`. On success the replay record and spend are committed before the receipt is returned; on refusal nothing is charged.
    pub fn authorize(&self, req: &Request, chain: &Chain, now: u64, anchor: &Anchor) -> Result<Receipt, Reject> {
        self.inner.authorize(req, chain.links(), now, anchor)
    }
    /// Amount charged so far against a capability.
    pub fn spent(&self, cap: &Capability) -> u64 {
        self.inner.spent(&cap.digest())
    }
    /// The underlying core resource, for inspection.
    pub fn core(&self) -> &Resource {
        &self.inner
    }
}


/// Single customer authority-directory profile; use a Mutex to share between service workers.
/// Activation is an explicit local-owner operation. This is not a distributed fencing service.
pub struct FencedVerifier {
    inner:kryptn_core::generation::FencedResource,
    authority:String,
}
impl FencedVerifier {
    /// Exact context string that a customer approval must sign to enrol `binding` as the recovery policy.
    pub fn recovery_enrollment_context(&self,binding:&RootRecoveryBinding)->String {self.inner.recovery_enrollment_context(binding)}
    /// Enrol a recovery policy binding, authorised by a customer approval over [`Self::recovery_enrollment_context`].
    pub fn enroll_recovery(&mut self,binding:RootRecoveryBinding,approval:&RestoreAnchor,now:u64)->Result<(),Reject> {self.inner.enroll_recovery(binding,approval,now)}
    /// Exact context string a customer approval must sign to roll over to the successor recovery policy `next` after a completed `decision`.
    pub fn recovery_rollover_context(&self,next:&RootRecoveryBinding,decision:&DurableRecovery)->String {self.inner.recovery_rollover_context(next,decision)}
    /// Replace the enrolled recovery policy with `next`, given a completed delayed decision and customer approval.
    pub fn rollover_recovery(&mut self,next:RootRecoveryBinding,decision:&DurableRecovery,reference:&RestoreAnchor,approval:&RestoreAnchor,now:u64)->Result<(),Reject> {self.inner.rollover_recovery(next,decision,reference,approval,now)}
    /// Prepare (but do not apply) a root migration from a completed recovery decision. Inspect it before installing.
    pub fn prepare_root_migration(&self,decision:&DurableRecovery,reference:&RestoreAnchor,now:u64)->Result<RootMigration,Reject> {self.inner.prepare_root_migration(decision,reference,now)}
    /// Install the new trust root from a prepared migration, given the completed decision and customer approval. Replay records, spend and epochs are carried over; old-root capabilities are refused afterwards.
    pub fn install_root(&mut self,plan:RootMigration,decision:&DurableRecovery,reference:&RestoreAnchor,approval:&RestoreAnchor,now:u64)->Result<(),Reject> {self.inner.install_root(plan,decision,reference,approval,now)}
    /// Authorise a request through the fenced verifier; same checks as [`Verifier::authorize`], with the result committed to the generation journal.
    pub fn authorize(&mut self,req:&Request,chain:&Chain,now:u64,anchor:&Anchor)->Result<Receipt,Reject> { self.inner.authorize(req,chain.links(),now,anchor) }
    /// Push a newer signed anchor (for example a revocation epoch) without an operation request.
    /// Restrictive only: it can raise the rollback high-water mark, so older anchors that omit the
    /// revocation are then refused; it never grants authority. Without this, a revoked holder could
    /// keep presenting the older, still-fresh anchor until it ages out of the staleness window.
    pub fn observe_anchor(&mut self,anchor:&Anchor)->Result<(),Reject> { self.inner.observe_anchor(anchor) }
    /// Highest anchor epoch this verifier has adopted.
    pub fn last_epoch(&self)->u64 { self.inner.last_epoch() }
    /// Prepare a new generation checkpoint for explicit activation.
    pub fn prepare_checkpoint(&self)->Result<PreparedGeneration,Reject> { self.inner.prepare_checkpoint() }
    /// Explicitly activate a prepared generation (a local operator action, not automatic failover).
    pub fn activate(&mut self,candidate:PreparedGeneration)->Result<(),Reject> { self.inner.activate(candidate) }
    /// Digest of the current verifier state.
    pub fn state_digest(&self)->Digest { self.inner.state_digest() }
    /// Number of the currently active generation.
    pub fn active_generation(&self)->u64 { self.inner.active_generation() }
    /// Context string that restore references for this verifier must be signed over.
    pub fn restore_context(&self)->String { kryptn_core::generation::FencedResource::restore_context(self.inner.config(),&self.authority) }
    /// Amount charged so far against a capability.
    pub fn spent(&self,cap:&Capability)->u64 { self.inner.spent(&cap.digest()) }
    /// Read-only: is this verifier available (not failed or blocked)? Never clears either state.
    pub fn available(&self)->Result<(),Reject> { self.inner.available() }
    /// Read-only historical evidence: does this exact intent hold a replay reservation? An error
    /// means the outcome is unknown; `true` grants nothing and does not prove a downstream effect.
    pub fn has_reservation(&self,intent:&Intent)->Result<bool,Reject> { self.inner.has_reservation(intent) }
}

/// Locked, read-only interrupted-state proposal. Customer-root approval is checked by Core.
pub struct PendingReconciliation {inner:kryptn_core::generation::Reconciliation,authority:String}
impl PendingReconciliation {
    /// Exact context string the customer approval must sign to accept this reconciliation.
    pub fn approval_context(&self)->String {self.inner.approval_context()}
    /// Digest of the state that approval would accept.
    pub fn proposed_state(&self)->Digest {self.inner.proposed_state()}
    /// Accept the proposed state with a customer approval, returning a usable fenced verifier.
    pub fn approve(self,approval:&RestoreAnchor,now:u64)->Result<FencedVerifier,Reject> {
        Ok(FencedVerifier {inner:self.inner.approve(approval,now)?,authority:self.authority})
    }
}

/// Experimental policy-bound durable recovery decisions; resource-state migration is separate.
pub use kryptn_core::durable_recovery::{DurableRecovery,RecoveryRequest,RecoveryPhase};

/// Generic generation floors; consumers must authenticate and persist inactive entries too.
pub use kryptn_core::generations::GenerationLedger;

pub use kryptn_core::generation::{RootRecoveryBinding,RootMigration};

pub use kryptn_core::generation::FencedResource;
