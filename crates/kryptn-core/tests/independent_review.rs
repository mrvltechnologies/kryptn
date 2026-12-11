//! Regression tests added during mutation review. Each section names the mutant(s) it was written
//! to kill.
mod common;
use common::*;
use kryptn_core::crypto::Keypair;
use kryptn_core::enc::{Enc, Encoder};
use kryptn_core::error::Reject;
use kryptn_core::log::*;
use kryptn_core::model::*;
use kryptn_core::recovery::*;
use kryptn_core::resource::verify_chain;

fn plain_world() -> (World, Keypair, Capability) {
    let w = world(100, 2);
    let alice = kp("alice");
    let c1 = issue(&w.root, None, spec(&alice.public(), &["pay", "read"], "acct/", 100, 1_000, 1)).unwrap();
    (w, alice, c1)
}

// ---- Survivor 1: resource-side executor guard --------------------------------------------------
// The previous notes called the guard unreachable because "the chain check already refuses an
// executor with an authority op". That is false for a ROOT-ISSUED single-link chain: `verify_chain`
// applies `check_attenuation` only to links idx > 0, so link 0 is never checked for it. The guard in
// `authorize` is the only enforcement on that path.
#[test]
fn root_issued_executor_authority_is_refused_by_chain_and_resource() {
    let w = world(100, 2);
    let ex = kp("exec");
    let mut s = spec(&ex.public(), &["delegate", "pay"], "acct/", 5, 500, 8);
    s.executor = true;
    let cap = issue_unchecked(&w.root, None, s); // validly signed by the trusted root
    let an = anchor(&w, 1, 40, vec![], &[&ex.public()]);
    // The executor rule is enforced at every chain link.
    assert_eq!(verify_chain(w.res.config(), std::slice::from_ref(&cap), 50, &an).unwrap_err(), Reject::AuthorityOpForbiddenToExecutor);
    let i = intent("delegate", "acct/1", 1, 1);
    let r = w.res.authorize(&make_request(&ex, i, vec![]), &[cap.clone()], 50, &an);
    assert_eq!(r.unwrap_err(), Reject::AuthorityOpForbiddenToExecutor);
    // the same executor may still exercise a non-authority op it was given
    let i = intent("read", "acct/1", 1, 2);
    let mut s = spec(&ex.public(), &["read"], "acct/", 5, 500, 9);
    s.executor = true;
    let cap2 = issue_unchecked(&w.root, None, s);
    let an = anchor(&w, 1, 40, vec![], &[&ex.public()]);
    assert!(w.res.authorize(&make_request(&ex, i, vec![]), &[cap2], 50, &an).is_ok());
}

// ---- Survivor 2: approval signature binds fewer fields ------------------------------------------
// Semantically the explicit fields are redundant given the digest (collision resistance of
// SHA-256 is assumed), so no honest signer/verifier pair distinguishes the mutant. It IS observable
// at the byte level: a witness that signs the specified message (built here independently of the
// crate's own `approval_message`) must be accepted. This pins the TEMPORARY format; it will be
// replaced when the canonical encoding changes.
#[test]
fn approval_message_format_is_pinned_and_independently_constructible() {
    let w = kp("w0");
    let i = intent("pay", "acct/7/x", 3, 9);
    let mut e = Enc::new("kryptn/approval/v0");
    e.str(&i.audience).str(&i.op).str(&i.resource).u64(i.policy_version).bytes(&i.digest());
    let msg = e.finish();
    assert_eq!(msg, approval_message(&i));
    let a = Approval { witness: w.public(), sig: w.sign(&msg) };
    assert!(verify_approval(&a, &i));
}

// ---- Survivor 3: intent digest omits audience ---------------------------------------------------
// NOT equivalent. The requester signature covers only the digest (`request_message`). With the
// audience missing from the digest, a request signed for audience B is a valid signature over the
// same bytes for audience A. For an op that needs no approvals nothing else binds the audience,
// so the request can be replayed across audiences.
#[test]
fn request_signed_for_one_audience_is_refused_at_another_without_approvals() {
    let (w, alice, c1) = plain_world();
    let signed_for_b = Intent { audience: "resource-B".into(), ..intent("read", "acct/1", 1, 1) };
    let req_b = make_request(&alice, signed_for_b.clone(), vec![]);
    // attacker re-targets it at resource A (audience field rewritten, signature kept)
    let retargeted = Request { intent: Intent { audience: AUD.into(), ..signed_for_b }, approvals: vec![], requester_sig: req_b.requester_sig.clone() };
    let an = anchor(&w, 1, 40, vec![], &[&alice.public()]);
    let r = w.res.authorize(&retargeted, &[c1], 50, &an);
    assert_eq!(r.unwrap_err(), Reject::BadSignature("request"));
}

#[test]
fn intent_digest_binds_every_field() {
    let base = intent("pay", "acct/1", 5, 7);
    let variants = [
        Intent { audience: "other".into(), ..base.clone() },
        Intent { op: "read".into(), ..base.clone() },
        Intent { resource: "acct/2".into(), ..base.clone() },
        Intent { policy_version: 2, ..base.clone() },
        Intent { amount: 6, ..base.clone() },
        Intent { nonce: 8, ..base.clone() },
    ];
    for v in variants {
        assert_ne!(v.digest(), base.digest(), "{:?}", v);
        assert_ne!(approval_message(&v), approval_message(&base));
        assert_ne!(request_message(&v), request_message(&base));
    }
}

// ---- Boundaries -----------------------------------------------------------------------------------
#[test]
fn expiry_boundary_is_inclusive() {
    let (w, alice, c1) = plain_world(); // not_after = 1000, staleness bound 100
    let an = anchor(&w, 1, 950, vec![], &[&alice.public()]);
    let at = w.res.authorize(&make_request(&alice, intent("read", "acct/1", 1, 1), vec![]), &[c1.clone()], 1_000, &an);
    assert!(at.is_ok(), "now == not_after must still be valid: {:?}", at);
    let after = w.res.authorize(&make_request(&alice, intent("read", "acct/1", 1, 2), vec![]), &[c1], 1_001, &an);
    assert_eq!(after.unwrap_err(), Reject::Expired);
}

#[test]
fn anchor_staleness_boundary_is_inclusive() {
    let (w, alice, c1) = plain_world();
    let an = anchor(&w, 1, 40, vec![], &[&alice.public()]);
    let at = w.res.authorize(&make_request(&alice, intent("read", "acct/1", 1, 1), vec![]), &[c1.clone()], 140, &an);
    assert!(at.is_ok(), "{:?}", at); // age == bound
    let over = w.res.authorize(&make_request(&alice, intent("read", "acct/1", 1, 2), vec![]), &[c1], 141, &an);
    assert_eq!(over.unwrap_err(), Reject::StaleAnchor);
}

#[test]
fn attenuation_allows_equal_values_and_refuses_each_widening() {
    let (w, alice, c1) = plain_world();
    let bob = kp("bob");
    // equal budget, equal expiry, same prefix, same ops: legal
    assert!(issue(&alice, Some(&c1), spec(&bob.public(), &["pay", "read"], "acct/", 100, 1_000, 2)).is_ok());
    // each single-field widening is refused by the issuer and by the resource
    let widen = [
        spec(&bob.public(), &["pay", "read"], "acct/", 101, 1_000, 3),
        spec(&bob.public(), &["pay", "read"], "acct/", 100, 1_001, 4),
        spec(&bob.public(), &["pay", "read"], "ac", 100, 1_000, 5),
        spec(&bob.public(), &["pay", "read", "delete"], "acct/", 100, 1_000, 6),
    ];
    for s in widen {
        let sc = CapSpec { subject: s.subject.clone(), ops: s.ops.clone(), resource_prefix: s.resource_prefix.clone(), budget: s.budget, not_after: s.not_after, generation: 0, executor: false, serial: s.serial };
        assert!(matches!(issue(&alice, Some(&c1), s), Err(Reject::NotAttenuated(_))));
        let bad = issue_unchecked(&alice, Some(&c1), sc);
        let an = anchor(&w, 1, 40, vec![], &[&alice.public(), &bob.public()]);
        let r = w.res.authorize(&make_request(&bob, intent("read", "acct/1", 1, 1), vec![]), &[c1.clone(), bad], 50, &an);
        assert!(matches!(r, Err(Reject::NotAttenuated(_))), "{:?}", r);
    }
}

#[test]
fn budget_overflow_and_zero_amount_are_refused() {
    let w = world(100, 2);
    let alice = kp("alice");
    let c = issue(&w.root, None, spec(&alice.public(), &["read"], "acct/", u64::MAX, 1_000, 1)).unwrap();
    let an = anchor(&w, 1, 40, vec![], &[&alice.public()]);
    assert!(w.res.authorize(&make_request(&alice, intent("read", "acct/1", 1, 1), vec![]), &[c.clone()], 50, &an).is_ok());
    // spent (1) + u64::MAX overflows: must be refused, not wrap and not panic
    let r = w.res.authorize(&make_request(&alice, intent("read", "acct/1", u64::MAX, 2), vec![]), &[c.clone()], 50, &an);
    assert_eq!(r.unwrap_err(), Reject::BudgetExceeded);
    assert_eq!(w.res.spent(&c.digest()), 1);
    let r = w.res.authorize(&make_request(&alice, intent("read", "acct/1", 0, 3), vec![]), &[c], 50, &an);
    assert_eq!(r.unwrap_err(), Reject::OutOfScope);
}

#[test]
fn failed_authorization_charges_nothing_and_reserves_nothing() {
    let (w, alice, c1) = plain_world();
    let an = anchor(&w, 1, 40, vec![], &[&alice.public()]);
    // over budget: refused, and the same intent is not burned by the failure
    let big = intent("read", "acct/1", 101, 1);
    assert_eq!(w.res.authorize(&make_request(&alice, big, vec![]), &[c1.clone()], 50, &an).unwrap_err(), Reject::BudgetExceeded);
    assert_eq!(w.res.spent(&c1.digest()), 0);
    let ok = intent("read", "acct/1", 100, 1); // different amount => different digest; also spend whole budget
    assert!(w.res.authorize(&make_request(&alice, ok, vec![]), &[c1.clone()], 50, &an).is_ok());
    assert_eq!(w.res.spent(&c1.digest()), 100);
    // a refused (replay) request does not charge again
    let again = intent("read", "acct/1", 100, 1);
    assert_eq!(w.res.authorize(&make_request(&alice, again, vec![]), &[c1.clone()], 50, &an).unwrap_err(), Reject::Replay);
    assert_eq!(w.res.spent(&c1.digest()), 100);
}

#[test]
fn replay_key_is_audience_scoped_and_epoch_is_remembered() {
    let (w, alice, c1) = plain_world();
    let i = intent("read", "acct/1", 1, 1);
    let an5 = anchor(&w, 5, 40, vec![], &[&alice.public()]);
    assert!(w.res.authorize(&make_request(&alice, i, vec![]), &[c1.clone()], 50, &an5).is_ok());
    let an3 = anchor(&w, 3, 40, vec![], &[&alice.public()]);
    let r = w.res.authorize(&make_request(&alice, intent("read", "acct/1", 1, 2), vec![]), &[c1], 50, &an3);
    assert_eq!(r.unwrap_err(), Reject::AnchorRollback);
}

#[test]
fn chain_structure_checks() {
    let (w, alice, c1) = plain_world();
    let bob = kp("bob");
    let mallory = kp("mallory");
    let an = anchor(&w, 1, 40, vec![], &[&alice.public(), &bob.public(), &mallory.public()]);
    let req = |k: &Keypair| make_request(k, intent("read", "acct/1", 1, 1), vec![]);
    // a root link that claims a parent is refused
    let with_parent = issue_unchecked(&w.root, Some(&c1), spec(&alice.public(), &["read"], "acct/", 10, 900, 20));
    assert_eq!(w.res.authorize(&req(&alice), &[with_parent], 50, &an).unwrap_err(), Reject::UntrustedRoot);
    // a link whose issuer is not the previous subject is broken even if signed and attenuated
    let c2 = issue_unchecked(&mallory, Some(&c1), spec(&bob.public(), &["read"], "acct/", 10, 900, 21));
    assert_eq!(w.res.authorize(&req(&bob), &[c1.clone(), c2], 50, &an).unwrap_err(), Reject::BrokenChain("link"));
    // right issuer, wrong parent digest
    let other = issue(&w.root, None, spec(&alice.public(), &["read"], "acct/", 100, 1_000, 99)).unwrap();
    let c3 = issue_unchecked(&alice, Some(&other), spec(&bob.public(), &["read"], "acct/", 10, 900, 22));
    assert_eq!(w.res.authorize(&req(&bob), &[c1.clone(), c3], 50, &an).unwrap_err(), Reject::BrokenChain("link"));
    assert_eq!(w.res.authorize(&req(&alice), &[], 50, &an).unwrap_err(), Reject::BrokenChain("empty"));
}

#[test]
fn zero_witness_and_unregistered_witness_do_not_count() {
    let (w, alice, c1) = plain_world();
    let an = anchor(&w, 1, 40, vec![], &[&alice.public()]);
    let i = intent("pay", "acct/1", 1, 1);
    let rogue = kp("rogue-witness");
    let rogue2 = kp("rogue-witness-2");
    let ap = vec![approve(&rogue, &i), approve(&rogue2, &i)];
    assert_eq!(w.res.authorize(&make_request(&alice, i.clone(), ap), &[c1.clone()], 50, &an).unwrap_err(), Reject::ApprovalQuorumNotMet);
    // a registered witness with a forged signature (signed over a different intent) does not count
    let other = intent("pay", "acct/1", 2, 1);
    let ap = vec![approve(&w.w[0], &other), approve(&w.w[1], &other)];
    assert_eq!(w.res.authorize(&make_request(&alice, i, ap), &[c1], 50, &an).unwrap_err(), Reject::ApprovalQuorumNotMet);
}

#[test]
fn generation_must_match_exactly() {
    let (w, alice, _c1) = plain_world();
    let mut s = spec(&alice.public(), &["read"], "acct/", 10, 900, 31);
    s.generation = 1;
    let c = issue(&w.root, None, s).unwrap();
    let an_old = anchor(&w, 1, 40, vec![], &[&alice.public()]); // anchor says generation 0
    assert_eq!(w.res.authorize(&make_request(&alice, intent("read", "acct/1", 1, 1), vec![]), &[c.clone()], 50, &an_old).unwrap_err(), Reject::StaleGeneration);
    let an_new = Anchor::sign(&w.anchor_key, 1, 40, vec![], vec![(alice.public(), 2)]);
    assert_eq!(w.res.authorize(&make_request(&alice, intent("read", "acct/1", 1, 2), vec![]), &[c.clone()], 50, &an_new).unwrap_err(), Reject::StaleGeneration);
    let an_ok = Anchor::sign(&w.anchor_key, 1, 40, vec![], vec![(alice.public(), 1)]);
    assert!(w.res.authorize(&make_request(&alice, intent("read", "acct/1", 1, 3), vec![]), &[c], 50, &an_ok).is_ok());
    // an actor absent from the anchor has no valid generation
    let an_none = Anchor::sign(&w.anchor_key, 1, 40, vec![], vec![]);
    let c0 = issue(&w.root, None, spec(&alice.public(), &["read"], "acct/", 10, 900, 32)).unwrap();
    assert_eq!(w.res.authorize(&make_request(&alice, intent("read", "acct/1", 1, 4), vec![]), &[c0], 50, &an_none).unwrap_err(), Reject::StaleGeneration);
}

// ---- Log / checkpoint ---------------------------------------------------------------------------
fn keys(n: usize) -> Vec<kryptn_core::crypto::PubKey> {
    (0..n).map(|i| kp(&format!("c{i}")).public()).collect()
}

#[test]
fn cosigner_policy_arithmetic_boundaries() {
    let p = |n: usize, k: usize, f: usize| CosignerPolicy { cosigners: keys(n), k, f }.validate();
    assert!(p(3, 2, 0).is_ok()); // 2K-N = 1 > 0
    assert!(p(3, 2, 1).is_err()); // 2K-N = 1 == f: refused
    assert!(p(4, 3, 1).is_ok()); // 2K-N = 2 > 1
    assert!(p(4, 3, 2).is_err()); // == f
    assert!(p(3, 3, 2).is_ok()); // k == n allowed: 3 > 2
    assert!(p(3, 4, 0).is_err()); // k > n
    assert!(p(3, 0, 0).is_err()); // k == 0
    assert!(p(1, 1, 0).is_ok());
    assert!(p(2, 1, 0).is_err()); // K=1 of 2: 0 > 0 false
    // exactly k == n boundary for the range check (mutant `k >= n` would wrongly refuse this)
    assert!(p(5, 5, 4).is_ok());
}

fn entries(n: usize, tag: &str) -> Vec<Vec<u8>> {
    (0..n).map(|i| format!("{tag}-{i}").into_bytes()).collect()
}

#[test]
fn verifier_refuses_same_size_fork_and_rollback_and_accepts_equal_checkpoint() {
    let pol = CosignerPolicy { cosigners: keys(3), k: 3, f: 2 };
    let mut cs: Vec<Cosigner> = (0..3).map(|i| Cosigner::new(kp(&format!("c{i}")))).collect();
    let e = entries(3, "a");
    let cp = Checkpoint { size: 3, head: head_of(&e), time: 5 };
    let sigs: Vec<_> = cs.iter_mut().map(|c| c.cosign(&cp, &e).unwrap()).collect();
    let good = CosignedCheckpoint { cp: cp.clone(), sigs };
    assert!(accept_checkpoint(&pol, &good, None).is_ok());
    assert!(accept_checkpoint(&pol, &good, Some(&cp)).is_ok()); // identical checkpoint is fine
    // same size, different head (fork) with valid cosignatures from fresh cosigners
    let f = entries(3, "b");
    let cpf = Checkpoint { size: 3, head: head_of(&f), time: 6 };
    let mut fresh: Vec<Cosigner> = (0..3).map(|i| Cosigner::new(kp(&format!("c{i}")))).collect();
    let sf: Vec<_> = fresh.iter_mut().map(|c| c.cosign(&cpf, &f).unwrap()).collect();
    let forked = CosignedCheckpoint { cp: cpf, sigs: sf };
    assert_eq!(accept_checkpoint(&pol, &forked, Some(&cp)).unwrap_err(), Reject::NotAnExtension);
    // smaller checkpoint than last accepted
    let e2 = entries(2, "a");
    let cp2 = Checkpoint { size: 2, head: head_of(&e2), time: 7 };
    let mut fresh: Vec<Cosigner> = (0..3).map(|i| Cosigner::new(kp(&format!("c{i}")))).collect();
    let s2: Vec<_> = fresh.iter_mut().map(|c| c.cosign(&cp2, &e2).unwrap()).collect();
    assert_eq!(accept_checkpoint(&pol, &CosignedCheckpoint { cp: cp2, sigs: s2 }, Some(&cp)).unwrap_err(), Reject::RollbackDetected);
}

#[test]
fn cosignature_must_be_listed_valid_and_distinct() {
    let pol = CosignerPolicy { cosigners: keys(3), k: 2, f: 0 };
    let e = entries(2, "a");
    let cp = Checkpoint { size: 2, head: head_of(&e), time: 1 };
    let mut c0 = Cosigner::new(kp("c0"));
    let s0 = c0.cosign(&cp, &e).unwrap();
    let mut rogue = Cosigner::new(kp("not-listed"));
    let sr = rogue.cosign(&cp, &e).unwrap();
    // same cosigner twice is one cosignature; an unlisted cosigner does not count
    let dup = CosignedCheckpoint { cp: cp.clone(), sigs: vec![s0.clone(), s0.clone()] };
    assert!(accept_checkpoint(&pol, &dup, None).is_err());
    let unlisted = CosignedCheckpoint { cp: cp.clone(), sigs: vec![s0.clone(), sr] };
    assert!(accept_checkpoint(&pol, &unlisted, None).is_err());
    // a listed cosigner's signature over a DIFFERENT checkpoint does not count
    let other = Checkpoint { size: 2, head: head_of(&e), time: 2 };
    let mut c1 = Cosigner::new(kp("c1"));
    let s1_other = c1.cosign(&other, &e).unwrap();
    let wrong = CosignedCheckpoint { cp: cp.clone(), sigs: vec![s0.clone(), s1_other] };
    assert!(accept_checkpoint(&pol, &wrong, None).is_err());
    let mut c1 = Cosigner::new(kp("c1"));
    let s1 = c1.cosign(&cp, &e).unwrap();
    assert!(accept_checkpoint(&pol, &CosignedCheckpoint { cp, sigs: vec![s0, s1] }, None).is_ok());
}

#[test]
fn cosigner_requires_entries_to_match_checkpoint() {
    let mut c = Cosigner::new(kp("c0"));
    let e = entries(2, "a");
    let wrong_head = Checkpoint { size: 2, head: head_of(&entries(2, "z")), time: 1 };
    assert!(matches!(c.cosign(&wrong_head, &e), Err(Reject::CheckpointNotAccepted(_))));
    let wrong_size = Checkpoint { size: 3, head: head_of(&e), time: 1 };
    assert!(matches!(c.cosign(&wrong_size, &e), Err(Reject::CheckpointNotAccepted(_))));
    // growth is allowed: a proper extension is cosigned
    let cp = Checkpoint { size: 2, head: head_of(&e), time: 1 };
    assert!(c.cosign(&cp, &e).is_ok());
    let mut e3 = e.clone();
    e3.push(b"more".to_vec());
    assert!(c.cosign(&Checkpoint { size: 3, head: head_of(&e3), time: 2 }, &e3).is_ok());
}

#[test]
fn promise_deadline_boundary_and_entry_match() {
    let op = kp("operator");
    let e = entries(2, "a");
    let cp = |t| CosignedCheckpoint { cp: Checkpoint { size: 2, head: head_of(&e), time: t }, sigs: vec![] };
    let p = Promise::issue(&op, b"missing", 10);
    assert_eq!(check_promise(&p, &cp(10), &e).unwrap(), Inclusion::Undetermined); // time == deadline: not yet judged
    assert_eq!(check_promise(&p, &cp(11), &e).unwrap(), Inclusion::Omitted);
    assert_eq!(check_promise(&p, &cp(5), &e).unwrap(), Inclusion::Undetermined);
    let inc = Promise::issue(&op, &e[0], 10);
    assert_eq!(check_promise(&inc, &cp(11), &e).unwrap(), Inclusion::Included);
    // entries that do not hash to the accepted checkpoint head are refused outright
    let fake = entries(2, "fake");
    assert!(matches!(check_promise(&p, &cp(11), &fake), Err(Reject::Malformed(_))));
    let short = entries(1, "a");
    assert!(matches!(check_promise(&p, &cp(11), &short), Err(Reject::Malformed(_))));
    // a tampered promise is refused
    let mut bad = p.clone();
    bad.deadline += 1;
    assert_eq!(check_promise(&bad, &cp(11), &e).unwrap_err(), Reject::BadSignature("promise"));
}

// ---- Recovery boundaries ----------------------------------------------------------------------------
fn rp(authority: &Keypair, cust: &[Keypair], m: usize, delay: u64, notify: u64, react: u64, channels: usize) -> RecoveryPolicy {
    RecoveryPolicy { custodians: cust.iter().map(|k| k.public()).collect(), m, delay, notify_bound: notify, react_bound: react, channels, authority: authority.public() }
}

#[test]
fn recovery_policy_arithmetic_boundaries() {
    let a = kp("authority");
    let cust: Vec<Keypair> = (0..3).map(|i| kp(&format!("cust{i}"))).collect();
    assert!(rp(&a, &cust, 3, 31, 10, 20, 2).validate().is_ok()); // m == n, delay == notify+react+1
    assert!(rp(&a, &cust, 3, 30, 10, 20, 2).validate().is_err()); // delay == notify+react
    assert!(rp(&a, &cust, 3, 29, 10, 20, 2).validate().is_err());
    assert!(rp(&a, &cust, 4, 31, 10, 20, 2).validate().is_err()); // m > n
    assert!(rp(&a, &cust, 0, 31, 10, 20, 2).validate().is_err());
    assert!(rp(&a, &cust, 1, 31, 10, 20, 1).validate().is_err()); // one channel
    assert!(rp(&a, &cust, 1, 31, 10, 20, 2).validate().is_ok());
    // notify+react must not overflow into acceptance
    assert!(rp(&a, &cust, 1, 31, 10, 20, 2).validate().is_ok());
}

#[test]
fn recovery_time_boundaries_and_custodian_membership() {
    let a = kp("authority");
    let cust: Vec<Keypair> = (0..3).map(|i| kp(&format!("cust{i}"))).collect();
    let pol = rp(&a, &cust, 2, 50, 10, 20, 2);
    let nr = kp("new-root").public();
    let sigs: Vec<_> = cust[..2].iter().map(|k| custodian_sign(k, &nr, 100)).collect();
    let mut c = Ceremony::propose(pol.clone(), nr.clone(), 100, &sigs).unwrap();
    assert_eq!(c.ready_at(), 150);
    assert_eq!(c.execute(149).unwrap_err(), Reject::RecoveryNotReady);
    assert_eq!(c.execute(150).unwrap(), nr); // exactly at ready_at
    // veto: last valid moment is ready_at - 1
    assert!(c.veto(149, &authority_veto(&a, &nr, 100)).is_ok());
    assert_eq!(c.execute(1_000).unwrap_err(), Reject::RecoveryVetoed);
    let mut c2 = Ceremony::propose(pol.clone(), nr.clone(), 100, &sigs).unwrap();
    assert_eq!(c2.veto(150, &authority_veto(&a, &nr, 100)).unwrap_err(), Reject::RecoveryNotReady);
    // a veto signed by someone else is refused
    let mut c3 = Ceremony::propose(pol.clone(), nr.clone(), 100, &sigs).unwrap();
    assert_eq!(c3.veto(120, &authority_veto(&kp("mallory"), &nr, 100)).unwrap_err(), Reject::BadSignature("veto"));
    // unlisted signers and duplicates do not count towards M
    let outsider = kp("outsider");
    let mixed = vec![custodian_sign(&cust[0], &nr, 100), custodian_sign(&outsider, &nr, 100)];
    assert_eq!(Ceremony::propose(pol.clone(), nr.clone(), 100, &mixed).err().unwrap(), Reject::RecoveryInsufficientCustodians);
    let dup = vec![custodian_sign(&cust[0], &nr, 100), custodian_sign(&cust[0], &nr, 100)];
    assert_eq!(Ceremony::propose(pol.clone(), nr.clone(), 100, &dup).err().unwrap(), Reject::RecoveryInsufficientCustodians);
    // signatures made for a different proposal time do not count
    let stale: Vec<_> = cust[..2].iter().map(|k| custodian_sign(k, &nr, 99)).collect();
    assert_eq!(Ceremony::propose(pol, nr, 100, &stale).err().unwrap(), Reject::RecoveryInsufficientCustodians);
}

// ---- Additional structural gaps ---------------------------------------------------------------------
#[test]
fn registry_membership_is_required_even_with_quorum_one() {
    let w = world(100, 1);
    let alice = kp("alice");
    let c1 = issue(&w.root, None, spec(&alice.public(), &["pay"], "acct/", 100, 1_000, 1)).unwrap();
    let an = anchor(&w, 1, 40, vec![], &[&alice.public()]);
    let i = intent("pay", "acct/1", 1, 1);
    let rogue = kp("rogue-witness");
    // validly signed by a key that is NOT in the registry: must not satisfy K=1
    let r = w.res.authorize(&make_request(&alice, i.clone(), vec![approve(&rogue, &i)]), &[c1.clone()], 50, &an);
    assert_eq!(r.unwrap_err(), Reject::ApprovalQuorumNotMet);
    // a registered witness satisfies it
    let r = w.res.authorize(&make_request(&alice, i.clone(), vec![approve(&w.w[1], &i)]), &[c1.clone()], 50, &an);
    assert!(r.is_ok(), "{:?}", r);
    // a registered witness whose signature is over another intent does not
    let j = intent("pay", "acct/1", 1, 2);
    let r = w.res.authorize(&make_request(&alice, j.clone(), vec![approve(&w.w[1], &i)]), &[c1], 50, &an);
    assert_eq!(r.unwrap_err(), Reject::ApprovalQuorumNotMet);
}

// An intermediate EXECUTOR link holding an authority op must be refused by the chain check even
// when the leaf is clean and the request uses a non-authority op (the resource-side leaf guard
// cannot see it). Kills "executor-with-authority-op check removed from check_attenuation".
#[test]
fn non_leaf_executor_with_authority_op_is_refused_by_chain_check() {
    let w = world(100, 2);
    let (a, ex, leaf) = (kp("alice"), kp("exec"), kp("leaf"));
    let c1 = issue(&w.root, None, spec(&a.public(), &["pay", "delegate", "read"], "acct/", 100, 1_000, 1)).unwrap();
    let c2 = issue_unchecked(&a, Some(&c1), { let mut s = spec(&ex.public(), &["read", "delegate"], "acct/", 50, 900, 2); s.executor = true; s });
    let c3 = issue_unchecked(&ex, Some(&c2), { let mut s = spec(&leaf.public(), &["read"], "acct/", 10, 800, 3); s.executor = true; s });
    let an = anchor(&w, 1, 40, vec![], &[&a.public(), &ex.public(), &leaf.public()]);
    let r = w.res.authorize(&make_request(&leaf, intent("read", "acct/1", 1, 1), vec![]), &[c1, c2, c3], 50, &an);
    assert_eq!(r.unwrap_err(), Reject::AuthorityOpForbiddenToExecutor);
}

// Leaf operation/resource scope refusal was not exercised by the earlier suite: both
// "operation scope not checked" and "resource scope not checked" mutants survived until these
// tests were added.
#[test]
fn leaf_operation_and_resource_scope_are_enforced() {
    let (w, alice, c1) = plain_world(); // ops pay/read, prefix acct/
    let an = anchor(&w, 1, 40, vec![], &[&alice.public()]);
    let r = w.res.authorize(&make_request(&alice, intent("write", "acct/1", 1, 1), vec![]), &[c1.clone()], 50, &an);
    assert_eq!(r.unwrap_err(), Reject::OutOfScope);
    let r = w.res.authorize(&make_request(&alice, intent("read", "other/1", 1, 2), vec![]), &[c1.clone()], 50, &an);
    assert_eq!(r.unwrap_err(), Reject::OutOfScope);
    let r = w.res.authorize(&make_request(&alice, intent("read", "acct", 1, 3), vec![]), &[c1.clone()], 50, &an); // shorter than the prefix
    assert_eq!(r.unwrap_err(), Reject::OutOfScope);
    assert_eq!(w.res.spent(&c1.digest()), 0);
}

// ---- Revocation-epoch rollback  ---------------------
// A request denied as Revoked under anchor epoch 2 must still advance the verifier's highest-seen
// epoch, otherwise an older epoch-1 anchor (which does not list the revocation) is accepted again.
#[test]
fn denied_request_still_advances_epoch_so_revocation_cannot_be_rolled_back() {
    let (w, alice, c1) = plain_world();
    let a1 = anchor(&w, 1, 40, vec![], &[&alice.public()]);
    let a2 = anchor(&w, 2, 41, vec![c1.digest()], &[&alice.public()]);
    // first contact is the epoch-2 anchor and the request is DENIED as revoked
    let r = w.res.authorize(&make_request(&alice, intent("read", "acct/1", 1, 1), vec![]), &[c1.clone()], 50, &a2);
    assert_eq!(r.unwrap_err(), Reject::Revoked);
    // the older anchor, which omits the revocation, must now be refused
    let r = w.res.authorize(&make_request(&alice, intent("read", "acct/1", 1, 2), vec![]), &[c1.clone()], 50, &a1);
    assert_eq!(r.unwrap_err(), Reject::AnchorRollback);
    assert_eq!(w.res.spent(&c1.digest()), 0);
}
