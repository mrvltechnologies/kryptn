mod common;
use common::*;
use kryptn_core::crypto::Keypair;
use kryptn_core::error::Reject;
use kryptn_core::log::*;
use kryptn_core::model::*;
use kryptn_core::recovery::*;
use std::sync::Arc;

fn basic() -> (World, Keypair, Keypair, Capability, Capability) {
    let w = world(100, 2);
    let alice = kp("alice");
    let bot = kp("bot");
    let c1 = issue(&w.root, None, spec(&alice.public(), &["pay", "read"], "acct/", 100, 1_000, 1)).unwrap();
    let c2 = issue(&alice, Some(&c1), spec(&bot.public(), &["pay"], "acct/7/", 30, 500, 2)).unwrap();
    (w, alice, bot, c1, c2)
}
fn anc(w: &World, a: &Keypair, b: &Keypair, t: u64) -> Anchor {
    anchor(w, 1, t, vec![], &[&a.public(), &b.public()])
}

#[test]
fn happy_path_with_approvals_and_attenuated_delegation() {
    let (w, a, b, c1, c2) = basic();
    let i = intent("pay", "acct/7/x", 10, 1);
    let ap = vec![approve(&w.w[0], &i), approve(&w.w[1], &i)];
    let r = w.res.authorize(&make_request(&b, i, ap), &[c1.clone(), c2.clone()], 50, &anc(&w, &a, &b, 40));
    assert!(r.is_ok(), "{:?}", r);
    assert_eq!(w.res.spent(&c1.digest()), 10);
    assert_eq!(w.res.spent(&c2.digest()), 10);
}

#[test]
fn replay_rejected() {
    let (w, a, b, c1, c2) = basic();
    let i = intent("pay", "acct/7/x", 10, 1);
    let ap = vec![approve(&w.w[0], &i), approve(&w.w[1], &i)];
    let req = make_request(&b, i, ap);
    let an = anc(&w, &a, &b, 40);
    assert!(w.res.authorize(&req, &[c1.clone(), c2.clone()], 50, &an).is_ok());
    assert_eq!(w.res.authorize(&req, &[c1, c2], 51, &an).unwrap_err(), Reject::Replay);
}

#[test]
fn budget_exceeded_at_leaf_and_charged_to_every_link() {
    let (w, a, b, c1, c2) = basic();
    let an = anc(&w, &a, &b, 40);
    let mut n = 0;
    let mut ok = 0;
    loop {
        n += 1;
        let i = intent("pay", "acct/7/x", 10, n);
        let ap = vec![approve(&w.w[0], &i), approve(&w.w[1], &i)];
        match w.res.authorize(&make_request(&b, i, ap), &[c1.clone(), c2.clone()], 50, &an) {
            Ok(_) => ok += 1,
            Err(e) => {
                assert_eq!(e, Reject::BudgetExceeded);
                break;
            }
        }
    }
    assert_eq!(ok, 3); // leaf budget 30 / amount 10
    assert_eq!(w.res.spent(&c1.digest()), 30);
}

#[test]
fn concurrent_budget_never_overspent() {
    let (w, a, b, c1, c2) = basic();
    let res = Arc::new(w.res);
    let an = Arc::new(anchor_from(&w.anchor_key, &a, &b));
    let accepted = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let mut hs = vec![];
    for t in 0..16u64 {
        let (res, an, accepted) = (res.clone(), an.clone(), accepted.clone());
        let (b, w0, w1) = (kp("bot"), kp("w0"), kp("w1"));
        let (c1, c2) = (c1.clone(), c2.clone());
        hs.push(std::thread::spawn(move || {
            for k in 0..20u64 {
                let i = intent("pay", "acct/7/x", 1, t * 1000 + k);
                let ap = vec![approve(&w0, &i), approve(&w1, &i)];
                if res.authorize(&make_request(&b, i, ap), &[c1.clone(), c2.clone()], 50, &an).is_ok() {
                    accepted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            }
        }));
    }
    for h in hs {
        h.join().unwrap();
    }
    assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 30); // exactly the leaf budget
    assert_eq!(res.spent(&c2.digest()), 30);
    assert_eq!(res.spent(&c1.digest()), 30);
}
fn anchor_from(ak: &Keypair, a: &Keypair, b: &Keypair) -> Anchor {
    Anchor::sign(ak, 1, 40, vec![], vec![(a.public(), 0), (b.public(), 0)])
}

#[test]
fn approval_quorum_needs_distinct_registry_domains() {
    let (w, a, b, c1, c2) = basic();
    let an = anc(&w, &a, &b, 40);
    let i = intent("pay", "acct/7/x", 1, 1);
    // w0 and w2 are both in registry domain d1: two approvals, one domain
    let ap = vec![approve(&w.w[0], &i), approve(&w.w[2], &i)];
    assert_eq!(w.res.authorize(&make_request(&b, i.clone(), ap), &[c1.clone(), c2.clone()], 50, &an).unwrap_err(), Reject::ApprovalQuorumNotMet);
    // the same witness twice is one approval
    let ap = vec![approve(&w.w[0], &i), approve(&w.w[0], &i)];
    assert_eq!(w.res.authorize(&make_request(&b, i, ap), &[c1, c2], 50, &an).unwrap_err(), Reject::ApprovalQuorumNotMet);
}

#[test]
fn approval_bound_to_exact_intent() {
    let (w, a, b, c1, c2) = basic();
    let an = anc(&w, &a, &b, 40);
    let approved = intent("pay", "acct/7/x", 1, 1);
    let ap = vec![approve(&w.w[0], &approved), approve(&w.w[1], &approved)];
    // each field changed after approval must fail
    for mutated in [
        Intent { amount: 2, ..approved.clone() },
        Intent { nonce: 2, ..approved.clone() },
        Intent { resource: "acct/7/y".into(), ..approved.clone() },
    ] {
        let r = w.res.authorize(&make_request(&b, mutated, ap.clone()), &[c1.clone(), c2.clone()], 50, &an);
        assert_eq!(r.unwrap_err(), Reject::ApprovalQuorumNotMet);
    }
    let wrong_pv = Intent { policy_version: 2, ..approved.clone() };
    assert_eq!(w.res.authorize(&make_request(&b, wrong_pv, ap.clone()), &[c1.clone(), c2.clone()], 50, &an).unwrap_err(), Reject::WrongPolicyVersion);
    let wrong_aud = Intent { audience: "resource-B".into(), ..approved };
    assert_eq!(w.res.authorize(&make_request(&b, wrong_aud, ap), &[c1, c2], 50, &an).unwrap_err(), Reject::WrongAudience);
}

#[test]
fn attenuation_cannot_be_widened() {
    let (w, a, _b, c1, _c2) = basic();
    let bob = kp("bob");
    for s in [
        spec(&bob.public(), &["pay", "admin"], "acct/", 10, 500, 3),
        spec(&bob.public(), &["pay"], "other/", 10, 500, 3),
        spec(&bob.public(), &["pay"], "acct/", 101, 500, 3),
        spec(&bob.public(), &["pay"], "acct/", 10, 1_001, 3),
    ] {
        assert!(matches!(issue(&a, Some(&c1), s), Err(Reject::NotAttenuated(_))));
    }
    // a forged widened child (issuer bypassing the helper) is rejected by the RESOURCE
    let mut forged = issue(&a, Some(&c1), spec(&bob.public(), &["pay"], "acct/", 10, 500, 3)).unwrap();
    forged.budget = 500;
    forged.sig = vec![0; 64];
    let an = anchor(&w, 1, 40, vec![], &[&a.public(), &bob.public()]);
    let i = intent("pay", "acct/1", 1, 1);
    let r = w.res.authorize(&make_request(&bob, i.clone(), vec![approve(&w.w[0], &i), approve(&w.w[1], &i)]), &[c1, forged], 50, &an);
    assert_eq!(r.unwrap_err(), Reject::BadSignature("capability"));
}

#[test]
fn freshness_revocation_generation_and_expiry() {
    let (w, a, b, c1, c2) = basic();
    let i = |n| intent("pay", "acct/7/x", 1, n);
    let go = |n: u64, now: u64, an: &Anchor| {
        let it = i(n);
        let ap = vec![approve(&w.w[0], &it), approve(&w.w[1], &it)];
        w.res.authorize(&make_request(&b, it, ap), &[c1.clone(), c2.clone()], now, an)
    };
    assert_eq!(go(1, 200, &anc(&w, &a, &b, 40)).unwrap_err(), Reject::StaleAnchor); // 160 > SK 100
    let revoked = anchor(&w, 2, 40, vec![c2.digest()], &[&a.public(), &b.public()]);
    assert_eq!(go(2, 50, &revoked).unwrap_err(), Reject::Revoked);
    let bumped = Anchor::sign(&w.anchor_key, 3, 40, vec![], vec![(a.public(), 0), (b.public(), 1)]);
    assert_eq!(go(3, 50, &bumped).unwrap_err(), Reject::StaleGeneration);
    assert_eq!(go(4, 600, &anchor(&w, 4, 590, vec![], &[&a.public(), &b.public()])).unwrap_err(), Reject::Expired); // c2 not_after 500
    // unsigned/other-key anchor
    let evil = Anchor::sign(&kp("evil"), 9, 40, vec![], vec![(a.public(), 0), (b.public(), 0)]);
    assert_eq!(go(5, 50, &evil).unwrap_err(), Reject::BadSignature("anchor"));
}

#[test]
fn anchor_rollback_detected() {
    let (w, a, b, c1, c2) = basic();
    let it = |n| intent("pay", "acct/7/x", 1, n);
    let go = |n, an: &Anchor| {
        let i = it(n);
        let ap = vec![approve(&w.w[0], &i), approve(&w.w[1], &i)];
        w.res.authorize(&make_request(&b, i, ap), &[c1.clone(), c2.clone()], 50, an)
    };
    assert!(go(1, &anchor(&w, 5, 40, vec![], &[&a.public(), &b.public()])).is_ok());
    // an older anchor (epoch 4) re-presented to un-revoke something is refused
    assert_eq!(go(2, &anchor(&w, 4, 40, vec![], &[&a.public(), &b.public()])).unwrap_err(), Reject::AnchorRollback);
}

#[test]
fn executor_never_holds_or_uses_authority_ops() {
    let (w, a, _b, c1, _c2) = basic();
    let ex = kp("executor");
    let mut s = spec(&ex.public(), &["delegate"], "acct/", 5, 500, 9);
    s.executor = true;
    assert_eq!(issue(&a, Some(&c1), s).unwrap_err(), Reject::AuthorityOpForbiddenToExecutor);
    let mut s = spec(&ex.public(), &["pay"], "acct/", 5, 500, 9);
    s.executor = true;
    let cx = issue(&a, Some(&c1), s).unwrap();
    // an executor cannot drop the flag on re-delegation
    let sub = kp("sub");
    assert!(matches!(issue(&ex, Some(&cx), spec(&sub.public(), &["pay"], "acct/", 1, 400, 10)), Err(Reject::NotAttenuated(_))));
    let _ = w;
}

#[test]
fn untrusted_root_and_depth() {
    let (w, a, b, _c1, _c2) = basic();
    let rogue = kp("rogue");
    let c = issue(&rogue, None, spec(&a.public(), &["pay"], "acct/", 10, 500, 1)).unwrap();
    let an = anc(&w, &a, &b, 40);
    let i = intent("pay", "acct/1", 1, 1);
    let r = w.res.authorize(&make_request(&a, i.clone(), vec![approve(&w.w[0], &i), approve(&w.w[1], &i)]), &[c], 50, &an);
    assert_eq!(r.unwrap_err(), Reject::UntrustedRoot);
}

// ---------- log / checkpoints / promises ----------
fn log_entries(n: usize, tag: &str) -> Vec<Vec<u8>> {
    (0..n).map(|i| format!("{tag}-{i}").into_bytes()).collect()
}
fn cp_of(e: &[Vec<u8>], t: u64) -> Checkpoint {
    Checkpoint { size: e.len() as u64, head: head_of(e), time: t }
}

#[test]
fn cosigner_policy_validation_rejects_unsound() {
    let ks: Vec<_> = (0..3).map(|i| kp(&format!("c{i}")).public()).collect();
    let p = |k, f| CosignerPolicy { cosigners: ks.clone(), k, f };
    assert!(p(1, 1).validate().is_err()); // K=1
    assert!(p(2, 1).validate().is_err()); // 2K-N = 1, not > f=1 
    assert!(p(3, 2).validate().is_ok()); //  K=N=3, f=2
    assert!(p(2, 0).validate().is_ok());
}

#[test]
fn honest_cosigner_refuses_fork_and_rollback() {
    let mut c = Cosigner::new(kp("c0"));
    let e = log_entries(3, "a");
    c.cosign(&cp_of(&e, 1), &e).unwrap();
    let fork = log_entries(3, "b"); // same size, different history
    assert_eq!(c.cosign(&cp_of(&fork, 2), &fork).unwrap_err(), Reject::NotAnExtension);
    let mut bigger_fork = log_entries(4, "b");
    bigger_fork[0] = b"x".to_vec();
    assert_eq!(c.cosign(&cp_of(&bigger_fork, 2), &bigger_fork).unwrap_err(), Reject::NotAnExtension);
    assert_eq!(c.cosign(&cp_of(&e[..2], 3), &e[..2]).unwrap_err(), Reject::RollbackDetected);
    let mut ext = e.clone();
    ext.push(b"a-3".to_vec());
    assert!(c.cosign(&cp_of(&ext, 4), &ext).is_ok());
}

#[test]
fn checkpoint_acceptance_needs_k_distinct_valid_cosignatures() {
    let mut cs: Vec<Cosigner> = (0..3).map(|i| Cosigner::new(kp(&format!("c{i}")))).collect();
    let pol = CosignerPolicy { cosigners: cs.iter().map(|c| c.public()).collect(), k: 3, f: 2 };
    let e = log_entries(2, "x");
    let cp = cp_of(&e, 5);
    let sigs: Vec<_> = cs.iter_mut().map(|c| c.cosign(&cp, &e).unwrap()).collect();
    let full = CosignedCheckpoint { cp: cp.clone(), sigs: sigs.clone() };
    assert!(accept_checkpoint(&pol, &full, None).is_ok());
    let two = CosignedCheckpoint { cp: cp.clone(), sigs: sigs[..2].to_vec() };
    assert!(accept_checkpoint(&pol, &two, None).is_err());
    let dup = CosignedCheckpoint { cp: cp.clone(), sigs: vec![sigs[0].clone(), sigs[0].clone(), sigs[0].clone()] };
    assert!(accept_checkpoint(&pol, &dup, None).is_err());
    // a verifier with a fresh external anchor rejects an older checkpoint
    let mut newer = e.clone();
    newer.push(b"x-2".to_vec());
    let cp2 = cp_of(&newer, 6);
    let last = Some(cp2);
    assert_eq!(accept_checkpoint(&pol, &full, last.as_ref()).unwrap_err(), Reject::RollbackDetected);
    // unsound policy refused even with enough signatures
    let weak = CosignerPolicy { cosigners: pol.cosigners.clone(), k: 2, f: 1 };
    assert!(matches!(accept_checkpoint(&weak, &full, None), Err(Reject::UnsoundPolicy(_))));
}

#[test]
fn promise_is_not_inclusion_and_omission_is_detected_only_after_deadline() {
    let op = kp("operator");
    let mut cs: Vec<Cosigner> = (0..3).map(|i| Cosigner::new(kp(&format!("c{i}")))).collect();
    let pol = CosignerPolicy { cosigners: cs.iter().map(|c| c.public()).collect(), k: 3, f: 2 };
    let promised = b"entry-I-care-about".to_vec();
    let p = Promise::issue(&op, &promised, 10);
    let e = log_entries(2, "y"); // operator omits the promised entry
    let mk = |e: &Vec<Vec<u8>>, t, cs: &mut Vec<Cosigner>| {
        let cp = cp_of(e, t);
        let sigs = cs.iter_mut().map(|c| c.cosign(&cp, e).unwrap()).collect();
        CosignedCheckpoint { cp, sigs }
    };
    let before = mk(&e, 9, &mut cs);
    assert_eq!(check_promise(&p, &before, &e).unwrap(), Inclusion::Undetermined);
    let mut e2 = e.clone();
    e2.push(b"y-2".to_vec());
    let after = mk(&e2, 11, &mut cs);
    accept_checkpoint(&pol, &after, None).unwrap();
    assert_eq!(check_promise(&p, &after, &e2).unwrap(), Inclusion::Omitted);
    let mut e3 = e2.clone();
    e3.push(promised);
    let incl = mk(&e3, 12, &mut cs);
    assert_eq!(check_promise(&p, &incl, &e3).unwrap(), Inclusion::Included);
    // entries that do not match the checkpoint are refused, not judged
    assert!(check_promise(&p, &incl, &e2).is_err());
}

// ---------- recovery ----------
fn rpol(authority: &Keypair, cust: &[Keypair], m: usize, delay: u64) -> RecoveryPolicy {
    RecoveryPolicy { custodians: cust.iter().map(|k| k.public()).collect(), m, delay, notify_bound: 10, react_bound: 20, channels: 2, authority: authority.public() }
}

#[test]
fn recovery_policy_validation() {
    let auth = kp("auth");
    let cust: Vec<_> = (0..5).map(|i| kp(&format!("cust{i}"))).collect();
    assert!(rpol(&auth, &cust, 3, 30).validate().is_err()); // delay == notify+react
    assert!(rpol(&auth, &cust, 3, 31).validate().is_ok());
    let mut p = rpol(&auth, &cust, 3, 100);
    p.channels = 1;
    assert!(p.validate().is_err());
}

#[test]
fn recovery_veto_within_delay_saves_authority() {
    let auth = kp("auth");
    let cust: Vec<_> = (0..5).map(|i| kp(&format!("cust{i}"))).collect();
    let new_root = kp("attacker-root").public();
    let sigs: Vec<_> = cust[..3].iter().map(|k| custodian_sign(k, &new_root, 100)).collect();
    let mut c = Ceremony::propose(rpol(&auth, &cust, 3, 50), new_root.clone(), 100, &sigs).unwrap();
    assert_eq!(c.execute(120).unwrap_err(), Reject::RecoveryNotReady);
    c.veto(130, &authority_veto(&auth, &new_root, 100)).unwrap();
    assert_eq!(c.execute(200).unwrap_err(), Reject::RecoveryVetoed);
}

#[test]
fn recovery_limit_capture_when_threshold_corrupt_and_authority_lost() {
    // DOCUMENTED LIMIT: >= M corrupt custodians and no veto => the new root takes over.
    let auth = kp("auth");
    let cust: Vec<_> = (0..5).map(|i| kp(&format!("cust{i}"))).collect();
    let new_root = kp("attacker-root").public();
    let sigs: Vec<_> = cust[..3].iter().map(|k| custodian_sign(k, &new_root, 100)).collect();
    let c = Ceremony::propose(rpol(&auth, &cust, 3, 50), new_root.clone(), 100, &sigs).unwrap();
    assert_eq!(c.execute(150).unwrap(), new_root); // capture succeeds; no delay prevents it
    // below threshold it does not even start
    let two: Vec<_> = cust[..2].iter().map(|k| custodian_sign(k, &new_root, 100)).collect();
    assert_eq!(Ceremony::propose(rpol(&auth, &cust, 3, 50), new_root, 100, &two).err().unwrap(), Reject::RecoveryInsufficientCustodians);
}

#[test]
fn late_veto_is_refused() {
    let auth = kp("auth");
    let cust: Vec<_> = (0..3).map(|i| kp(&format!("cust{i}"))).collect();
    let nr = kp("nr").public();
    let sigs: Vec<_> = cust.iter().map(|k| custodian_sign(k, &nr, 100)).collect();
    let mut c = Ceremony::propose(rpol(&auth, &cust, 3, 50), nr.clone(), 100, &sigs).unwrap();
    assert!(c.veto(150, &authority_veto(&auth, &nr, 100)).is_err());
    assert!(c.execute(150).is_ok());
}

#[test]
fn root_replacement_invalidates_old_delegations() {
    let (w, a, b, c1, c2) = basic();
    let new_root = kp("new-root");
    let mut cfg = w.res.config().clone();
    cfg.trust_root = new_root.public();
    let res2 = kryptn_core::resource::Resource::new(cfg);
    let i = intent("pay", "acct/7/x", 1, 1);
    let r = res2.authorize(&make_request(&b, i.clone(), vec![approve(&w.w[0], &i), approve(&w.w[1], &i)]), &[c1, c2], 50, &anc(&w, &a, &b, 40));
    assert_eq!(r.unwrap_err(), Reject::UntrustedRoot);
}

// ---------- tests added after the first mutation run (surviving mutants) ----------
#[test]
fn future_dated_anchor_rejected() {
    let (w, a, b, c1, c2) = basic();
    let i = intent("pay", "acct/7/x", 1, 1);
    let ap = vec![approve(&w.w[0], &i), approve(&w.w[1], &i)];
    // anchor claims time 90 but the verifier's clock says 50
    let r = w.res.authorize(&make_request(&b, i, ap), &[c1, c2], 50, &anc(&w, &a, &b, 90));
    assert_eq!(r.unwrap_err(), Reject::StaleAnchor);
}

#[test]
fn request_must_be_signed_by_the_leaf_subject() {
    let (w, a, b, c1, c2) = basic();
    let i = intent("pay", "acct/7/x", 1, 1);
    let ap = vec![approve(&w.w[0], &i), approve(&w.w[1], &i)];
    let r = w.res.authorize(&make_request(&kp("thief"), i, ap), &[c1, c2], 50, &anc(&w, &a, &b, 40));
    assert_eq!(r.unwrap_err(), Reject::BadSignature("request"));
}

#[test]
fn resource_rejects_well_signed_but_non_attenuated_chain() {
    let (w, a, b, c1, _c2) = basic();
    // validly signed by alice, but widens budget beyond the parent: only the resource can stop it
    let wide = issue_unchecked(&a, Some(&c1), spec(&b.public(), &["pay"], "acct/7/", 5_000, 500, 7));
    let i = intent("pay", "acct/7/x", 1, 1);
    let ap = vec![approve(&w.w[0], &i), approve(&w.w[1], &i)];
    let r = w.res.authorize(&make_request(&b, i, ap), &[c1, wide], 50, &anc(&w, &a, &b, 40));
    assert_eq!(r.unwrap_err(), Reject::NotAttenuated("budget"));
}

#[test]
fn resource_rejects_executor_with_authority_op_even_if_validly_signed() {
    let (w, a, _b, _c1, _c2) = basic();
    let c1 = issue(&w.root, None, spec(&a.public(), &["pay", "delegate"], "acct/", 100, 1_000, 11)).unwrap();
    let ex = kp("exec");
    let mut s = spec(&ex.public(), &["delegate"], "acct/", 5, 500, 8);
    s.executor = true;
    let bad = issue_unchecked(&a, Some(&c1), s);
    let i = intent("delegate", "acct/1", 1, 1);
    let an = anchor(&w, 1, 40, vec![], &[&a.public(), &ex.public()]);
    let r = w.res.authorize(&make_request(&ex, i, vec![]), &[c1, bad], 50, &an);
    assert_eq!(r.unwrap_err(), Reject::AuthorityOpForbiddenToExecutor);
}

#[test]
fn depth_limit_enforced() {
    let w = world(100, 2);
    let keys: Vec<Keypair> = (0..6).map(|i| kp(&format!("d{i}"))).collect();
    let mut chain = vec![issue(&w.root, None, spec(&keys[0].public(), &["pay"], "acct/", 100, 900, 1)).unwrap()];
    for i in 1..5 {
        let c = issue(&keys[i - 1], chain.last(), spec(&keys[i].public(), &["pay"], "acct/", 100, 900, 1 + i as u64)).unwrap();
        chain.push(c);
    }
    assert_eq!(chain.len(), 5); // max_depth is 4
    let actors: Vec<_> = keys.iter().map(|k| k.public()).collect();
    let refs: Vec<_> = actors.iter().collect();
    let an = anchor(&w, 1, 40, vec![], &refs);
    let i = intent("pay", "acct/1", 1, 1);
    let ap = vec![approve(&w.w[0], &i), approve(&w.w[1], &i)];
    let r = w.res.authorize(&make_request(&keys[4], i, ap), &chain, 50, &an);
    assert_eq!(r.unwrap_err(), Reject::DepthExceeded);
}

#[test]
fn approval_for_one_audience_is_useless_at_another() {
    let (w, a, b, c1, c2) = basic();
    let mut cfg = w.res.config().clone();
    cfg.audience = "resource-B".into();
    let other = kryptn_core::resource::Resource::new(cfg);
    let for_a = intent("pay", "acct/7/x", 1, 1);
    let ap = vec![approve(&w.w[0], &for_a), approve(&w.w[1], &for_a)];
    // attacker rewrites the audience to B but keeps A's approvals
    let as_b = Intent { audience: "resource-B".into(), ..for_a };
    let r = other.authorize(&make_request(&b, as_b, ap), &[c1, c2], 50, &anc(&w, &a, &b, 40));
    assert_eq!(r.unwrap_err(), Reject::ApprovalQuorumNotMet);
}
