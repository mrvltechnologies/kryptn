mod common;
use common::*;
use kryptn_core::{Reject, log::*, model::*, resource::verify_chain};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
static NEXT: AtomicU64 = AtomicU64::new(0);
fn path() -> PathBuf {
    std::env::temp_dir().join(format!("kryptn-c3-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::SeqCst)))
}
#[test]
fn every_executor_link_refuses_each_authority_op_but_customer_admin_is_preserved() {
    for op in AUTHORITY_OPS {
        let w = world(100, 1);
        let (admin, ex, leaf) = (kp("admin"), kp("ex"), kp("leaf"));
        let a = issue(&w.root, None, spec(&admin.public(), &[op, "read"], "acct/", 100, 500, 1)).unwrap();
        let an = anchor(&w, 1, 40, vec![], &[&admin.public(), &ex.public(), &leaf.public()]);
        assert!(w.res.authorize(&make_request(&admin, intent(op, "acct/1", 1, 1), vec![]), &[a.clone()], 50, &an).is_ok());
        for root_link in [true, false] {
            let mut s = spec(&ex.public(), &[op, "read"], "acct/", 50, 400, 2); s.executor = true;
            let bad = if root_link { issue_unchecked(&w.root, None, s) } else { issue_unchecked(&admin, Some(&a), s) };
            let mut s = spec(&leaf.public(), &["read"], "acct/", 10, 300, 3); s.executor = true;
            let clean = issue_unchecked(&ex, Some(&bad), s);
            let mut chain = if root_link { vec![] } else { vec![a.clone()] };
            chain.extend([bad, clean]);
            assert_eq!(verify_chain(w.res.config(), &chain, 50, &an).unwrap_err(), Reject::AuthorityOpForbiddenToExecutor);
        }
        let mut s = spec(&ex.public(), &["read"], "acct/", 50, 400, 4); s.executor = true;
        let clean = issue(&admin, Some(&a), s).unwrap();
        assert!(verify_chain(w.res.config(), &[a, clean], 50, &an).is_ok());
    }
}
#[test]
fn duplicate_witness_counted_once_and_invalid_approval_cannot_shadow_valid() {
    let w = world(100, 2); let actor = kp("actor");
    let cap = issue(&w.root, None, spec(&actor.public(), &["pay"], "acct/", 10, 500, 1)).unwrap();
    let an = anchor(&w, 1, 40, vec![], &[&actor.public()]);
    let i = intent("pay", "acct/1", 1, 1);
    // Pre-release review change: a witness is counted only once its approval VERIFIES, so an invalid
    // approval naming a witness (insertable by any relay) cannot shadow that witness's valid approval.
    // The guard that matters is unchanged: each witness counts at most once.
    let dup_only = make_request(&actor, i.clone(), vec![approve(&w.w[0], &i), approve(&w.w[0], &i)]);
    assert_eq!(w.res.authorize(&dup_only, &[cap.clone()], 50, &an).unwrap_err(), Reject::ApprovalQuorumNotMet);
    let mut bad = approve(&w.w[0], &i); bad.sig[0] ^= 1;
    let bad_only = make_request(&actor, i.clone(), vec![bad.clone(), approve(&w.w[1], &i)]);
    assert_eq!(w.res.authorize(&bad_only, &[cap.clone()], 50, &an).unwrap_err(), Reject::ApprovalQuorumNotMet);
    assert_eq!(w.res.spent(&cap.digest()), 0);
    let req = make_request(&actor, i.clone(), vec![bad, approve(&w.w[0], &i), approve(&w.w[1], &i)]);
    assert!(w.res.authorize(&req, &[cap], 50, &an).is_ok());
}
#[test]
fn persistent_cosigner_restart_fork_rollback_and_exclusive_owner() {
    let p = path(); let entries = vec![b"a".to_vec(), b"b".to_vec()];
    let cp = Checkpoint { size: 2, head: head_of(&entries), time: 2 };
    let mut c = Cosigner::create_persistent(kp("cs"), &p).unwrap();
    assert!(Cosigner::create_persistent(kp("cs"), &p).is_err());
    assert!(Cosigner::open_persistent(kp("cs"), &p, None).is_err());
    c.cosign(&cp, &entries).unwrap(); drop(c);
    let mut c = Cosigner::open_persistent(kp("cs"), &p, Some(&cp)).unwrap();
    let small = &entries[..1];
    assert_eq!(c.cosign(&Checkpoint { size: 1, head: head_of(small), time: 3 }, small).unwrap_err(), Reject::RollbackDetected);
    let fork = vec![b"x".to_vec(), b"y".to_vec()];
    assert_eq!(c.cosign(&Checkpoint { size: 2, head: head_of(&fork), time: 3 }, &fork).unwrap_err(), Reject::NotAnExtension);
    c.cosign(&cp, &entries).unwrap(); drop(c);
    assert!(Cosigner::open_persistent(kp("wrong-key"), &p, None).is_err());
    std::fs::remove_file(p).unwrap();
}
#[test]
fn persistent_cosigner_whole_file_rollback_needs_external_anchor_and_torn_write_fails_closed() {
    let p = path(); let c = Cosigner::create_persistent(kp("cs"), &p).unwrap(); drop(c);
    let old = std::fs::read(&p).unwrap();
    let entries = vec![b"a".to_vec()]; let cp = Checkpoint { size: 1, head: head_of(&entries), time: 1 };
    let mut c = Cosigner::open_persistent(kp("cs"), &p, None).unwrap(); c.cosign(&cp, &entries).unwrap(); drop(c);
    let good = std::fs::read(&p).unwrap();
    std::fs::write(&p, &old).unwrap();
    assert!(matches!(Cosigner::open_persistent(kp("cs"), &p, Some(&cp)), Err(Reject::RollbackDetected)));
    // Every nonempty torn suffix of the last record must refuse rather than reset to genesis.
    for end in old.len()+1..good.len() {
        std::fs::write(&p, &good[..end]).unwrap();
        assert!(Cosigner::open_persistent(kp("cs"), &p, None).is_err());
    }
    std::fs::write(&p, []).unwrap(); assert!(Cosigner::open_persistent(kp("cs"), &p, None).is_err());
    std::fs::remove_file(&p).unwrap(); assert!(Cosigner::open_persistent(kp("cs"), &p, None).is_err());
}
#[test]
fn issuer_attenuation_api_also_refuses_executor_authority() {
    let root = kp("r"); let a = kp("a"); let ex = kp("e");
    let p = issue(&root, None, spec(&a.public(), &["read", "delegate"], "acct/", 100, 500, 1)).unwrap();
    let mut s = spec(&ex.public(), &["read", "delegate"], "acct/", 50, 400, 2); s.executor = true;
    let c = issue_unchecked(&a, Some(&p), s);
    assert_eq!(check_attenuation(&p, &c), Err(Reject::AuthorityOpForbiddenToExecutor));
}
#[test]
fn durable_resource_restart_preserves_replay_budget_epoch_and_config_binding() {
    use kryptn_core::resource::Resource;
    let w = world(100, 1); let p = path(); let actor = kp("actor");
    let cfg = w.res.config().clone();
    let cap = issue(&w.root, None, spec(&actor.public(), &["read"], "acct/", 10, 500, 1)).unwrap();
    let a1 = anchor(&w, 1, 40, vec![], &[&actor.public()]);
    let req = make_request(&actor, intent("read", "acct/1", 7, 1), vec![]);
    let res = Resource::create_persistent(cfg.clone(), &p).unwrap();
    let old = std::fs::read(&p).unwrap();
    res.authorize(&req, &[cap.clone()], 50, &a1).unwrap();
    let digest = res.state_digest(); drop(res);
    let res = Resource::open_persistent(cfg.clone(), &p, digest).unwrap();
    assert_eq!(res.authorize(&req, &[cap.clone()], 50, &a1), Err(Reject::Replay));
    let big = make_request(&actor, intent("read", "acct/1", 4, 2), vec![]);
    assert_eq!(res.authorize(&big, &[cap.clone()], 50, &a1), Err(Reject::BudgetExceeded));
    let revoked = anchor(&w, 2, 40, vec![cap.digest()], &[&actor.public()]);
    assert_eq!(res.authorize(&big, &[cap.clone()], 50, &revoked), Err(Reject::Revoked));
    let digest = res.state_digest(); drop(res);
    let res = Resource::open_persistent(cfg.clone(), &p, digest).unwrap();
    assert_eq!(res.authorize(&big, &[cap.clone()], 50, &a1), Err(Reject::AnchorRollback));
    assert_eq!(res.spent(&cap.digest()), 7); drop(res);
    let mut wrong = cfg.clone(); wrong.policy_version += 1;
    assert!(Resource::open_persistent(wrong, &p, digest).is_err());
    let full = std::fs::read(&p).unwrap();
    std::fs::write(&p, &full[..full.len()-1]).unwrap();
    assert!(Resource::open_persistent(cfg.clone(), &p, digest).is_err());
    std::fs::write(&p, old).unwrap();
    assert!(matches!(Resource::open_persistent(cfg, &p, digest), Err(Reject::AnchorRollback)));
    std::fs::remove_file(p).unwrap();
}
#[test]
fn update_gate_binds_all_roles_source_binary_version_and_independent_rebuilders() {
    use kryptn_core::{release::*, crypto::sha256};
    let vendor=kp("v"); let customer=kp("c"); let reviewer=kp("review"); let a=kp("rb-a"); let b=kp("rb-b");
    let mut policy = UpdatePolicy { vendor:vendor.public(),customer:customer.public(),reviewer:reviewer.public(),rebuilders:vec![(a.public(),"a".into()),(b.public(),"b".into())], required_domains:2,current_version:1 };
    let mut r = Release { version:2,source:sha256(b"source"),binary:sha256(b"binary") };
    let mut e = UpdateEvidence { vendor:r.sign("vendor",&vendor).1,customer:r.sign("customer",&customer).1,reviewer:r.sign("reviewer",&reviewer).1,rebuilders:vec![r.sign("rebuilder",&a),r.sign("rebuilder",&b)] };
    assert!(verify_release(&policy,&r,b"binary",&e).is_ok());
    assert!(verify_release(&policy,&r,b"tampered",&e).is_err());
    for role in ["vendor","customer","reviewer"] {
        let signature = match role { "vendor"=> &mut e.vendor, "customer"=> &mut e.customer, _=> &mut e.reviewer }; signature[0]^=1;
        assert!(verify_release(&policy,&r,b"binary",&e).is_err());
        let signature = match role { "vendor"=> &mut e.vendor, "customer"=> &mut e.customer, _=> &mut e.reviewer }; signature[0]^=1;
    }
    e.rebuilders[1]=r.sign("rebuilder",&a); assert!(verify_release(&policy,&r,b"binary",&e).is_err()); e.rebuilders[1]=r.sign("rebuilder",&b);
    r.source=sha256(b"other source"); assert!(verify_release(&policy,&r,b"binary",&e).is_err()); r.source=sha256(b"source");
    r.version=1; assert_eq!(verify_release(&policy,&r,b"binary",&e),Err(Reject::RollbackDetected)); r.version=2;
    policy.rebuilders[1].1="a".into(); assert!(verify_release(&policy,&r,b"binary",&e).is_err());
}
