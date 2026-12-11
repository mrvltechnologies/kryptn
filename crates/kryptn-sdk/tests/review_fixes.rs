//! Regressions for defects found in the pre-release engineering review (synthetic keys only).
use kryptn_sdk::*;

struct Fx {
    root: Keypair,
    anchor_key: Keypair,
    alice: Keypair,
    w0: Keypair,
    w1: Keypair,
}

fn fx() -> Fx {
    Fx {
        root: Keypair::from_synthetic_seed("rf-root"),
        anchor_key: Keypair::from_synthetic_seed("rf-anchor"),
        alice: Keypair::from_synthetic_seed("rf-alice"),
        w0: Keypair::from_synthetic_seed("rf-w0"),
        w1: Keypair::from_synthetic_seed("rf-w1"),
    }
}

fn cap(f: &Fx, prefix: &str) -> Capability {
    CapabilityBuilder::for_subject(&f.alice.public()).ops(&["pay"]).prefix(prefix).budget(100).expires_at(1000).issue_root(&f.root).unwrap()
}

fn anchor(f: &Fx) -> Anchor {
    AnchorBuilder::new(&f.anchor_key, 1, 40).actor(&f.alice.public(), 0).sign()
}

#[test]
fn zero_quorum_fails_closed_instead_of_authorising_without_approvals() {
    let f = fx();
    let v = ResourceBuilder::new("rf", &f.root.public(), &f.anchor_key.public())
        .require_approval_for(&["pay"]).witness(&f.w0.public(), "d0").quorum_domains(0).build();
    let req = RequestBuilder::to("rf").op("pay").resource("acct/1").amount(1).nonce(1).sign(&f.alice);
    let r = v.authorize(&req, &Chain::new(cap(&f, "acct/")), 50, &anchor(&f));
    assert!(matches!(r, Err(Reject::UnsoundPolicy(_))), "{r:?}");
    assert_eq!(v.spent(&cap(&f, "acct/")), 0);
}

#[test]
fn quorum_above_available_domains_is_never_met() {
    let f = fx();
    let v = ResourceBuilder::new("rf", &f.root.public(), &f.anchor_key.public())
        .require_approval_for(&["pay"]).witness(&f.w0.public(), "d0").quorum_domains(2).build();
    let req = RequestBuilder::to("rf").op("pay").resource("acct/1").amount(1).nonce(1).approved_by(&f.w0).sign(&f.alice);
    assert_eq!(v.authorize(&req, &Chain::new(cap(&f, "acct/")), 50, &anchor(&f)).err(), Some(Reject::ApprovalQuorumNotMet));
}

#[test]
fn invalid_approval_cannot_shadow_a_valid_one_from_the_same_witness() {
    let f = fx();
    let v = ResourceBuilder::new("rf", &f.root.public(), &f.anchor_key.public())
        .require_approval_for(&["pay"]).witness(&f.w0.public(), "d0").witness(&f.w1.public(), "d1").quorum_domains(2).build();
    let mut req = RequestBuilder::to("rf").op("pay").resource("acct/1").amount(1).nonce(1).approved_by(&f.w0).approved_by(&f.w1).sign(&f.alice);
    // A relay prepends a forged approval naming w0 (valid structure, wrong signature).
    let mut forged = req.approvals[0].clone();
    let last = forged.sig.len() - 1;
    forged.sig[last] ^= 1;
    req.approvals.insert(0, forged);
    assert!(v.authorize(&req, &Chain::new(cap(&f, "acct/")), 50, &anchor(&f)).is_ok());
}

#[test]
fn resource_scope_matches_whole_segments_only() {
    let f = fx();
    let v = ResourceBuilder::new("rf", &f.root.public(), &f.anchor_key.public()).build();
    let chain = Chain::new(cap(&f, "acct/7"));
    let a = anchor(&f);
    let mut n = 0;
    let mut try_res = |res: &str| {
        n += 1;
        let req = RequestBuilder::to("rf").op("pay").resource(res).amount(1).nonce(n).sign(&f.alice);
        v.authorize(&req, &chain, 50, &a)
    };
    assert!(try_res("acct/7").is_ok());
    assert!(try_res("acct/7/x").is_ok());
    assert_eq!(try_res("acct/70/x").err(), Some(Reject::OutOfScope));
    assert_eq!(try_res("acct/7/../8").err(), Some(Reject::OutOfScope));
    assert_eq!(try_res("acct/7/./x").err(), Some(Reject::OutOfScope));
}

#[test]
fn attenuation_cannot_escape_a_prefix_by_extending_its_last_segment() {
    let f = fx();
    let bot = Keypair::from_synthetic_seed("rf-bot");
    let parent = cap(&f, "acct/7");
    let child = CapabilityBuilder::for_subject(&bot.public()).ops(&["pay"]).prefix("acct/70").budget(1).expires_at(1000).attenuate(&f.alice, &parent);
    assert!(matches!(child, Err(Reject::NotAttenuated("resource"))), "{child:?}");
    let ok = CapabilityBuilder::for_subject(&bot.public()).ops(&["pay"]).prefix("acct/7/x/").budget(1).expires_at(1000).attenuate(&f.alice, &parent);
    assert!(ok.is_ok());
}

#[test]
fn fenced_verifier_can_push_a_revocation_epoch_without_a_request() {
    // Review finding: fenced SDK users previously could not apply a newer anchor, so a
    // revoked holder could keep presenting the older still-fresh anchor until it aged out.
    let f = fx();
    let dir = std::env::temp_dir().join(format!("kryptn-sdk-observe-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut v = ResourceBuilder::new("rf", &f.root.public(), &f.anchor_key.public()).create_fenced(&dir, "authority-a").unwrap();
    let c = cap(&f, "acct/");
    let req = |n| RequestBuilder::to("rf").op("pay").resource("acct/1").amount(1).nonce(n).sign(&f.alice);
    v.authorize(&req(1), &Chain::new(c.clone()), 50, &anchor(&f)).unwrap();
    let revocation = AnchorBuilder::new(&f.anchor_key, 2, 45).revoke(&c).actor(&f.alice.public(), 0).sign();
    v.observe_anchor(&revocation).unwrap();
    assert_eq!(v.last_epoch(), 2);
    assert_eq!(v.authorize(&req(2), &Chain::new(c.clone()), 50, &anchor(&f)).err(), Some(Reject::AnchorRollback));
    assert_eq!(v.authorize(&req(3), &Chain::new(c.clone()), 50, &revocation).err(), Some(Reject::Revoked));
    assert_eq!(v.observe_anchor(&anchor(&f)).err(), Some(Reject::AnchorRollback));
    assert_eq!(v.spent(&c), 1);
    drop(v);
    std::fs::remove_dir_all(&dir).unwrap();
}
