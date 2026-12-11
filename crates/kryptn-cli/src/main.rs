//! kryptn-cli: synthetic sandbox demonstration of the developer-preview verifier.
//! EXPERIMENTAL, NO SECURITY CLAIM. All keys are deterministic synthetic test keys.
mod preview;
use kryptn_core::crypto::Keypair;
use kryptn_core::error::Reject;
use kryptn_core::log::*;
use kryptn_core::model::*;
use kryptn_core::recovery::*;
use kryptn_core::resource::*;

fn kp(l: &str) -> Keypair {
    Keypair::from_synthetic_seed(l)
}
fn show<T: std::fmt::Debug>(label: &str, r: Result<T, Reject>) {
    match r {
        Ok(_) => println!("  ACCEPT  {label}"),
        Err(e) => println!("  REFUSE  {label}  -> {e}"),
    }
}

fn main() {
    let cmd = std::env::args().nth(1).unwrap_or_else(|| "demo".into());
    match cmd.as_str() {
        "demo" => {}
        "sdk-demo" => return sdk_demo(),
        "fenced-demo" => return preview::fenced(),
        "reconcile-demo" => return preview::reconcile(),
        "recovery-durable-demo" => return preview::durable_recovery(),
        "root-install-demo" => return preview::root_install(),
        "policy-rollover-demo" => return preview::policy_rollover(),
        "checkpoint-demo" => return preview::checkpoint(),
        "journal" if std::env::args().nth(2).as_deref()==Some("inspect") => {
            let Some(path)=std::env::args_os().nth(3) else { eprintln!("usage: kryptn-cli journal inspect PATH"); std::process::exit(2); };
            let (journal,records)=match kryptn_core::durable::Journal::open(std::path::Path::new(&path),false) {
                Ok(value)=>value, Err(reason)=>{eprintln!("journal inspection refused: {reason}"); std::process::exit(1);}
            };
            println!("EXPERIMENTAL framing inspection only; no signature/anchor/semantic verification");
            println!("records={} bytes={} capacity={}",records.len(),journal.usage().unwrap(),journal.capacity());
            return;
        },
        "recover" if std::env::args().nth(2).as_deref() == Some("--dry-run") => return preview::recovery(),
        "genesis" if std::env::args().nth(2).as_deref() == Some("--dry-run") => return preview::genesis(),
        "release" if std::env::args().nth(2).as_deref() == Some("verify-demo") => return preview::release_demo(),
        "sandbox" if std::env::args().nth(2).as_deref() == Some("run") => return preview::sandbox(),
        "conformance" if std::env::args().nth(2).as_deref() == Some("run") => {
            let root=std::env::current_dir().expect("source checkout directory");
            assert!(root.join("crates/kryptn-core/Cargo.toml").is_file(), "run conformance from the Core checkout root");
            let status=std::process::Command::new("cargo").current_dir(root)
                .args(["test","--offline","--locked","-p","kryptn-core","--test","conformance","--test","generation","--test","reconciliation","--test","durable_recovery","--test","generations","--test","root_migration","--","--nocapture"]).status().expect("cargo needed in source checkout");
            std::process::exit(status.code().unwrap_or(1));
        },
        _ => {
            eprintln!("usage: kryptn-cli [demo|sdk-demo|fenced-demo|reconcile-demo|recovery-durable-demo|root-install-demo|policy-rollover-demo|checkpoint-demo|journal inspect PATH|genesis --dry-run|recover --dry-run|release verify-demo|sandbox run|conformance run]   (synthetic sandbox walk-throughs; no network, no real keys)");
            std::process::exit(2);
        }
    }
    println!("KRYPTN developer preview demo (synthetic, non-production, no security claim)");
    let (root, anchor_key, alice, bot) = (kp("root"), kp("anchor"), kp("alice"), kp("bot"));
    let ws = [kp("w0"), kp("w1"), kp("w2")];
    let cfg = ResourceConfig {
        audience: "ledger-sandbox".into(),
        policy_version: 1,
        trust_root: root.public(),
        anchor_key: anchor_key.public(),
        max_depth: 4,
        max_anchor_staleness: 100,
        approval_required_ops: vec!["pay".into()],
        witnesses: vec![
            WitnessReg { witness: ws[0].public(), domain: "dom-a".into() },
            WitnessReg { witness: ws[1].public(), domain: "dom-b".into() },
            WitnessReg { witness: ws[2].public(), domain: "dom-a".into() },
        ],
        quorum_domains: 2,
    };
    let res = Resource::new(cfg);
    let sp = |s: &Keypair, ops: &[&str], pre: &str, b, na, ser| CapSpec { subject: s.public(), ops: ops.iter().map(|x| x.to_string()).collect(), resource_prefix: pre.into(), budget: b, not_after: na, generation: 0, executor: false, serial: ser };
    let c1 = issue(&root, None, sp(&alice, &["pay"], "acct/", 100, 1000, 1)).unwrap();
    let c2 = issue(&alice, Some(&c1), sp(&bot, &["pay"], "acct/7/", 25, 500, 2)).unwrap();
    println!("1. attenuated delegation root -> alice(100) -> bot(25, acct/7/ only)");
    show("widening the delegation (bot budget 500)", issue(&alice, Some(&c1), sp(&bot, &["pay"], "acct/7/", 500, 500, 3)));
    let anchor = Anchor::sign(&anchor_key, 1, 40, vec![], vec![(alice.public(), 0), (bot.public(), 0)]);
    let it = |n, amt| Intent { audience: "ledger-sandbox".into(), op: "pay".into(), resource: "acct/7/inv".into(), policy_version: 1, amount: amt, nonce: n };
    let chain = [c1.clone(), c2.clone()];
    println!("2. intent-bound approvals (K=2 distinct registry domains)");
    let i = it(1, 10);
    show("two approvals from the SAME domain", res.authorize(&make_request(&bot, i.clone(), vec![approve(&ws[0], &i), approve(&ws[2], &i)]), &chain, 50, &anchor));
    show("approvals from two domains", res.authorize(&make_request(&bot, i.clone(), vec![approve(&ws[0], &i), approve(&ws[1], &i)]), &chain, 50, &anchor));
    show("replay of the same intent", res.authorize(&make_request(&bot, i.clone(), vec![approve(&ws[0], &i), approve(&ws[1], &i)]), &chain, 50, &anchor));
    let i2 = it(2, 10);
    show("approved intent, amount tampered after approval", res.authorize(&make_request(&bot, it(2, 15), vec![approve(&ws[0], &i2), approve(&ws[1], &i2)]), &chain, 50, &anchor));
    println!("3. resource-side budget (bot has 25, 10 used)");
    let i3 = it(3, 10);
    show("second spend of 10", res.authorize(&make_request(&bot, i3.clone(), vec![approve(&ws[0], &i3), approve(&ws[1], &i3)]), &chain, 50, &anchor));
    let i4 = it(4, 10);
    show("third spend of 10 (exceeds 25)", res.authorize(&make_request(&bot, i4.clone(), vec![approve(&ws[0], &i4), approve(&ws[1], &i4)]), &chain, 50, &anchor));
    println!("4. freshness and revocation");
    let i5 = it(5, 1);
    let ap5 = vec![approve(&ws[0], &i5), approve(&ws[1], &i5)];
    show("anchor older than SK", res.authorize(&make_request(&bot, i5.clone(), ap5.clone()), &chain, 300, &anchor));
    let revoked = Anchor::sign(&anchor_key, 2, 40, vec![c2.digest()], vec![(alice.public(), 0), (bot.public(), 0)]);
    show("bot's delegation revoked in a fresh anchor", res.authorize(&make_request(&bot, i5, ap5), &chain, 50, &revoked));
    let i6 = it(6, 1);
    let ap6 = vec![approve(&ws[0], &i6), approve(&ws[1], &i6)];
    show("older anchor omitting the revocation (rollback)", res.authorize(&make_request(&bot, i6, ap6), &chain, 50, &anchor));
    println!("5. log: cosigner policy, fork refusal, omission detection");
    let ks: Vec<_> = (0..3).map(|i| kp(&format!("c{i}")).public()).collect();
    show("policy K=2 of 3 tolerating f=1 corrupt", CosignerPolicy { cosigners: ks.clone(), k: 2, f: 1 }.validate());
    let mut cs: Vec<Cosigner> = (0..3).map(|i| Cosigner::new(kp(&format!("c{i}")))).collect();
    let pol = CosignerPolicy { cosigners: ks, k: 3, f: 2 };
    let e: Vec<Vec<u8>> = (0..3).map(|i| format!("evt-{i}").into_bytes()).collect();
    let cp = Checkpoint { size: 3, head: head_of(&e), time: 9 };
    let sigs: Vec<_> = cs.iter_mut().map(|c| c.cosign(&cp, &e).unwrap()).collect();
    show("checkpoint with 3 of 3 cosignatures", accept_checkpoint(&pol, &CosignedCheckpoint { cp: cp.clone(), sigs }, None));
    let fork: Vec<Vec<u8>> = (0..3).map(|i| format!("fork-{i}").into_bytes()).collect();
    show("operator asks a cosigner to sign a forked history", cs[0].cosign(&Checkpoint { size: 3, head: head_of(&fork), time: 10 }, &fork));
    let operator = kp("operator");
    let promise = Promise::issue(&operator, b"promised-entry", 10);
    let cp2 = Checkpoint { size: 3, head: head_of(&e), time: 11 };
    let sigs2: Vec<_> = cs.iter_mut().map(|c| c.cosign(&cp2, &e).unwrap()).collect();
    let acc = CosignedCheckpoint { cp: cp2, sigs: sigs2 };
    println!("  INFO    promised entry vs post-deadline checkpoint: {:?}", check_promise(&promise, &acc, &e));
    println!("6. recovery ceremony");
    let cust: Vec<_> = (0..5).map(|i| kp(&format!("cust{i}"))).collect();
    let pol = RecoveryPolicy { custodians: cust.iter().map(|k| k.public()).collect(), m: 3, delay: 50, notify_bound: 10, react_bound: 20, channels: 2, authority: alice.public() };
    let nr = kp("proposed-root").public();
    let sg: Vec<_> = cust[..3].iter().map(|k| custodian_sign(k, &nr, 100)).collect();
    let mut cer = Ceremony::propose(pol, nr.clone(), 100, &sg).unwrap();
    show("execute before delay elapsed", cer.execute(120));
    show("authority veto inside the window", cer.veto(130, &authority_veto(&alice, &nr, 100)));
    show("execute after veto", cer.execute(200));
    println!("done");
}

/// The same flow as the core demo, written against the ergonomic `kryptn-sdk` builders.
fn must_accept<T: std::fmt::Debug>(label: &str, r: Result<T, Reject>) {
    assert!(r.is_ok(), "expected ACCEPT: {label}");
    show(label, r);
}
fn must_refuse<T: std::fmt::Debug>(label: &str, r: Result<T, Reject>) {
    assert!(r.is_err(), "expected REFUSE: {label}");
    show(label, r);
}

fn sdk_demo() {
    use kryptn_sdk::{AnchorBuilder, CapabilityBuilder, Chain, Keypair as K, RequestBuilder, ResourceBuilder};
    println!("KRYPTN SDK demo (synthetic, non-production, no security claim)");
    let (root, anchor_key, alice, bot) = (K::from_synthetic_seed("root"), K::from_synthetic_seed("anchor"), K::from_synthetic_seed("alice"), K::from_synthetic_seed("bot"));
    let (w0, w1, w2) = (K::from_synthetic_seed("w0"), K::from_synthetic_seed("w1"), K::from_synthetic_seed("w2"));
    let verifier = ResourceBuilder::new("ledger-sdk", &root.public(), &anchor_key.public())
        .require_approval_for(&["pay"])
        .witness(&w0.public(), "dom-a")
        .witness(&w1.public(), "dom-b")
        .witness(&w2.public(), "dom-a")
        .quorum_domains(2)
        .build();
    let c1 = CapabilityBuilder::for_subject(&alice.public()).ops(&["pay"]).prefix("acct/").budget(100).expires_at(1000).issue_root(&root).unwrap();
    let c2 = CapabilityBuilder::for_subject(&bot.public()).ops(&["pay"]).prefix("acct/7/").budget(25).expires_at(500).attenuate(&alice, &c1).unwrap();
    println!("1. issued root -> alice(100) -> bot(25, acct/7/)");
    must_refuse("widening via the builder (budget 500)", CapabilityBuilder::for_subject(&bot.public()).ops(&["pay"]).prefix("acct/7/").budget(500).expires_at(500).attenuate(&alice, &c1));
    let chain = Chain::new(c1).then(c2.clone());
    let anchor = AnchorBuilder::new(&anchor_key, 1, 40).actor(&alice.public(), 0).actor(&bot.public(), 0).sign();
    println!("2. requests");
    let ok = RequestBuilder::to("ledger-sdk").op("pay").resource("acct/7/inv").amount(10).nonce(1).approved_by(&w0).approved_by(&w1).sign(&bot);
    must_accept("approved by two domains", verifier.authorize(&ok, &chain, 50, &anchor));
    must_refuse("replay of the same request", verifier.authorize(&ok, &chain, 51, &anchor));
    let same_dom = RequestBuilder::to("ledger-sdk").op("pay").resource("acct/7/inv").amount(1).nonce(2).approved_by(&w0).approved_by(&w2).sign(&bot);
    must_refuse("approvals from one registry domain", verifier.authorize(&same_dom, &chain, 50, &anchor));
    let big = RequestBuilder::to("ledger-sdk").op("pay").resource("acct/7/inv").amount(20).nonce(3).approved_by(&w0).approved_by(&w1).sign(&bot);
    must_refuse("amount exceeding the remaining budget", verifier.authorize(&big, &chain, 50, &anchor));
    assert_eq!(verifier.spent(&c2), 10, "spend must equal the single accepted request");
    println!("  INFO    spent on bot's capability: {}", verifier.spent(&c2));
    println!("done");
}
