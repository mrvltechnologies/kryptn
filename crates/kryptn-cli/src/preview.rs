//! Synthetic preview tooling. Every displayed result is checked; failures exit nonzero.
use kryptn_core::{crypto::{sha256, Keypair}, enc::{Enc, Encoder}, log::CosignerPolicy, model::*, release::*, resource::*, Reject};
fn key(s: &str) -> Keypair { Keypair::from_synthetic_seed(s) }
fn expect<T: std::fmt::Debug>(label: &str, result: Result<T, Reject>, wanted: Result<(), Reject>) {
    assert_eq!(result.as_ref().map(|_| ()).map_err(Clone::clone), wanted, "{label}");
    println!("{label}: {result:?}");
}
pub fn genesis() {
    let root = key("genesis/root");
    let cosigners = vec![key("genesis/c0").public(), key("genesis/c1").public(), key("genesis/c2").public()];
    let p = CosignerPolicy { cosigners:cosigners.clone(), k:3, f:1 }; p.validate().unwrap();
    let mut e = Enc::new("kryptn/synthetic-genesis-dry-run/v0");
    e.bytes(&root.public().0).u64(p.k as u64).u64(p.f as u64);
    for k in cosigners { e.bytes(&k.0); }
    for (label, domain) in [("w0", "customer-a"), ("w1", "customer-b")] { e.bytes(&key(label).public().0).str(domain); }
    let transcript=e.finish(); let signature=root.sign(&transcript);
    assert!(kryptn_core::crypto::verify(&root.public(),&transcript,&signature));
    println!("EXPERIMENTAL synthetic genesis dry-run; no keys installed or persisted");
    println!("transcript digest: {:02x?}; root signature checked; K=3,N=3,f=1; two witness domains",sha256(&transcript));
    println!("Partial ceremony only: this dry run models no key custody and installs nothing");
}
pub fn release_demo() {
    let (v,c,r,a,b)=(key("vendor"),key("customer"),key("reviewer"),key("rb-a"),key("rb-b"));
    let p=UpdatePolicy { vendor:v.public(),customer:c.public(),reviewer:r.public(),rebuilders:vec![(a.public(),"a".into()),(b.public(),"b".into())],required_domains:2,current_version:1 };
    let rel=Release { version:2,source:sha256(b"synthetic source"),binary:sha256(b"synthetic binary") };
    let mut e=UpdateEvidence { vendor:rel.sign("vendor",&v).1,customer:rel.sign("customer",&c).1,reviewer:rel.sign("reviewer",&r).1,rebuilders:vec![rel.sign("rebuilder",&a),rel.sign("rebuilder",&b)] };
    expect("matching release and independent attestations",verify_release(&p,&rel,b"synthetic binary",&e),Ok(()));
    e.customer[0]^=1;
    expect("vendor cannot replace customer approval",verify_release(&p,&rel,b"synthetic binary",&e),Err(Reject::BadSignature("update role")));
    println!("Synthetic verification only; no real build attestation or installation");
}
pub fn sandbox() {
    let dir=std::env::temp_dir().join(format!("kryptn-sandbox-{}",std::process::id()));
    std::fs::create_dir(&dir).expect("new sandbox directory"); let path=dir.join("state");
    let (root,ak,actor)=(key("root"),key("anchor"),key("actor"));
    let cfg=ResourceConfig { audience:"sandbox".into(),policy_version:1,trust_root:root.public(),anchor_key:ak.public(),max_depth:4,max_anchor_staleness:10,approval_required_ops:vec![],witnesses:vec![],quorum_domains:1 };
    let cap=issue(&root,None,CapSpec { subject:actor.public(),ops:vec!["read".into()],resource_prefix:"toy/".into(),budget:5,not_after:100,generation:0,executor:true,serial:1 });
    let cap=cap.unwrap();
    let anchor=Anchor::sign(&ak,1,10,vec![],vec![(actor.public(),0)]);
    let req=make_request(&actor,Intent { audience:"sandbox".into(),op:"read".into(),resource:"toy/1".into(),policy_version:1,amount:2,nonce:1 },vec![]);
    let resource=Resource::create_persistent(cfg.clone(),&path).unwrap();
    expect("first synthetic operation",resource.authorize(&req,&[cap.clone()],10,&anchor),Ok(()));
    let digest=resource.state_digest(); drop(resource);
    let resource=Resource::open_anchored(cfg.clone(),&path,&kryptn_core::restore::RestoreAnchor::issue(&ak,"resource:sandbox",digest,10),10).unwrap();
    expect("restart and replay",resource.authorize(&req,&[cap.clone()],10,&anchor),Err(Reject::Replay));
    expect("partition: cached anchor too old",resource.authorize(&req,&[cap.clone()],21,&anchor),Err(Reject::StaleAnchor));
    expect("clock skew: anchor from future",resource.authorize(&req,&[cap.clone()],9,&anchor),Err(Reject::StaleAnchor));
    let revoked=Anchor::sign(&ak,2,10,vec![cap.digest()],vec![(actor.public(),0)]);
    expect("revocation",resource.authorize(&req,&[cap.clone()],10,&revoked),Err(Reject::Revoked));
    let digest=resource.state_digest(); drop(resource);
    let resource=Resource::open_anchored(cfg,&path,&kryptn_core::restore::RestoreAnchor::issue(&ak,"resource:sandbox",digest,10),10).unwrap();
    expect("restart cannot forget denied revocation",resource.authorize(&req,&[cap.clone()],10,&anchor),Err(Reject::AnchorRollback));
    assert_eq!(resource.spent(&cap.digest()),2); drop(resource);
    std::fs::remove_dir_all(dir).unwrap();
    println!("deterministic synthetic sandbox completed; no real assets or remote services");
}
pub fn recovery() {
    use kryptn_core::recovery::*;
    let authority=key("surviving-authority"); let new=key("replacement-root");
    let custodians=[key("custodian-a"),key("custodian-b"),key("custodian-c")];
    let policy=RecoveryPolicy { custodians:custodians.iter().map(|k|k.public()).collect(),m:2,delay:20,notify_bound:5,react_bound:5,channels:2,authority:authority.public() };
    let signatures:Vec<_>=custodians[..2].iter().map(|k|custodian_sign(k,&new.public(),100)).collect();
    let mut ceremony=Ceremony::propose(policy.clone(),new.public(),100,&signatures).unwrap();
    expect("recovery delay",ceremony.execute(119),Err(Reject::RecoveryNotReady));
    expect("surviving authority veto",ceremony.veto(110,&authority_veto(&authority,&new.public(),100)),Ok(()));
    expect("veto blocks recovery",ceremony.execute(120),Err(Reject::RecoveryVetoed));
    let ceremony=Ceremony::propose(policy,new.public(),100,&signatures).unwrap();
    assert_eq!(ceremony.execute(120).unwrap(),new.public());
    let actor=key("actor");let ak=key("anchor");let old=key("old-root");
    let make=|root:&Keypair| issue(root,None,CapSpec { subject:actor.public(),ops:vec!["read".into()],resource_prefix:"toy/".into(),budget:1,not_after:500,generation:0,executor:false,serial:1 }).unwrap();
    let cfg=ResourceConfig { audience:"sandbox".into(),policy_version:1,trust_root:new.public(),anchor_key:ak.public(),max_depth:3,max_anchor_staleness:10,approval_required_ops:vec![],witnesses:vec![],quorum_domains:1 };
    let anchor=Anchor::sign(&ak,1,120,vec![],vec![(actor.public(),0)]);
    expect("old root delegation after replacement",verify_chain(&cfg,&[make(&old)],120,&anchor),Err(Reject::UntrustedRoot));
    expect("freshly delegated replacement root",verify_chain(&cfg,&[make(&new)],120,&anchor),Ok(()));
    println!("Synthetic recovery dry-run only; no customer root or persistent configuration changed");
}

pub fn checkpoint() {
    use kryptn_core::restore::RestoreAnchor;
    let dir=std::env::temp_dir().join(format!("kryptn-checkpoint-{}",std::process::id()));
    std::fs::create_dir(&dir).unwrap();let old=dir.join("generation-0");let next=dir.join("generation-1");
    let (root,ak,actor)=(key("root"),key("anchor"),key("actor"));
    let cfg=ResourceConfig { audience:"checkpoint".into(),policy_version:1,trust_root:root.public(),anchor_key:ak.public(),max_depth:3,max_anchor_staleness:10,approval_required_ops:vec![],witnesses:vec![],quorum_domains:1 };
    let cap=issue(&root,None,CapSpec { subject:actor.public(),ops:vec!["read".into()],resource_prefix:"toy/".into(),budget:10,not_after:500,generation:0,executor:true,serial:1 }).unwrap();
    let a=Anchor::sign(&ak,1,10,vec![],vec![(actor.public(),0)]);
    let req=make_request(&actor,Intent {audience:"checkpoint".into(),op:"read".into(),resource:"toy/1".into(),policy_version:1,amount:1,nonce:1},vec![]);
    let resource=Resource::create_persistent(cfg.clone(),&old).unwrap();resource.authorize(&req,&[cap.clone()],10,&a).unwrap();
    let digest=resource.checkpoint_to(&next).unwrap();
    let reference=RestoreAnchor::issue(&ak,"resource:checkpoint",digest,10);
    let restored=Resource::open_anchored(cfg.clone(),&next,&reference,20).unwrap();
    expect("checkpoint retains replay reservation",restored.authorize(&req,&[cap.clone()],10,&a),Err(Reject::Replay));
    assert!(resource.checkpoint_to(&next).is_err());
    println!("live journal {:?}; compact checkpoint {:?}",resource.journal_usage().unwrap(),restored.journal_usage().unwrap());
    drop(restored);
    let revoked=Anchor::sign(&ak,2,10,vec![cap.digest()],vec![(actor.public(),0)]);
    expect("live generation advances revocation",resource.authorize(&req,&[cap],10,&revoked),Err(Reject::Revoked));
    let latest=RestoreAnchor::issue(&ak,"resource:checkpoint",resource.state_digest(),10);
    assert!(matches!(Resource::open_anchored(cfg,&next,&latest,10),Err(Reject::AnchorRollback)));
    println!("stale checkpoint refused against latest reference; old generation retained; no in-place activation");
    drop(resource);std::fs::remove_dir_all(dir).unwrap();
}

pub fn fenced() {
    use kryptn_sdk::{ResourceBuilder,CapabilityBuilder,RequestBuilder,Chain,RestoreAnchor};
    let directory=std::env::temp_dir().join(format!("kryptn-fenced-demo-{}",std::process::id()));
    let (root,ak,actor)=(key("root"),key("anchor"),key("actor"));
    let build=||ResourceBuilder::new("fenced-demo",&root.public(),&ak.public());
    let cap=CapabilityBuilder::for_subject(&actor.public()).ops(&["read"]).prefix("demo/").budget(3).expires_at(100).issue_root(&root).unwrap();
    let chain=Chain::new(cap.clone());
    let anchor=Anchor::sign(&ak,1,10,vec![],vec![(actor.public(),0)]);
    let request=RequestBuilder::to("fenced-demo").op("read").resource("demo/a").amount(1).nonce(1).sign(&actor);
    let mut verifier=build().create_fenced(&directory,"customer").unwrap();
    verifier.authorize(&request,&chain,10,&anchor).unwrap();
    let candidate=verifier.prepare_checkpoint().unwrap();
    let reference=RestoreAnchor::issue(&ak,&verifier.restore_context(),verifier.state_digest(),10);
    assert!(build().open_fenced(&directory,"customer",&reference,10).is_err());
    verifier.activate(candidate).unwrap(); // Explicit synthetic local-owner activation, not automation.
    assert_eq!(verifier.authorize(&request,&chain,10,&anchor),Err(Reject::Replay));
    let reference=RestoreAnchor::issue(&ak,&verifier.restore_context(),verifier.state_digest(),10);drop(verifier);
    let mut verifier=build().open_fenced(&directory,"customer",&reference,10).unwrap();
    assert_eq!(verifier.active_generation(),1);assert_eq!(verifier.spent(&cap),1);
    assert_eq!(verifier.authorize(&request,&chain,10,&anchor),Err(Reject::Replay));
    assert!(directory.join("generation-0.journal").exists());
    println!("generation 1 active; competing owner refused; replay/budget survive restart; prior generation retained");
    println!("experimental single-authority-directory profile; copied roots/distributed fencing/latest-reference service remain outside this guarantee");
    drop(verifier);std::fs::remove_dir_all(directory).unwrap();
}


pub fn reconcile() {
    use kryptn_core::{generation::FencedResource,restore::RestoreAnchor};
    use kryptn_sdk::ResourceBuilder;
    let directory=std::env::temp_dir().join(format!("kryptn-reconcile-demo-{}",std::process::id()));
    let (root,ak,actor)=(key("root"),key("anchor"),key("actor"));
    let cfg=ResourceConfig {audience:"reconcile-demo".into(),policy_version:1,trust_root:root.public(),anchor_key:ak.public(),max_depth:3,max_anchor_staleness:10,approval_required_ops:vec![],witnesses:vec![],quorum_domains:1};
    let cap=issue(&root,None,CapSpec {subject:actor.public(),ops:vec!["read".into()],resource_prefix:"demo/".into(),budget:3,not_after:100,generation:0,executor:true,serial:1}).unwrap();
    let request=make_request(&actor,Intent {audience:cfg.audience.clone(),op:"read".into(),resource:"demo/a".into(),policy_version:1,amount:1,nonce:1},vec![]);
    let anchor=Anchor::sign(&ak,1,10,vec![],vec![(actor.public(),0)]);
    let mut resource=FencedResource::create(cfg.clone(),&directory,"customer").unwrap();
    let reference=RestoreAnchor::issue(&ak,&FencedResource::restore_context(&cfg,"customer"),resource.state_digest(),10);
    assert_eq!(resource.authorize_with_fault(&request,&[cap.clone()],10,&anchor,true),Err(Reject::StorageUnavailable));drop(resource);
    assert!(FencedResource::open(cfg.clone(),&directory,"customer",&reference,10).is_err());
    let pending=ResourceBuilder::new("reconcile-demo",&root.public(),&ak.public()).max_depth(3).max_anchor_staleness(10).inspect_reconciliation(&directory,"customer",&reference,10).unwrap();
    let approval=RestoreAnchor::issue(&root,&pending.approval_context(),pending.proposed_state(),10);
    let mut resource=pending.approve(&approval,10).unwrap();
    assert_eq!(resource.spent(&cap),1);
    assert_eq!(resource.authorize(&request,&kryptn_sdk::Chain::new(cap),10,&anchor),Err(Reject::Replay));
    println!("explicit customer-approved forward reconciliation completed; unacknowledged reservation remains consumed; replay refused; evidence retained");
    println!("no root replacement, torn/blocked journal repair, external-effect retry or distributed fencing guarantee");
    drop(resource);std::fs::remove_dir_all(directory).unwrap();
}


pub fn durable_recovery() {
    use kryptn_sdk::{DurableRecovery,RecoveryRequest,RecoveryPhase};
    use kryptn_core::{recovery::RecoveryPolicy,restore::RestoreAnchor};
    let directory=std::env::temp_dir().join(format!("kryptn-durable-recovery-{}",std::process::id()));std::fs::create_dir(&directory).unwrap();
    let (old,new,anchor)=(key("old"),key("new"),key("reference"));let custodians=[key("c1"),key("c2"),key("c3")];
    let policy=RecoveryPolicy {custodians:custodians.iter().map(|k|k.public()).collect(),m:3,delay:20,notify_bound:5,react_bound:5,channels:2,authority:old.public()};
    let request=RecoveryRequest::new(&policy,"example","sandbox",[7;32],anchor.public(),new.public(),100).unwrap();
    let proofs=custodians.iter().map(|k|request.approve(k)).collect();
    let mut ceremony=DurableRecovery::create(&directory.join("recovery"),policy.clone(),request.clone(),proofs).unwrap();
    assert_eq!(ceremony.complete(119),Err(Reject::RecoveryNotReady));ceremony.veto(110,&request.veto(&old)).unwrap();
    let reference=RestoreAnchor::issue(&anchor,&request.restore_context(),ceremony.state_digest(),120);drop(ceremony);
    let mut ceremony=DurableRecovery::open(&directory.join("recovery"),policy,request,&reference,120,10).unwrap();
    assert_eq!(ceremony.phase(),RecoveryPhase::Vetoed);assert_eq!(ceremony.complete(120),Err(Reject::RecoveryVetoed));
    println!("policy-bound three-custodian proposal; delay enforced; durable veto survives restart; no resource/root state changed");
    drop(ceremony);std::fs::remove_dir_all(directory).unwrap();
}


pub fn root_install() {root_install_flow(false)}
pub fn policy_rollover() {root_install_flow(true)}
fn root_install_flow(rollover:bool) {
    use kryptn_sdk::{ResourceBuilder,CapabilityBuilder,RequestBuilder,Chain,RootRecoveryBinding,RecoveryRequest,DurableRecovery,RestoreAnchor};
    use kryptn_core::recovery::RecoveryPolicy;
    let path=std::env::temp_dir().join(format!("kryptn-root-install-{}-{rollover}",std::process::id()));
    let (old,new,anchor,actor,customer)=(key("old-root"),key("new-root"),key("anchor"),key("actor"),key("customer"));let custodians=[key("c1"),key("c2"),key("c3")];
    let build=|root:&Keypair|ResourceBuilder::new("root-install-demo",&root.public(),&anchor.public()).max_depth(3).max_anchor_staleness(100);
    let mut verifier=build(&old).create_fenced(&path,"customer").unwrap();
    let cap=CapabilityBuilder::for_subject(&actor.public()).ops(&["read"]).prefix("toy/").budget(3).expires_at(500).issue_root(&old).unwrap();let old_chain=Chain::new(cap.clone());
    let request=|nonce|RequestBuilder::to("root-install-demo").op("read").resource("toy/a").amount(1).nonce(nonce).sign(&actor);
    let a=Anchor::sign(&anchor,3,40,vec![],vec![(actor.public(),0)]);verifier.authorize(&request(1),&old_chain,50,&a).unwrap();
    let policy=RecoveryPolicy {custodians:custodians.iter().map(|k|k.public()).collect(),m:3,delay:20,notify_bound:5,react_bound:5,channels:2,authority:old.public()};
    let binding=RootRecoveryBinding::new(&policy,anchor.public(),customer.public()).unwrap();let enrollment=RestoreAnchor::issue(&old,&verifier.recovery_enrollment_context(&binding),binding.digest(),50);verifier.enroll_recovery(binding,&enrollment,50).unwrap();
    let q=RecoveryRequest::new(&policy,"replacement","root-install-demo",verifier.state_digest(),anchor.public(),new.public(),50).unwrap();let proofs=custodians.iter().map(|k|q.approve(k)).collect();let mut d=DurableRecovery::create(&path.join("recovery"),policy.clone(),q,proofs).unwrap();d.complete(70).unwrap();
    let reference=RestoreAnchor::issue(&anchor,&d.request().restore_context(),d.state_digest(),70);let plan=verifier.prepare_root_migration(&d,&reference,70).unwrap();let approval=RestoreAnchor::issue(&customer,&plan.approval_context(),plan.approval_state(),70);verifier.install_root(plan,&d,&reference,&approval,70).unwrap();
    assert_eq!(verifier.spent(&cap),1);assert_eq!(verifier.authorize(&request(2),&old_chain,70,&a),Err(Reject::UntrustedRoot));
    let fresh=CapabilityBuilder::for_subject(&actor.public()).ops(&["read"]).prefix("toy/").budget(1).expires_at(500).issue_root(&new).unwrap();let fresh_chain=Chain::new(fresh);
    assert_eq!(verifier.authorize(&request(1),&fresh_chain,70,&a),Err(Reject::Replay));
    let latest=RestoreAnchor::issue(&anchor,&verifier.restore_context(),verifier.state_digest(),70);drop(verifier);let mut verifier=build(&new).open_fenced(&path,"customer",&latest,70).unwrap();verifier.authorize(&request(2),&fresh_chain,70,&a).unwrap();
    if rollover {
        let second=key("second-root");let successor_customer=key("successor-customer");let incoming=[key("n1"),key("n2"),key("n3")];
        let next_policy=RecoveryPolicy {authority:new.public(),custodians:incoming.iter().map(|k|k.public()).collect(),..policy.clone()};
        let next=RootRecoveryBinding::new(&next_policy,anchor.public(),successor_customer.public()).unwrap();
        let q=RecoveryRequest::for_policy_rollover(&policy,"governance-rollover","root-install-demo",verifier.state_digest(),anchor.public(),new.public(),next.digest(),80).unwrap();
        let mut rollover_decision=DurableRecovery::create(&path.join("rollover"),policy,q.clone(),custodians.iter().map(|k|q.approve(k)).collect()).unwrap();rollover_decision.complete(100).unwrap();
        let reference=RestoreAnchor::issue(&anchor,&q.restore_context(),rollover_decision.state_digest(),100);let approval=RestoreAnchor::issue(&customer,&verifier.recovery_rollover_context(&next,&rollover_decision),next.digest(),100);
        verifier.rollover_recovery(next,&rollover_decision,&reference,&approval,100).unwrap();
        let q=RecoveryRequest::new(&next_policy,"second-install","root-install-demo",verifier.state_digest(),anchor.public(),second.public(),100).unwrap();
        let mut second_decision=DurableRecovery::create(&path.join("second-recovery"),next_policy,q.clone(),incoming.iter().map(|k|q.approve(k)).collect()).unwrap();second_decision.complete(120).unwrap();
        let reference=RestoreAnchor::issue(&anchor,&q.restore_context(),second_decision.state_digest(),120);let plan=verifier.prepare_root_migration(&second_decision,&reference,120).unwrap();let approval=RestoreAnchor::issue(&successor_customer,&plan.approval_context(),plan.approval_state(),120);verifier.install_root(plan,&second_decision,&reference,&approval,120).unwrap();
        assert_eq!(verifier.spent(&cap),1);let a=Anchor::sign(&anchor,3,120,vec![],vec![(actor.public(),0)]);assert_eq!(verifier.authorize(&request(3),&fresh_chain,120,&a),Err(Reject::UntrustedRoot));
        println!("delayed old-custodian and separate customer-approved recovery-policy rollover; successor custodians installed second root; prior spend retained");
        drop(second_decision);drop(rollover_decision);
    }
    println!("explicit customer-approved root installed and restarted; old root refused; old spend/replay retained; fresh delegation required");println!("single trusted directory; no service-restoration, global budget remapping or distributed-clone guarantee");drop(verifier);drop(d);std::fs::remove_dir_all(path).unwrap();
}
