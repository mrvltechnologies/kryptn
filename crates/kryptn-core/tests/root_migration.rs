mod common;
use common::*;
use kryptn_core::{generation::{FencedResource,RootRecoveryBinding},durable_recovery::{DurableRecovery,RecoveryRequest},recovery::RecoveryPolicy,restore::RestoreAnchor,resource::ResourceConfig,model::*,crypto::Digest,Reject};
use std::{path::PathBuf,sync::atomic::{AtomicU64,Ordering}};
static NEXT:AtomicU64=AtomicU64::new(0);
fn path()->PathBuf {std::env::temp_dir().join(format!("kryptn-c8-root-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::SeqCst)))}
fn cfg()->ResourceConfig {world(100,1).res.config().clone()}
fn policy()->RecoveryPolicy {RecoveryPolicy {custodians:vec![kp("c1").public(),kp("c2").public(),kp("c3").public()],m:3,delay:20,notify_bound:5,react_bound:5,channels:2,authority:kp("root").public()}}
fn binding()->RootRecoveryBinding {RootRecoveryBinding::new(&policy(),kp("anchor").public(),kp("customer-migration").public()).unwrap()}
fn fixture()->(Capability,Anchor) {let w=world(100,1);let actor=kp("actor");(issue(&w.root,None,spec(&actor.public(),&["read"],"acct/",10,500,1)).unwrap(),anchor(&w,3,40,vec![],&[&actor.public()]))}
fn request(n:u64)->Request {make_request(&kp("actor"),intent("read","acct/1",1,n),vec![])}
fn enrolled()->(PathBuf,FencedResource) {let path=path();let mut r=FencedResource::create(cfg(),&path,"customer").unwrap();let b=binding();let approval=RestoreAnchor::issue(&kp("root"),&r.recovery_enrollment_context(&b),b.digest(),50);r.enroll_recovery(b,&approval,50).unwrap();(path,r)}
fn decision(path:&std::path::Path,source:Digest)->(DurableRecovery,RestoreAnchor) {
 let p=policy();let q=RecoveryRequest::new(&p,"root-install",AUD,source,kp("anchor").public(),kp("replacement-root").public(),50).unwrap();
 let approvals=["c1","c2","c3"].iter().map(|key|q.approve(&kp(key))).collect();let mut d=DurableRecovery::create(&path.join("decision"),p,q,approvals).unwrap();d.complete(70).unwrap();let a=RestoreAnchor::issue(&kp("anchor"),&d.request().restore_context(),d.state_digest(),70);(d,a)
}
#[test]
fn customer_approved_root_install_preserves_replay_spend_epoch_and_old_evidence() {
 let (path,mut r)=enrolled();let (old,a)=fixture();r.authorize(&request(1),&[old.clone()],50,&a).unwrap();let source=r.state_digest();let original=std::fs::read(path.join("generation-0.journal")).unwrap();
 let (d,reference)=decision(&path,source);let plan=r.prepare_root_migration(&d,&reference,70).unwrap();let approval=RestoreAnchor::issue(&kp("customer-migration"),&plan.approval_context(),plan.approval_state(),70);
 r.install_root(plan,&d,&reference,&approval,70).unwrap();assert_eq!(r.config().trust_root,kp("replacement-root").public());assert_eq!(r.spent(&old.digest()),1);
 let fresh=issue(&kp("replacement-root"),None,spec(&kp("actor").public(),&["read"],"acct/",2,500,1)).unwrap();
 let lower=anchor(&world(100,1),2,60,vec![],&[&kp("actor").public()]);assert_eq!(r.authorize(&request(2),&[fresh.clone()],70,&lower),Err(Reject::AnchorRollback));
 assert_eq!(r.authorize(&request(2),&[old],70,&a),Err(Reject::UntrustedRoot));
 assert_eq!(r.authorize(&request(1),&[fresh.clone()],70,&a),Err(Reject::Replay));
 r.authorize(&request(2),&[fresh.clone()],70,&a).unwrap();let mut next_cfg=cfg();next_cfg.trust_root=kp("replacement-root").public();let latest=RestoreAnchor::issue(&kp("anchor"),&FencedResource::restore_context(&next_cfg,"customer"),r.state_digest(),70);drop(r);
 assert!(FencedResource::open(cfg(),&path,"customer",&latest,70).is_err());let mut r=FencedResource::open(next_cfg,&path,"customer",&latest,70).unwrap();assert_eq!(r.authorize(&request(2),&[fresh],70,&a),Err(Reject::Replay));
 assert_eq!(std::fs::read(path.join("generation-0.journal")).unwrap(),original);drop(r);drop(d);std::fs::remove_dir_all(path).unwrap();
}
#[test]
fn a_decision_without_pinned_enrollment_cannot_install_an_arbitrary_root() {
 let path=path();let r=FencedResource::create(cfg(),&path,"customer").unwrap();let (d,a)=decision(&path,r.state_digest());assert!(r.prepare_root_migration(&d,&a,70).is_err());drop(r);drop(d);std::fs::remove_dir_all(path).unwrap();
}
#[test]
fn enrollment_needs_existing_root_exact_context_and_separate_roles_and_cannot_be_overwritten() {
 for case in 0..3 {let path=path();let mut r=FencedResource::create(cfg(),&path,"customer").unwrap();let b=binding();let context=r.recovery_enrollment_context(&b);let approval=RestoreAnchor::issue(&kp(if case==0 {"rogue"}else{"root"}),if case==1 {"wrong"}else{&context},if case==2 {[0;32]}else{b.digest()},50);assert!(r.enroll_recovery(b,&approval,50).is_err());drop(r);std::fs::remove_dir_all(path).unwrap();}
 let (path,mut r)=enrolled();let b=binding();let approval=RestoreAnchor::issue(&kp("root"),&r.recovery_enrollment_context(&b),b.digest(),50);assert!(r.enroll_recovery(b,&approval,50).is_err());let mut substituted=policy();substituted.custodians=vec![kp("rogue1").public(),kp("rogue2").public(),kp("rogue3").public()];let b=RootRecoveryBinding::new(&substituted,kp("anchor").public(),kp("rogue-customer").public()).unwrap();let approval=RestoreAnchor::issue(&kp("root"),&r.recovery_enrollment_context(&b),b.digest(),50);assert!(r.enroll_recovery(b,&approval,50).is_err());assert!(RootRecoveryBinding::new(&policy(),kp("anchor").public(),kp("root").public()).is_err());drop(r);std::fs::remove_dir_all(path).unwrap();
}
#[test]
fn live_state_changes_invalidate_completed_decision_and_prepared_candidate() {
 let (path,mut r)=enrolled();let (cap,a)=fixture();let (d,reference)=decision(&path,r.state_digest());let plan=r.prepare_root_migration(&d,&reference,70).unwrap();let approval=RestoreAnchor::issue(&kp("customer-migration"),&plan.approval_context(),plan.approval_state(),70);
 r.authorize(&request(1),&[cap],70,&a).unwrap();assert!(r.install_root(plan,&d,&reference,&approval,70).is_err());assert!(r.prepare_root_migration(&d,&reference,70).is_err());drop(r);drop(d);std::fs::remove_dir_all(path).unwrap();
}
#[test]
fn final_migration_approval_requires_pinned_customer_context_state_signature_and_time() {
 for case in 0..5 {let (path,mut r)=enrolled();let (d,reference)=decision(&path,r.state_digest());let plan=r.prepare_root_migration(&d,&reference,70).unwrap();
 let context=plan.approval_context();let approval=RestoreAnchor::issue(&kp(if case==0 {"root"}else{"customer-migration"}),if case==1 {"wrong"}else{&context},if case==2 {[0;32]}else{plan.approval_state()},if case==3 {71}else{70});
 assert!(r.install_root(plan,&d,&reference,&approval,if case==4 {171}else{70}).is_err());assert_eq!(r.config().trust_root,kp("root").public());drop(r);drop(d);std::fs::remove_dir_all(path).unwrap();}
}
#[test]
fn interruption_after_head_switch_restarts_only_the_installed_root() {
 let (path,mut r)=enrolled();let (cap,a)=fixture();r.authorize(&request(1),&[cap.clone()],50,&a).unwrap();let (d,reference)=decision(&path,r.state_digest());let plan=r.prepare_root_migration(&d,&reference,70).unwrap();
 let approval=RestoreAnchor::issue(&kp("customer-migration"),&plan.approval_context(),plan.approval_state(),70);assert_eq!(r.install_root_with_fault(plan,&d,&reference,&approval,70,2),Err(Reject::StorageUnavailable));
 assert!(r.authorize(&request(2),&[cap.clone()],70,&a).is_err());let digest=r.state_digest();drop(r);let mut new_cfg=cfg();new_cfg.trust_root=kp("replacement-root").public();let fresh=RestoreAnchor::issue(&kp("anchor"),&FencedResource::restore_context(&new_cfg,"customer"),digest,70);
 let r=FencedResource::open(new_cfg,&path,"customer",&fresh,70).unwrap();assert_eq!(r.spent(&cap.digest()),1);assert!(path.join("generation-0.journal").exists());drop(r);drop(d);std::fs::remove_dir_all(path).unwrap();
}
#[test]
fn interruption_after_evidence_does_not_install_or_destroy_a_generation() {
 let (path,mut r)=enrolled();let (d,reference)=decision(&path,r.state_digest());let plan=r.prepare_root_migration(&d,&reference,70).unwrap();let candidate=path.join(format!("generation-{}.journal",plan.generation()));let approval=RestoreAnchor::issue(&kp("customer-migration"),&plan.approval_context(),plan.approval_state(),70);
 assert_eq!(r.install_root_with_fault(plan,&d,&reference,&approval,70,1),Err(Reject::StorageUnavailable));assert_eq!(r.config().trust_root,kp("root").public());assert!(candidate.exists());
 let plan=r.prepare_root_migration(&d,&reference,70).unwrap();assert_eq!(plan.generation(),2);let approval=RestoreAnchor::issue(&kp("customer-migration"),&plan.approval_context(),plan.approval_state(),70);r.install_root(plan,&d,&reference,&approval,70).unwrap();assert!(candidate.exists());drop(r);drop(d);std::fs::remove_dir_all(path).unwrap();
}
#[test]
fn pending_vetoed_wrong_policy_and_bad_latest_reference_do_not_prepare_a_root() {
 for case in 0..4 {let (path,r)=enrolled();let mut p=policy();if case==2 {p.delay=21;}
  let q=RecoveryRequest::new(&p,"bad-decision",AUD,r.state_digest(),kp("anchor").public(),kp("replacement-root").public(),50).unwrap();let signatures=["c1","c2","c3"].iter().map(|k|q.approve(&kp(k))).collect();let mut d=DurableRecovery::create(&path.join("decision"),p,q.clone(),signatures).unwrap();
  if case==1 {d.veto(60,&q.veto(&kp("root"))).unwrap();}if case>=2 {d.complete(71).unwrap();}
  let mut a=RestoreAnchor::issue(&kp("anchor"),&q.restore_context(),d.state_digest(),71);if case==3 {a.sig[0]^=1;}
  assert!(r.prepare_root_migration(&d,&a,71).is_err());assert!(!path.join("generation-1.journal").exists());drop(r);drop(d);std::fs::remove_dir_all(path).unwrap();
 }
}
#[test]
fn altered_candidate_is_refused_without_retiring_the_old_resource() {
 use std::io::Write;
 let (path,mut r)=enrolled();let (d,a)=decision(&path,r.state_digest());let plan=r.prepare_root_migration(&d,&a,70).unwrap();let approval=RestoreAnchor::issue(&kp("customer-migration"),&plan.approval_context(),plan.approval_state(),70);std::fs::OpenOptions::new().append(true).open(path.join("generation-1.journal")).unwrap().write_all(&[1]).unwrap();
 assert!(r.install_root(plan,&d,&a,&approval,70).is_err());assert_eq!(r.config().trust_root,kp("root").public());drop(r);drop(d);std::fs::remove_dir_all(path).unwrap();
}
#[test]
fn child_exit_after_root_head_commit() {
 if let Some(target)=std::env::var_os("KRYPTN_C8_ROOT_CHILD") {
  let path=PathBuf::from(target);let mut r=FencedResource::create(cfg(),&path,"customer").unwrap();let b=binding();let e=RestoreAnchor::issue(&kp("root"),&r.recovery_enrollment_context(&b),b.digest(),50);r.enroll_recovery(b,&e,50).unwrap();let (cap,a)=fixture();r.authorize(&request(1),&[cap],50,&a).unwrap();let (d,reference)=decision(&path,r.state_digest());let plan=r.prepare_root_migration(&d,&reference,70).unwrap();let approval=RestoreAnchor::issue(&kp("customer-migration"),&plan.approval_context(),plan.approval_state(),70);assert_eq!(r.install_root_with_fault(plan,&d,&reference,&approval,70,2),Err(Reject::StorageUnavailable));let latest=RestoreAnchor::issue(&kp("anchor"),&FencedResource::restore_context(&cfg(),"customer"),r.state_digest(),70);use std::io::Write;let mut f=std::fs::File::create(path.join("restart-reference")).unwrap();f.write_all(&latest.to_bytes()).unwrap();f.sync_all().unwrap();std::process::exit(0);
 }
}
#[test]
fn process_exit_root_install_restores_new_root_and_prior_reservations() {
 let path=path();let status=std::process::Command::new(std::env::current_exe().unwrap()).args(["--exact","child_exit_after_root_head_commit"]).env("KRYPTN_C8_ROOT_CHILD",&path).status().unwrap();assert!(status.success());let latest=RestoreAnchor::from_bytes(&std::fs::read(path.join("restart-reference")).unwrap()).unwrap();let mut new_cfg=cfg();new_cfg.trust_root=kp("replacement-root").public();let mut r=FencedResource::open(new_cfg,&path,"customer",&latest,70).unwrap();let fresh=issue(&kp("replacement-root"),None,spec(&kp("actor").public(),&["read"],"acct/",1,500,2)).unwrap();let (_,a)=fixture();assert_eq!(r.authorize(&request(1),&[fresh],70,&a),Err(Reject::Replay));drop(r);std::fs::remove_dir_all(path).unwrap();
}

fn installed()->(PathBuf,FencedResource,Capability) {
 let (path,mut r)=enrolled();let (cap,a)=fixture();r.authorize(&request(1),&[cap.clone()],50,&a).unwrap();let (d,reference)=decision(&path,r.state_digest());let plan=r.prepare_root_migration(&d,&reference,70).unwrap();let approval=RestoreAnchor::issue(&kp("customer-migration"),&plan.approval_context(),plan.approval_state(),70);r.install_root(plan,&d,&reference,&approval,70).unwrap();drop(d);(path,r,cap)
}
fn successor()->(RecoveryPolicy,RootRecoveryBinding) {
 let mut p=policy();p.authority=kp("replacement-root").public();p.custodians=vec![kp("n1").public(),kp("n2").public(),kp("n3").public()];let b=RootRecoveryBinding::new(&p,kp("anchor").public(),kp("successor-customer").public()).unwrap();(p,b)
}
fn rollover_decision(path:&std::path::Path,r:&FencedResource,b:&RootRecoveryBinding)->(DurableRecovery,RestoreAnchor) {
 let p=policy();let q=RecoveryRequest::for_policy_rollover(&p,"policy-rollover",AUD,r.state_digest(),kp("anchor").public(),kp("replacement-root").public(),b.digest(),80).unwrap();let sigs=["c1","c2","c3"].iter().map(|label|q.approve(&kp(label))).collect();let mut d=DurableRecovery::create(&path.join("rollover-decision"),p,q,sigs).unwrap();d.complete(100).unwrap();let reference=RestoreAnchor::issue(&kp("anchor"),&d.request().restore_context(),d.state_digest(),100);(d,reference)
}
#[test]
fn independently_approved_policy_rollover_allows_second_root_install_without_state_loss() {
 let (path,mut r,cap)=installed();let before=std::fs::read(path.join("control.journal")).unwrap();let (next_policy,next)=successor();let (d,reference)=rollover_decision(&path,&r,&next);let approval=RestoreAnchor::issue(&kp("customer-migration"),&r.recovery_rollover_context(&next,&d),next.digest(),100);r.rollover_recovery(next,&d,&reference,&approval,100).unwrap();assert!(std::fs::read(path.join("control.journal")).unwrap().starts_with(&before));assert_eq!(r.spent(&cap.digest()),1);
 let q=RecoveryRequest::new(&next_policy,"second-root",AUD,r.state_digest(),kp("anchor").public(),kp("second-root").public(),100).unwrap();let sigs=["n1","n2","n3"].iter().map(|label|q.approve(&kp(label))).collect();let mut second=DurableRecovery::create(&path.join("second-decision"),next_policy,q,sigs).unwrap();second.complete(120).unwrap();let reference=RestoreAnchor::issue(&kp("anchor"),&second.request().restore_context(),second.state_digest(),120);let plan=r.prepare_root_migration(&second,&reference,120).unwrap();let approval=RestoreAnchor::issue(&kp("successor-customer"),&plan.approval_context(),plan.approval_state(),120);r.install_root(plan,&second,&reference,&approval,120).unwrap();assert_eq!(r.spent(&cap.digest()),1);
 let fresh=issue(&kp("second-root"),None,spec(&kp("actor").public(),&["read"],"acct/",2,500,1)).unwrap();let lower=anchor(&world(100,1),2,110,vec![],&[&kp("actor").public()]);assert_eq!(r.authorize(&request(2),&[fresh.clone()],120,&lower),Err(Reject::AnchorRollback));let mut a=fixture().1;a=Anchor::sign(&kp("anchor"),3,120,a.revoked,a.generations);assert_eq!(r.authorize(&request(1),&[fresh],120,&a),Err(Reject::Replay));assert_eq!(r.authorize(&request(2),&[cap],120,&a),Err(Reject::UntrustedRoot));
 let mut config=cfg();config.trust_root=kp("second-root").public();let latest=RestoreAnchor::issue(&kp("anchor"),&FencedResource::restore_context(&config,"customer"),r.state_digest(),120);drop(r);let r=FencedResource::open(config,&path,"customer",&latest,120).unwrap();assert!(path.join("generation-0.journal").exists()&&path.join("generation-1.journal").exists()&&path.join("generation-2.journal").exists());drop(r);drop(second);drop(d);std::fs::remove_dir_all(path).unwrap();
}
#[test]
fn rollover_rejects_wrong_customer_context_state_and_expired_approval() {
 for case in 0..4 {let (path,mut r,_)=installed();let (_,next)=successor();let (d,reference)=rollover_decision(&path,&r,&next);let context=r.recovery_rollover_context(&next,&d);let approval=RestoreAnchor::issue(&kp(if case==0 {"replacement-root"}else{"customer-migration"}),if case==1 {"wrong"}else{&context},if case==2 {[0;32]}else{next.digest()},if case==3 {0}else{100});let before=r.state_digest();assert!(r.rollover_recovery(next,&d,&reference,&approval,if case==3 {101}else{100}).is_err());assert_eq!(r.state_digest(),before);drop(r);drop(d);std::fs::remove_dir_all(path).unwrap();}
}
#[test]
fn rollover_request_veto_belongs_to_installed_root_and_pending_or_vetoed_cannot_install() {
 let (path,mut r,_)=installed();let (_,next)=successor();let p=policy();let q=RecoveryRequest::for_policy_rollover(&p,"veto-rollover",AUD,r.state_digest(),kp("anchor").public(),kp("replacement-root").public(),next.digest(),80).unwrap();let sigs=["c1","c2","c3"].iter().map(|label|q.approve(&kp(label))).collect();let mut d=DurableRecovery::create(&path.join("veto-rollover"),p,q.clone(),sigs).unwrap();let reference=RestoreAnchor::issue(&kp("anchor"),&q.restore_context(),d.state_digest(),90);let a=RestoreAnchor::issue(&kp("customer-migration"),&r.recovery_rollover_context(&next,&d),next.digest(),90);assert!(r.rollover_recovery(next.clone(),&d,&reference,&a,90).is_err());assert!(d.veto(90,&q.veto(&kp("root"))).is_err());d.veto(90,&q.veto(&kp("replacement-root"))).unwrap();assert_eq!(d.complete(100),Err(Reject::RecoveryVetoed));assert!(r.rollover_recovery(next,&d,&reference,&a,100).is_err());drop(r);drop(d);std::fs::remove_dir_all(path).unwrap();
}
#[test]
fn successor_binding_and_source_are_exact_not_customer_chosen_after_the_decision() {
 for altered in [false,true] {let (path,mut r,_)=installed();let (_,next)=successor();let (d,reference)=rollover_decision(&path,&r,&next);let a=RestoreAnchor::issue(&kp("customer-migration"),&r.recovery_rollover_context(&next,&d),next.digest(),100);
 if altered {let (p,_)=successor();let substituted=RootRecoveryBinding::new(&p,kp("anchor").public(),kp("substituted-customer").public()).unwrap();let changed_approval=RestoreAnchor::issue(&kp("customer-migration"),&r.recovery_rollover_context(&substituted,&d),substituted.digest(),100);assert!(r.rollover_recovery(substituted,&d,&reference,&changed_approval,100).is_err());}
 else {let (cap,mut anchor)=fixture();anchor=Anchor::sign(&kp("anchor"),4,100,anchor.revoked,anchor.generations);assert!(r.authorize(&request(3),&[cap],100,&anchor).is_err());assert!(r.rollover_recovery(next,&d,&reference,&a,100).is_err());}
 drop(r);drop(d);std::fs::remove_dir_all(path).unwrap();}
}
#[test]
fn rollover_reference_must_be_authentic_fresh_and_exact() {
 for case in 0..3 {let (path,mut r,_)=installed();let (_,next)=successor();let (d,mut reference)=rollover_decision(&path,&r,&next);if case==0 {reference.sig[0]^=1;}if case==1 {reference=RestoreAnchor::issue(&kp("anchor"),&d.request().restore_context(),[0;32],100);}let a=RestoreAnchor::issue(&kp("customer-migration"),&r.recovery_rollover_context(&next,&d),next.digest(),if case==2 {201}else{100});assert!(r.rollover_recovery(next,&d,&reference,&a,if case==2 {201}else{100}).is_err());drop(r);drop(d);std::fs::remove_dir_all(path).unwrap();}
}
#[test]
fn rollover_cannot_be_used_as_root_install_or_replace_binding_by_enrollment() {
 let (path,mut r,_)=installed();let (_,next)=successor();let (d,reference)=rollover_decision(&path,&r,&next);assert!(r.prepare_root_migration(&d,&reference,100).is_err());let a=RestoreAnchor::issue(&kp("replacement-root"),&r.recovery_enrollment_context(&next),next.digest(),100);assert!(r.enroll_recovery(next,&a,100).is_err());drop(r);drop(d);std::fs::remove_dir_all(path).unwrap();
}
#[test]
fn rollover_restart_retains_new_binding_and_refuses_old_head_and_decision_replay() {
 let (path,mut r,_)=installed();let mut config=cfg();config.trust_root=kp("replacement-root").public();let old=RestoreAnchor::issue(&kp("anchor"),&FencedResource::restore_context(&config,"customer"),r.state_digest(),100);let (_,next)=successor();let (d,reference)=rollover_decision(&path,&r,&next);let a=RestoreAnchor::issue(&kp("customer-migration"),&r.recovery_rollover_context(&next,&d),next.digest(),100);r.rollover_recovery(next.clone(),&d,&reference,&a,100).unwrap();let latest=RestoreAnchor::issue(&kp("anchor"),&FencedResource::restore_context(&config,"customer"),r.state_digest(),100);drop(r);assert!(FencedResource::open(config.clone(),&path,"customer",&old,100).is_err());let mut r=FencedResource::open(config,&path,"customer",&latest,100).unwrap();assert!(r.rollover_recovery(next,&d,&reference,&a,100).is_err());drop(r);drop(d);std::fs::remove_dir_all(path).unwrap();
}
#[test]
fn custodian_signatures_bind_successor_policy_and_cannot_be_reassigned_by_customer() {
 let (path,r,_)=installed();let (_,next)=successor();let p=policy();let q=RecoveryRequest::for_policy_rollover(&p,"binding-signature",AUD,r.state_digest(),kp("anchor").public(),kp("replacement-root").public(),next.digest(),80).unwrap();let proofs=["c1","c2","c3"].iter().map(|label|q.approve(&kp(label))).collect();
 let (next_policy,_)=successor();let different=RootRecoveryBinding::new(&next_policy,kp("anchor").public(),kp("different-customer").public()).unwrap();let substituted=RecoveryRequest::for_policy_rollover(&p,"binding-signature",AUD,r.state_digest(),kp("anchor").public(),kp("replacement-root").public(),different.digest(),80).unwrap();assert!(DurableRecovery::create(&path.join("substituted-policy"),p,substituted,proofs).is_err());drop(r);std::fs::remove_dir_all(path).unwrap();
}
#[test]
fn arbitrary_custodians_wrong_audience_and_changed_source_cannot_override_pinned_governance() {
 for case in 0..3 {let (path,mut r,_)=installed();let (_,next)=successor();let mut p=policy();if case==0 {p.custodians=vec![kp("rogue1").public(),kp("rogue2").public(),kp("rogue3").public()];}
 let source=if case==2 {[9;32]}else{r.state_digest()};let q=RecoveryRequest::for_policy_rollover(&p,"reject-governance",if case==1 {"wrong"}else{AUD},source,kp("anchor").public(),kp("replacement-root").public(),next.digest(),80).unwrap();let labels=if case==0 {["rogue1","rogue2","rogue3"]}else{["c1","c2","c3"]};let proofs=labels.iter().map(|label|q.approve(&kp(label))).collect();let mut d=DurableRecovery::create(&path.join("reject-governance"),p,q,proofs).unwrap();d.complete(100).unwrap();let reference=RestoreAnchor::issue(&kp("anchor"),&d.request().restore_context(),d.state_digest(),100);let approval=RestoreAnchor::issue(&kp("customer-migration"),&r.recovery_rollover_context(&next,&d),next.digest(),100);assert!(r.rollover_recovery(next,&d,&reference,&approval,100).is_err());drop(r);drop(d);std::fs::remove_dir_all(path).unwrap();}
}
#[test]
fn child_exit_after_recovery_policy_rollover() {
 if let Some(target)=std::env::var_os("KRYPTN_C9_ROLLOVER_CHILD") {let destination=PathBuf::from(target);let (generated,mut r,_)=installed();let (_,next)=successor();let (d,reference)=rollover_decision(&generated,&r,&next);let approval=RestoreAnchor::issue(&kp("customer-migration"),&r.recovery_rollover_context(&next,&d),next.digest(),100);r.rollover_recovery(next,&d,&reference,&approval,100).unwrap();let latest=RestoreAnchor::issue(&kp("anchor"),&FencedResource::restore_context(r.config(),"customer"),r.state_digest(),100);use std::io::Write;let mut f=std::fs::File::create(generated.join("rollover-reference")).unwrap();f.write_all(&latest.to_bytes()).unwrap();f.sync_all().unwrap();let mut location=std::fs::File::create(destination).unwrap();location.write_all(generated.as_os_str().as_encoded_bytes()).unwrap();location.sync_all().unwrap();std::process::exit(0);}
}
#[test]
fn abrupt_process_exit_preserves_successor_recovery_policy_and_old_spend() {
 let location=path();let status=std::process::Command::new(std::env::current_exe().unwrap()).args(["--exact","child_exit_after_recovery_policy_rollover"]).env("KRYPTN_C9_ROLLOVER_CHILD",&location).status().unwrap();assert!(status.success());let path=PathBuf::from(std::fs::read_to_string(&location).unwrap());let mut config=cfg();config.trust_root=kp("replacement-root").public();let latest=RestoreAnchor::from_bytes(&std::fs::read(path.join("rollover-reference")).unwrap()).unwrap();let r=FencedResource::open(config,&path,"customer",&latest,100).unwrap();assert_eq!(r.spent(&fixture().0.digest()),1);let (p,_)=successor();let q=RecoveryRequest::new(&p,"after-exit",AUD,r.state_digest(),kp("anchor").public(),kp("second-root").public(),100).unwrap();let proofs=["n1","n2","n3"].iter().map(|label|q.approve(&kp(label))).collect();let mut d=DurableRecovery::create(&path.join("after-exit"),p,q,proofs).unwrap();d.complete(120).unwrap();let a=RestoreAnchor::issue(&kp("anchor"),&d.request().restore_context(),d.state_digest(),120);assert!(r.prepare_root_migration(&d,&a,120).is_ok());drop(r);drop(d);std::fs::remove_dir_all(path).unwrap();std::fs::remove_file(location).unwrap();
}
#[test]
fn versioned_rollover_decision_restarts_pending_and_completed_with_same_bound_request() {
 let (path,mut r,_)=installed();let (_,next)=successor();let p=policy();let q=RecoveryRequest::for_policy_rollover(&p,"versioned-restart",AUD,r.state_digest(),kp("anchor").public(),kp("replacement-root").public(),next.digest(),80).unwrap();let proofs=["c1","c2","c3"].iter().map(|label|q.approve(&kp(label))).collect();let d=DurableRecovery::create(&path.join("versioned"),p.clone(),q.clone(),proofs).unwrap();let pending=RestoreAnchor::issue(&kp("anchor"),&q.restore_context(),d.state_digest(),90);drop(d);let mut d=DurableRecovery::open(&path.join("versioned"),p.clone(),q.clone(),&pending,90,100).unwrap();assert!(d.complete(99).is_err());d.complete(100).unwrap();let completed=RestoreAnchor::issue(&kp("anchor"),&q.restore_context(),d.state_digest(),100);drop(d);assert!(DurableRecovery::open(&path.join("versioned"),p.clone(),q.clone(),&pending,100,100).is_err());let d=DurableRecovery::open(&path.join("versioned"),p,q,&completed,100,100).unwrap();let approval=RestoreAnchor::issue(&kp("customer-migration"),&r.recovery_rollover_context(&next,&d),next.digest(),100);r.rollover_recovery(next,&d,&completed,&approval,100).unwrap();drop(r);drop(d);std::fs::remove_dir_all(path).unwrap();
}
