mod common;
use common::*;
use kryptn_core::{durable_recovery::{DurableRecovery,RecoveryRequest,RecoveryPhase},recovery::RecoveryPolicy,restore::RestoreAnchor,crypto::PubKey,Reject};
use std::{path::{Path,PathBuf},sync::atomic::{AtomicU64,Ordering}};
static NEXT:AtomicU64=AtomicU64::new(0);
fn path()->PathBuf {std::env::temp_dir().join(format!("kryptn-c7-recovery-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::SeqCst)))}
fn policy()->RecoveryPolicy {RecoveryPolicy {custodians:vec![kp("c1").public(),kp("c2").public(),kp("c3").public()],m:3,delay:20,notify_bound:5,react_bound:5,channels:2,authority:kp("old-root").public()}}
fn request(p:&RecoveryPolicy)->RecoveryRequest {RecoveryRequest::new(p,"ceremony-1","sandbox",[7;32],kp("anchor").public(),kp("new-root").public(),100).unwrap()}
fn approvals(q:&RecoveryRequest)->Vec<(PubKey,Vec<u8>)> {vec![q.approve(&kp("c1")),q.approve(&kp("c2")),q.approve(&kp("c3"))]}
fn reference(r:&DurableRecovery,time:u64)->RestoreAnchor {RestoreAnchor::issue(&kp("anchor"),&r.request().restore_context(),r.state_digest(),time)}
fn open(path:&Path,p:RecoveryPolicy,q:RecoveryRequest,a:&RestoreAnchor,now:u64)->Result<DurableRecovery,Reject> {DurableRecovery::open(path,p,q,a,now,10)}
#[test]
fn proposal_completion_restart_and_idempotence_retain_evidence() {
 let path=path();let p=policy();let q=request(&p);let mut r=DurableRecovery::create(&path,p.clone(),q.clone(),approvals(&q)).unwrap();let old=reference(&r,100);
 assert_eq!(r.complete(119),Err(Reject::RecoveryNotReady));let pending=std::fs::read(&path).unwrap();
 assert_eq!(r.complete(120),Ok(kp("new-root").public()));let current=reference(&r,120);let completed=std::fs::read(&path).unwrap();assert!(completed.starts_with(&pending));
 assert_eq!(r.complete(121),Ok(kp("new-root").public()));assert_eq!(r.complete(119),Err(Reject::RecoveryNotReady));assert_eq!(std::fs::read(&path).unwrap(),completed);drop(r);
 assert!(open(&path,p.clone(),q.clone(),&old,100).is_err());let mut r=open(&path,p,q,&current,120).unwrap();assert_eq!(r.phase(),RecoveryPhase::Completed);assert_eq!(r.complete(120),Ok(kp("new-root").public()));
 assert!(r.veto(110,&[]).is_err());drop(r);std::fs::remove_file(path).unwrap();
}
#[test]
fn veto_persists_and_old_pending_snapshot_cannot_resume_against_latest_reference() {
 let path=path();let p=policy();let q=request(&p);let mut r=DurableRecovery::create(&path,p.clone(),q.clone(),approvals(&q)).unwrap();let pending=std::fs::read(&path).unwrap();
 assert!(r.veto(99,&q.veto(&kp("old-root"))).is_err());assert!(r.veto(120,&q.veto(&kp("old-root"))).is_err());assert!(r.veto(110,&q.veto(&kp("rogue"))).is_err());
 r.veto(110,&q.veto(&kp("old-root"))).unwrap();let a=reference(&r,120);drop(r);
 let mut r=open(&path,p.clone(),q.clone(),&a,120).unwrap();assert_eq!(r.complete(120),Err(Reject::RecoveryVetoed));drop(r);
 std::fs::write(&path,pending).unwrap();assert!(open(&path,p,q,&a,120).is_err());std::fs::remove_file(path).unwrap();
}
#[test]
fn signatures_bind_policy_context_source_root_time_and_reference_key() {
 let p=policy();let q=request(&p);let original=approvals(&q);
 for change in 0..7 {
  let path=path();let mut other=p.clone();if change==0 {other.delay=30;}
  let modified=RecoveryRequest::new(&other,if change==1 {"other-id"}else{"ceremony-1"},if change==2 {"other-audience"}else{"sandbox"},if change==3 {[8;32]}else{[7;32]},kp(if change==4 {"other-reference"}else{"anchor"}).public(),kp(if change==5 {"other-root"}else{"new-root"}).public(),if change==6 {101}else{100}).unwrap();
  assert!(DurableRecovery::create(&path,other,modified,original.clone()).is_err());assert!(!path.exists());
 }
}
#[test]
fn insufficient_duplicate_invalid_and_unregistered_approvals_are_refused() {
 let p=policy();let q=request(&p);
 for case in 0..4 {let path=path();let mut a=approvals(&q);match case {0=>{a.pop();},1=>a[2]=a[0].clone(),2=>a[2].1[0]^=1,_=>a[2]=q.approve(&kp("rogue"))};assert!(DurableRecovery::create(&path,p.clone(),q.clone(),a).is_err());assert!(!path.exists());}
}
#[test]
fn role_separation_duplicate_registry_and_overflow_refuse_before_creation() {
 let mut p=policy();p.custodians[2]=p.custodians[0].clone();assert!(RecoveryRequest::new(&p,"c","a",[0;32],kp("anchor").public(),kp("new-root").public(),100).is_err());
 let mut p=policy();p.authority=p.custodians[0].clone();assert!(RecoveryRequest::new(&p,"c","a",[0;32],kp("anchor").public(),kp("new-root").public(),100).is_err());
 assert!(RecoveryRequest::new(&policy(),"c","a",[0;32],kp("anchor").public(),kp("new-root").public(),u64::MAX-1).is_err());
}
#[test]
fn restart_reference_authentication_freshness_and_binding_are_checked() {
 let path=path();let p=policy();let q=request(&p);let r=DurableRecovery::create(&path,p.clone(),q.clone(),approvals(&q)).unwrap();let a=reference(&r,100);
 assert!(open(&path,p.clone(),q.clone(),&a,100).is_err());drop(r);
 let mut bad=a.clone();bad.sig[0]^=1;assert!(open(&path,p.clone(),q.clone(),&bad,100).is_err());assert!(open(&path,p.clone(),q.clone(),&a,111).is_err());assert!(open(&path,p.clone(),q.clone(),&a,99).is_err());
 let wrong=RestoreAnchor::issue(&kp("anchor"),"other",a.state,100);assert!(open(&path,p.clone(),q.clone(),&wrong,100).is_err());
 let mut rebound=p.clone();rebound.delay=30;assert!(open(&path,rebound,q.clone(),&a,100).is_err());assert!(open(&path,p,q,&a,100).is_ok());std::fs::remove_file(path).unwrap();
}
#[test]
fn torn_journal_is_not_reinitialised_or_truncated() {
 use std::io::Write;
 let path=path();let p=policy();let q=request(&p);let r=DurableRecovery::create(&path,p.clone(),q.clone(),approvals(&q)).unwrap();let a=reference(&r,100);drop(r);
 std::fs::OpenOptions::new().append(true).open(&path).unwrap().write_all(&[1]).unwrap();let original=std::fs::read(&path).unwrap();assert!(open(&path,p,q,&a,100).is_err());assert_eq!(std::fs::read(&path).unwrap(),original);std::fs::remove_file(path).unwrap();
}
#[test]
fn child_commits_veto_then_exits_without_destructors() {
 if let Some(path)=std::env::var_os("KRYPTN_C7_RECOVERY_CHILD") {
  let path=PathBuf::from(path);let p=policy();let q=request(&p);let mut r=DurableRecovery::create(&path,p,q.clone(),approvals(&q)).unwrap();r.veto(110,&q.veto(&kp("old-root"))).unwrap();
  let a=reference(&r,120);let mut f=std::fs::File::create(path.with_extension("reference")).unwrap();use std::io::Write;f.write_all(&a.to_bytes()).unwrap();f.sync_all().unwrap();std::process::exit(0);
 }
}
#[test]
fn actual_process_exit_preserves_veto() {
 let path=path();let status=std::process::Command::new(std::env::current_exe().unwrap()).args(["--exact","child_commits_veto_then_exits_without_destructors"]).env("KRYPTN_C7_RECOVERY_CHILD",&path).status().unwrap();assert!(status.success());
 let a=RestoreAnchor::from_bytes(&std::fs::read(path.with_extension("reference")).unwrap()).unwrap();let p=policy();let q=request(&p);let mut r=open(&path,p,q,&a,120).unwrap();assert_eq!(r.complete(120),Err(Reject::RecoveryVetoed));drop(r);std::fs::remove_file(path.with_extension("reference")).unwrap();std::fs::remove_file(path).unwrap();
}
#[test]
fn authenticated_reference_cannot_replace_valid_custodian_or_phase_evidence() {
 use kryptn_core::{enc::{Enc,Encoder},durable::Journal,crypto::sha256};
 for case in 0..3 {
  let path=path();let p=policy();let q=request(&p);let mut proofs=approvals(&q);if case==0 {proofs[2].1[0]^=1;}
  let mut e=Enc::new("kryptn/durable-recovery-state/v0");e.bytes(&q.digest()).u64(if case==1 {2}else if case==2 {1}else{0}).u64(100).u64(proofs.len() as u64);
  for (key,sig) in proofs {e.bytes(&key.0).bytes(&sig);}e.bytes(&[]);let bytes=e.finish();let (mut j,_)=Journal::open(&path,true).unwrap();j.append(&bytes).unwrap();drop(j);
  let a=RestoreAnchor::issue(&kp("anchor"),&q.restore_context(),sha256(&bytes),100);
  assert!(open(&path,p,q,&a,100).is_err());std::fs::remove_file(path).unwrap();
 }
}
#[test]
fn policy_and_request_changes_do_not_reuse_a_valid_veto() {
 let path=path();let p=policy();let q=request(&p);let sig=q.veto(&kp("old-root"));
 let other=RecoveryRequest::new(&p,"ceremony-2","sandbox",[7;32],kp("anchor").public(),kp("new-root").public(),100).unwrap();
 let mut r=DurableRecovery::create(&path,p,other.clone(),approvals(&other)).unwrap();assert!(r.veto(110,&sig).is_err());assert_eq!(r.phase(),RecoveryPhase::Pending);drop(r);std::fs::remove_file(path).unwrap();
}
#[test]
fn durable_request_enforces_response_delay_quorum_and_channel_policy() {
 for case in 0..5 {let mut p=policy();match case {0=>p.m=0,1=>p.m=4,2=>p.channels=1,3=>p.delay=10,_=>p.notify_bound=u64::MAX};assert!(RecoveryRequest::new(&p,"c","a",[0;32],kp("anchor").public(),kp("new-root").public(),100).is_err());}
}
