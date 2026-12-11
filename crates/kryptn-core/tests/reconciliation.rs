mod common;
use common::*;
use kryptn_core::{generation::FencedResource,model::*,restore::RestoreAnchor,resource::ResourceConfig,Reject};
use std::{path::PathBuf,sync::atomic::{AtomicU64,Ordering}};
static NEXT:AtomicU64=AtomicU64::new(0);
fn path()->PathBuf {std::env::temp_dir().join(format!("kryptn-c6-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::SeqCst)))}
fn cfg()->ResourceConfig {world(100,1).res.config().clone()}
fn request(n:u64)->Request {make_request(&kp("actor"),intent("read","acct/1",1,n),vec![])}
fn fixture()->(Capability,Anchor) {let w=world(100,1);let actor=kp("actor");(issue(&w.root,None,spec(&actor.public(),&["read"],"acct/",10,500,1)).unwrap(),anchor(&w,1,40,vec![],&[&actor.public()]))}
fn interrupted()->(PathBuf,RestoreAnchor,Capability,Anchor) {
 let root=path();let mut r=FencedResource::create(cfg(),&root,"tenant-a").unwrap();let (cap,a)=fixture();
 let prior=RestoreAnchor::issue(&kp("anchor"),&FencedResource::restore_context(&cfg(),"tenant-a"),r.state_digest(),50);
 assert_eq!(r.authorize_with_fault(&request(1),&[cap.clone()],50,&a,true),Err(Reject::StorageUnavailable));drop(r);(root,prior,cap,a)
}
#[test]
fn explicit_customer_approval_recovers_only_forward_and_retains_replay_budget_and_evidence() {
 let (root,prior,cap,a)=interrupted();let before=std::fs::read(root.join("generation-0.journal")).unwrap();
 assert!(FencedResource::open(cfg(),&root,"tenant-a",&prior,50).is_err());
 let pending=FencedResource::inspect_reconciliation(cfg(),&root,"tenant-a",&prior,50).unwrap();
 assert!(FencedResource::inspect_reconciliation(cfg(),&root,"tenant-a",&prior,50).is_err());
 let approval=RestoreAnchor::issue(&kp("root"),&pending.approval_context(),pending.proposed_state(),50);
 let mut r=pending.approve(&approval,50).unwrap();assert_eq!(r.spent(&cap.digest()),1);
 assert_eq!(r.authorize(&request(1),&[cap.clone()],50,&a),Err(Reject::Replay));
 assert_eq!(std::fs::read(root.join("generation-0.journal")).unwrap(),before);
 assert_eq!(std::fs::read_dir(&root).unwrap().filter(|x|x.as_ref().unwrap().file_name().to_string_lossy().starts_with("reconciliation-")).count(),1);
 let reference=RestoreAnchor::issue(&kp("anchor"),&FencedResource::restore_context(&cfg(),"tenant-a"),r.state_digest(),50);drop(r);
 assert!(FencedResource::inspect_reconciliation(cfg(),&root,"tenant-a",&prior,50).is_err());
 let mut r=FencedResource::open(cfg(),&root,"tenant-a",&reference,50).unwrap();r.authorize(&request(2),&[cap.clone()],50,&a).unwrap();assert_eq!(r.spent(&cap.digest()),2);drop(r);std::fs::remove_dir_all(root).unwrap();
}
#[test]
fn root_signature_context_state_and_time_are_required_before_any_write() {
 for case in 0..6 {
  let (root,prior,_,_)=interrupted();let control=std::fs::read(root.join("control.journal")).unwrap();
  let pending=FencedResource::inspect_reconciliation(cfg(),&root,"tenant-a",&prior,50).unwrap();
  let context=pending.approval_context();let state=pending.proposed_state();
  let mut approval=RestoreAnchor::issue(&kp(if case==0 {"anchor"}else{"root"}),if case==1 {"wrong"}else{&context},if case==2 {[0;32]}else{state},if case==3 {151}else if case==4 {0}else{50});
  if case==5 {approval.sig[0]^=1;}
  assert!(pending.approve(&approval,if case==4 {151}else{50}).is_err());
  assert_eq!(std::fs::read(root.join("control.journal")).unwrap(),control);
  assert_eq!(std::fs::read_dir(&root).unwrap().count(),2);std::fs::remove_dir_all(root).unwrap();
 }
}
#[test]
fn inspection_authenticates_head_and_refuses_torn_or_rolled_back_resource() {
 use std::io::Write;
 for case in 0..4 {
  let (root,mut prior,_,_)=interrupted();
  if case==0 {prior.sig[0]^=1;}
  if case==1 {prior.state=[0;32];prior=RestoreAnchor::issue(&kp("anchor"),&prior.context,prior.state,50);}
  if case==2 {std::fs::OpenOptions::new().append(true).open(root.join("generation-0.journal")).unwrap().write_all(&[1]).unwrap();}
  if case==3 {
   // Keep a matching committed prefix, but append an older epoch-1 snapshot AFTER spend.
   let bytes=std::fs::read(root.join("generation-0.journal")).unwrap();let mut at=0;let mut snapshots=vec![];
   while at<bytes.len() {let n=u64::from_be_bytes(bytes[at..at+8].try_into().unwrap()) as usize;snapshots.push(bytes[at..at+8+n].to_vec());at+=8+n;}
   assert_eq!(snapshots.len(),3);std::fs::OpenOptions::new().append(true).open(root.join("generation-0.journal")).unwrap().write_all(&snapshots[1]).unwrap();
  }
  assert!(FencedResource::inspect_reconciliation(cfg(),&root,"tenant-a",&prior,50).is_err());std::fs::remove_dir_all(root).unwrap();
 }
}
#[test]
fn matching_normal_state_and_missing_committed_prefix_do_not_offer_repair() {
 let root=path();let r=FencedResource::create(cfg(),&root,"tenant-a").unwrap();
 let prior=RestoreAnchor::issue(&kp("anchor"),&FencedResource::restore_context(&cfg(),"tenant-a"),r.state_digest(),50);drop(r);
 assert!(FencedResource::inspect_reconciliation(cfg(),&root,"tenant-a",&prior,50).is_err());
 let (mut duplicate,records)=kryptn_core::durable::Journal::open(&root.join("generation-0.journal"),false).unwrap();duplicate.append(&records[0]).unwrap();drop(duplicate);
 assert!(FencedResource::inspect_reconciliation(cfg(),&root,"tenant-a",&prior,50).is_err());std::fs::remove_dir_all(root).unwrap();
 let (root,prior,_,_)=interrupted();let bytes=std::fs::read(root.join("generation-0.journal")).unwrap();let n=u64::from_be_bytes(bytes[..8].try_into().unwrap()) as usize;std::fs::write(root.join("generation-0.journal"),&bytes[8+n..]).unwrap();
 assert!(FencedResource::inspect_reconciliation(cfg(),&root,"tenant-a",&prior,50).is_err());std::fs::remove_dir_all(root).unwrap();
}
#[test]
fn dropped_inspection_is_read_only_and_distinct_role_keys_are_required() {
 let (root,prior,_,_)=interrupted();let before=std::fs::read(root.join("control.journal")).unwrap();
 drop(FencedResource::inspect_reconciliation(cfg(),&root,"tenant-a",&prior,50).unwrap());assert_eq!(std::fs::read(root.join("control.journal")).unwrap(),before);
 let mut same=cfg();same.trust_root=same.anchor_key.clone();assert!(FencedResource::inspect_reconciliation(same,&root,"tenant-a",&prior,50).is_err());std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn interruption_after_audit_evidence_is_retryable_without_rewriting_resource() {
 let (root,prior,cap,a)=interrupted();let pending=FencedResource::inspect_reconciliation(cfg(),&root,"tenant-a",&prior,50).unwrap();
 let approval=RestoreAnchor::issue(&kp("root"),&pending.approval_context(),pending.proposed_state(),50);
 assert!(matches!(pending.approve_with_fault(&approval,50,true),Err(Reject::StorageUnavailable)));
 assert!(FencedResource::open(cfg(),&root,"tenant-a",&prior,50).is_err());
 let pending=FencedResource::inspect_reconciliation(cfg(),&root,"tenant-a",&prior,50).unwrap();let mut r=pending.approve(&approval,50).unwrap();
 assert_eq!(r.authorize(&request(1),&[cap.clone()],50,&a),Err(Reject::Replay));assert_eq!(r.spent(&cap.digest()),1);drop(r);std::fs::remove_dir_all(root).unwrap();
}
#[test]
fn each_safety_dimension_must_be_monotone_in_every_suffix_snapshot() {
 use kryptn_core::{enc::{Enc,Dec,Encoder},durable::Journal};
 for case in 0..3 {
  let (root,prior,_,_)=interrupted();let path=root.join("generation-0.journal");let (mut j,records)=Journal::open(&path,false).unwrap();
  let mut d=Dec::new(records.last().unwrap(),"kryptn/resource-state/v0").unwrap();let config=d.digest().unwrap();let epoch=d.u64().unwrap();let mut spent=vec![];
  for _ in 0..d.count(48).unwrap() {spent.push((d.digest().unwrap(),d.u64().unwrap()));}let mut reserved=vec![];
  for _ in 0..d.count(48).unwrap() {reserved.push((d.str().unwrap().to_string(),d.digest().unwrap()));}d.finish().unwrap();
  let mut e=Enc::new("kryptn/resource-state/v0");e.bytes(&config).u64(if case==0 {0}else{epoch}).u64(spent.len() as u64);
  for (key,value) in spent {e.bytes(&key).u64(if case==1 {0}else{value});}
  e.u64(if case==2 {0}else{reserved.len() as u64});if case!=2 {for (aud,key) in reserved {e.str(&aud).bytes(&key);}}
  j.append(&e.finish()).unwrap();drop(j);
  assert!(matches!(FencedResource::inspect_reconciliation(cfg(),&root,"tenant-a",&prior,50),Err(Reject::AnchorRollback)));std::fs::remove_dir_all(root).unwrap();
 }
}

#[test]
fn conflicting_retained_approval_evidence_refuses_retry() {
 use kryptn_core::durable::Journal;
 let (root,prior,_,_)=interrupted();let pending=FencedResource::inspect_reconciliation(cfg(),&root,"tenant-a",&prior,50).unwrap();
 let approval=RestoreAnchor::issue(&kp("root"),&pending.approval_context(),pending.proposed_state(),50);
 assert!(pending.approve_with_fault(&approval,50,true).is_err());
 let proof=std::fs::read_dir(&root).unwrap().map(|x|x.unwrap().path()).find(|x|x.file_name().unwrap().to_string_lossy().starts_with("reconciliation-")).unwrap();
 let (mut j,_)=Journal::open(&proof,false).unwrap();j.append(b"conflicting evidence").unwrap();drop(j);
 let pending=FencedResource::inspect_reconciliation(cfg(),&root,"tenant-a",&prior,50).unwrap();assert!(pending.approve(&approval,50).is_err());std::fs::remove_dir_all(root).unwrap();
}
#[test]
fn same_key_for_reference_and_customer_repair_is_not_independent_authority() {
 let root=path();let mut same=cfg();same.trust_root=same.anchor_key.clone();
 let mut r=FencedResource::create(same.clone(),&root,"tenant-a").unwrap();let (cap,a)=fixture();
 let prior=RestoreAnchor::issue(&kp("anchor"),&FencedResource::restore_context(&same,"tenant-a"),r.state_digest(),50);
 assert!(r.authorize_with_fault(&request(1),&[cap],50,&a,true).is_err());drop(r);
 assert!(FencedResource::inspect_reconciliation(same,&root,"tenant-a",&prior,50).is_err());std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn reference_must_still_be_fresh_when_customer_approval_is_applied() {
 let (root,prior,_,_)=interrupted();let pending=FencedResource::inspect_reconciliation(cfg(),&root,"tenant-a",&prior,50).unwrap();
 let approval=RestoreAnchor::issue(&kp("root"),&pending.approval_context(),pending.proposed_state(),151);
 assert!(matches!(pending.approve(&approval,151),Err(Reject::StaleAnchor)));std::fs::remove_dir_all(root).unwrap();
}
#[test]
fn blocked_head_is_not_an_interrupted_acknowledgement_repair() {
 use kryptn_core::{enc::{Enc,Dec,Encoder},durable::Journal,crypto::sha256};
 let (root,_,_,_)=interrupted();let (mut j,records)=Journal::open(&root.join("control.journal"),false).unwrap();
 let mut d=Dec::new(records.last().unwrap(),"kryptn/generation-head/v0").unwrap();let authority=d.str().unwrap();let config=d.digest().unwrap();let generation=d.u64().unwrap();let revision=d.u64().unwrap();let state=d.digest().unwrap();
 let mut e=Enc::new("kryptn/generation-head/v0");e.str(authority).bytes(&config).u64(generation).u64(revision+1).bytes(&state).bool(true);let bytes=e.finish();j.append(&bytes).unwrap();drop(j);
 let reference=RestoreAnchor::issue(&kp("anchor"),&FencedResource::restore_context(&cfg(),"tenant-a"),sha256(&bytes),50);
 assert!(matches!(FencedResource::inspect_reconciliation(cfg(),&root,"tenant-a",&reference,50),Err(Reject::RecoveryNotReady)));std::fs::remove_dir_all(root).unwrap();
}
