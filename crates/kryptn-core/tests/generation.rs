mod common;
use common::*;
use kryptn_core::{generation::FencedResource,model::*,restore::RestoreAnchor,resource::ResourceConfig,Reject};
use std::{path::{Path,PathBuf},sync::{Arc,Mutex,atomic::{AtomicU64,Ordering}},io::Write};
static NEXT:AtomicU64=AtomicU64::new(0);
fn path()->PathBuf {std::env::temp_dir().join(format!("kryptn-c5-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::SeqCst)))}
fn cfg()->ResourceConfig {world(100,1).res.config().clone()}
fn reference(r:&FencedResource)->RestoreAnchor {RestoreAnchor::issue(&kp("anchor"),&FencedResource::restore_context(&cfg(),"tenant-a"),r.state_digest(),50)}
fn fixture()->(Capability,Anchor) {let w=world(100,1);let actor=kp("actor");(issue(&w.root,None,spec(&actor.public(),&["read"],"acct/",10,500,1)).unwrap(),anchor(&w,1,40,vec![],&[&actor.public()]))}
fn request(n:u64)->Request {make_request(&kp("actor"),intent("read","acct/1",1,n),vec![])}
fn open(root:&Path,a:&RestoreAnchor)->Result<FencedResource,Reject> {FencedResource::open(cfg(),root,"tenant-a",a,50)}
#[test]
fn permanent_control_lock_and_retired_generation_prevent_two_active_generations() {
 let root=path();let mut r=FencedResource::create(cfg(),&root,"tenant-a").unwrap();let (cap,a)=fixture();
 r.authorize(&request(1),&[cap.clone()],50,&a).unwrap();let old_ref=reference(&r);
 let candidate=r.prepare_checkpoint().unwrap();assert_eq!(candidate.generation(),1);
 assert!(open(&root,&old_ref).is_err());r.activate(candidate).unwrap();assert_eq!(r.active_generation(),1);
 assert!(open(&root,&reference(&r)).is_err());
 assert_eq!(r.authorize(&request(1),&[cap.clone()],50,&a),Err(Reject::Replay));r.authorize(&request(2),&[cap.clone()],50,&a).unwrap();
 let latest=reference(&r);drop(r);
 assert!(matches!(FencedResource::open_generation(cfg(),&root,"tenant-a",0,&latest,50),Err(Reject::RetiredGeneration)));
 assert!(matches!(open(&root,&old_ref),Err(Reject::AnchorRollback)));
 let mut r=open(&root,&latest).unwrap();assert_eq!(r.spent(&cap.digest()),2);
 assert_eq!(r.authorize(&request(2),&[cap],50,&a),Err(Reject::Replay));assert!(root.join("generation-0.journal").is_file());drop(r);std::fs::remove_dir_all(root).unwrap();
}
#[test]
fn changed_head_invalidates_candidate_and_orphan_can_be_inspected_without_overwrite() {
 let root=path();let mut r=FencedResource::create(cfg(),&root,"tenant-a").unwrap();let (cap,a)=fixture();
 let stale=r.prepare_checkpoint().unwrap();let original=std::fs::read(root.join("generation-1.journal")).unwrap();
 r.authorize(&request(1),&[cap.clone()],50,&a).unwrap();assert_eq!(r.activate(stale),Err(Reject::AnchorRollback));
 let candidate=r.prepare_checkpoint().unwrap();assert_eq!(candidate.generation(),2);let latest=reference(&r);drop(r);
 let mut r=open(&root,&latest).unwrap();let candidate=r.inspect_candidate(2).unwrap();r.activate(candidate).unwrap();
 assert_eq!(std::fs::read(root.join("generation-1.journal")).unwrap(),original);
 assert_eq!(r.authorize(&request(1),&[cap],50,&a),Err(Reject::Replay));drop(r);std::fs::remove_dir_all(root).unwrap();
}
#[test]
fn crash_between_resource_commit_and_control_acknowledgement_fails_closed() {
 let root=path();let mut r=FencedResource::create(cfg(),&root,"tenant-a").unwrap();let (cap,a)=fixture();let prior=reference(&r);
 assert_eq!(r.authorize_with_fault(&request(1),&[cap.clone()],50,&a,true),Err(Reject::StorageUnavailable));
 assert_eq!(r.authorize(&request(2),&[cap],50,&a),Err(Reject::RecoveryNotReady));drop(r);
 assert!(matches!(open(&root,&prior),Err(Reject::AnchorRollback)));assert!(root.join("generation-0.journal").is_file());std::fs::remove_dir_all(root).unwrap();
}
#[test]
fn restore_reference_context_age_and_authentication_are_enforced() {
 let root=path();let r=FencedResource::create(cfg(),&root,"tenant-a").unwrap();let a=reference(&r);drop(r);
 assert!(FencedResource::open(cfg(),&root,"tenant-b",&a,50).is_err());
 assert!(FencedResource::open(cfg(),&root,"tenant-a",&a,151).is_err());
 let mut bad=a.clone();bad.sig[0]^=1;assert!(open(&root,&bad).is_err());assert!(open(&root,&a).is_ok());
 assert!(FencedResource::create(cfg(),&root,"tenant-a").is_err());std::fs::remove_dir_all(root).unwrap();
}
#[test]
fn shared_control_preserves_atomic_budget_under_concurrent_clients() {
 let root=path();let r=Arc::new(Mutex::new(FencedResource::create(cfg(),&root,"tenant-a").unwrap()));let (cap,a)=fixture();let accepted=AtomicU64::new(0);
 std::thread::scope(|s| {for worker in 0..8 {let r=&r;let cap=&cap;let a=&a;let count=&accepted;s.spawn(move|| {for n in 0..5 {if r.lock().unwrap().authorize(&request(1+worker*10+n),&[cap.clone()],50,a).is_ok() {count.fetch_add(1,Ordering::SeqCst);}}});}});
 assert_eq!(accepted.load(Ordering::SeqCst),10);assert_eq!(r.lock().unwrap().spent(&cap.digest()),10);drop(r);std::fs::remove_dir_all(root).unwrap();
}
#[test]
fn child_exit_or_lock_probe() {
 if let Some(root)=std::env::var_os("KRYPTN_C5_CRASH_ROOT") {
  let root=PathBuf::from(root);let mut r=FencedResource::create(cfg(),&root,"tenant-a").unwrap();let (cap,a)=fixture();r.authorize(&request(1),&[cap],50,&a).unwrap();let candidate=r.prepare_checkpoint().unwrap();
  assert_eq!(r.activate_with_fault(candidate,true),Err(Reject::StorageUnavailable));
  let mut f=std::fs::File::create(root.join("reference")).unwrap();f.write_all(&reference(&r).to_bytes()).unwrap();f.sync_all().unwrap();std::fs::File::open(&root).unwrap().sync_all().unwrap();std::process::exit(0);
 }
 if let Some(root)=std::env::var_os("KRYPTN_C5_LOCK_ROOT") {
  let root=PathBuf::from(root);let a=RestoreAnchor::from_bytes(&std::fs::read(root.join("reference")).unwrap()).unwrap();assert!(open(&root,&a).is_err());std::process::exit(0);
 }
}
#[test]
fn real_process_exit_after_head_switch_selects_only_new_generation() {
 let root=path();let status=std::process::Command::new(std::env::current_exe().unwrap()).args(["--exact","child_exit_or_lock_probe"]).env("KRYPTN_C5_CRASH_ROOT",&root).status().unwrap();assert!(status.success());
 let a=RestoreAnchor::from_bytes(&std::fs::read(root.join("reference")).unwrap()).unwrap();let mut r=open(&root,&a).unwrap();assert_eq!(r.active_generation(),1);let (cap,fresh)=fixture();assert_eq!(r.authorize(&request(1),&[cap],50,&fresh),Err(Reject::Replay));drop(r);std::fs::remove_dir_all(root).unwrap();
}
#[test]
fn another_process_cannot_open_control_while_owner_is_live() {
 let root=path();let r=FencedResource::create(cfg(),&root,"tenant-a").unwrap();std::fs::write(root.join("reference"),reference(&r).to_bytes()).unwrap();
 let status=std::process::Command::new(std::env::current_exe().unwrap()).args(["--exact","child_exit_or_lock_probe"]).env("KRYPTN_C5_LOCK_ROOT",&root).status().unwrap();assert!(status.success());drop(r);std::fs::remove_dir_all(root).unwrap();
}
#[test]
fn explicit_boundary_copying_the_entire_authority_directory_is_not_a_distributed_fence() {
 let root=path();let copy=path();let mut r=FencedResource::create(cfg(),&root,"tenant-a").unwrap();let a=reference(&r);
 std::fs::create_dir(&copy).unwrap();for f in ["control.journal","generation-0.journal"] {std::fs::copy(root.join(f),copy.join(f)).unwrap();}
 let mut clone=open(&copy,&a).unwrap();let (cap,fresh)=fixture();assert!(r.authorize(&request(1),&[cap.clone()],50,&fresh).is_ok());assert!(clone.authorize(&request(1),&[cap],50,&fresh).is_ok());
 drop(clone);drop(r);std::fs::remove_dir_all(root).unwrap();std::fs::remove_dir_all(copy).unwrap();
}

#[test]
fn authenticated_latest_reference_refuses_rolled_back_control_selecting_retired_file() {
 let root=path();let mut r=FencedResource::create(cfg(),&root,"tenant-a").unwrap();
 let previous=std::fs::read(root.join("control.journal")).unwrap();let c=r.prepare_checkpoint().unwrap();r.activate(c).unwrap();let (cap,a)=fixture();
 r.authorize(&request(1),&[cap],50,&a).unwrap();let latest=reference(&r);drop(r);
 std::fs::write(root.join("control.journal"),previous).unwrap();
 assert!(matches!(open(&root,&latest),Err(Reject::AnchorRollback)));std::fs::remove_dir_all(root).unwrap();
}
#[test]
fn explicitly_blocked_manifest_never_resumes_even_when_resource_file_matches() {
 use kryptn_core::{durable::Journal,enc::{Enc,Encoder},crypto::sha256};
 let root=path();let r=FencedResource::create(cfg(),&root,"tenant-a").unwrap();
 let bytes=std::fs::read(root.join("generation-0.journal")).unwrap();let len=u64::from_be_bytes(bytes[..8].try_into().unwrap()) as usize;let state=sha256(&bytes[8..8+len]);drop(r);
 let config=world(100,1).res.configuration_digest();let mut e=Enc::new("kryptn/generation-head/v0");
 e.str("tenant-a").bytes(&config).u64(0).u64(1).bytes(&state).bool(true);let blocked=e.finish();
 let (mut j,_)=Journal::open(&root.join("control.journal"),false).unwrap();j.append(&blocked).unwrap();drop(j);
 let a=RestoreAnchor::issue(&kp("anchor"),&FencedResource::restore_context(&cfg(),"tenant-a"),sha256(&blocked),50);
 assert!(matches!(open(&root,&a),Err(Reject::RecoveryNotReady)));std::fs::remove_dir_all(root).unwrap();
}
#[test]
fn newer_epoch_after_operations_fill_the_journal_persists_and_does_not_block_the_head() {
 // Review finding: one newer epoch at capacity used to block the head
 // permanently. Operations now leave a bounded margin reserved for restrictive epoch records.
 let root=path();let mut r=FencedResource::create(cfg(),&root,"tenant-a").unwrap();
 let w=world(100,1);let actor=kp("actor");
 let cap=issue(&w.root,None,spec(&actor.public(),&["read"],"acct/",1_000_000,500,1)).unwrap();
 let a=anchor(&w,1,40,vec![],&[&actor.public()]);
 let mut n=1;loop {match r.authorize(&request(n),&[cap.clone()],50,&a) {Ok(_)=>n+=1,Err(e)=>{assert_eq!(e,Reject::JournalFull);break}}}
 assert!(n>100);let spent=r.spent(&cap.digest());
 for epoch in 2..=1+kryptn_core::resource::EPOCH_RESERVE_RECORDS {
  let next=anchor(&w,epoch,45,vec![],&[&actor.public()]);
  r.observe_anchor(&next).unwrap();assert!(r.available().is_ok());assert_eq!(r.last_epoch(),epoch);
 }
 assert_eq!(r.has_reservation(&request(1).intent),Ok(true));
 assert_eq!(r.authorize(&request(n),&[cap.clone()],50,&anchor(&w,9,45,vec![],&[&actor.public()])),Err(Reject::JournalFull));
 assert_eq!(r.spent(&cap.digest()),spent);
 // Reserve exhausted: the original fail-closed block still applies (documented, not silently lost).
 let beyond=anchor(&w,10,45,vec![],&[&actor.public()]);
 assert_eq!(r.observe_anchor(&beyond),Err(Reject::JournalFull));assert_eq!(r.available(),Err(Reject::RecoveryNotReady));drop(r);
 std::fs::remove_dir_all(root).unwrap();
}
#[test]
fn reserved_epoch_survives_restart_and_checkpoint_restores_operation_capacity() {
 let root=path();let mut r=FencedResource::create(cfg(),&root,"tenant-a").unwrap();
 let w=world(100,1);let actor=kp("actor");
 let cap=issue(&w.root,None,spec(&actor.public(),&["read"],"acct/",1_000_000,500,1)).unwrap();
 let a=anchor(&w,1,40,vec![],&[&actor.public()]);
 let mut n=1;while r.authorize(&request(n),&[cap.clone()],50,&a).is_ok() {n+=1;}
 let next=anchor(&w,2,45,vec![],&[&actor.public()]);r.observe_anchor(&next).unwrap();
 let latest=reference(&r);drop(r);
 let mut r=open(&root,&latest).unwrap();assert_eq!(r.last_epoch(),2);
 assert_eq!(r.authorize(&request(1),&[cap.clone()],50,&a),Err(Reject::AnchorRollback));
 let candidate=r.prepare_checkpoint().unwrap();r.activate(candidate).unwrap();
 r.authorize(&request(n),&[cap.clone()],50,&next).unwrap();
 assert_eq!(r.authorize(&request(1),&[cap],50,&next),Err(Reject::Replay));drop(r);std::fs::remove_dir_all(root).unwrap();
}
#[test]
fn newer_epoch_carried_by_a_request_at_capacity_persists_and_keeps_the_head_usable() {
 // The usual delivery path: the newer anchor arrives inside a request while operations are at the
 // margin. The epoch is written into the margin, the operation is refused, the head stays usable.
 let root=path();let mut r=FencedResource::create(cfg(),&root,"tenant-a").unwrap();
 let w=world(100,1);let actor=kp("actor");
 let cap=issue(&w.root,None,spec(&actor.public(),&["read"],"acct/",1_000_000,500,1)).unwrap();
 let a=anchor(&w,1,40,vec![],&[&actor.public()]);
 let mut n=1;while r.authorize(&request(n),&[cap.clone()],50,&a).is_ok() {n+=1;}
 let spent=r.spent(&cap.digest());
 let next=anchor(&w,2,45,vec![],&[&actor.public()]);
 assert_eq!(r.authorize(&request(n),&[cap.clone()],50,&next),Err(Reject::JournalFull));
 assert_eq!(r.available(),Ok(()));assert_eq!(r.last_epoch(),2);assert_eq!(r.spent(&cap.digest()),spent);
 assert_eq!(r.authorize(&request(n),&[cap.clone()],50,&a),Err(Reject::AnchorRollback));
 let latest=reference(&r);drop(r);
 let mut r=open(&root,&latest).unwrap();assert_eq!(r.last_epoch(),2);
 let candidate=r.prepare_checkpoint().unwrap();r.activate(candidate).unwrap();
 r.authorize(&request(n),&[cap.clone()],50,&next).unwrap();
 assert_eq!(r.authorize(&request(1),&[cap],50,&next),Err(Reject::Replay));drop(r);std::fs::remove_dir_all(root).unwrap();
}
#[test]
fn epoch_that_cannot_be_written_even_into_the_margin_still_blocks_the_head() {
 // Disk filled outside the verifier (no margin left): memory keeps the restrictive epoch but is
 // ahead of the durable record, so the head must block (fail closed), never commit unblocked.
 let root=path();let mut r=FencedResource::create(cfg(),&root,"tenant-a").unwrap();let (cap,a)=fixture();
 r.authorize(&request(1),&[cap.clone()],50,&a).unwrap();
 let p=root.join("generation-0.journal");let (used,capacity)=(std::fs::metadata(&p).unwrap().len(),16_777_216u64);
 // Controlled external fill with zero-length framed records; not a second authorised writer.
 let mut f=std::fs::OpenOptions::new().append(true).open(&p).unwrap();f.write_all(&vec![0u8;((capacity-used)/8*8) as usize]).unwrap();f.sync_all().unwrap();drop(f);
 let w=world(100,1);let next=anchor(&w,2,45,vec![],&[&kp("actor").public()]);
 assert_eq!(r.observe_anchor(&next),Err(Reject::JournalFull));
 assert_eq!(r.available(),Err(Reject::RecoveryNotReady));drop(r);std::fs::remove_dir_all(root).unwrap();
}
