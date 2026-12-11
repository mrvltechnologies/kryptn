mod common;
use common::*;
use kryptn_core::{durable::Journal, model::*, resource::Resource, restore::RestoreAnchor, recovery::*, log::*, Reject};
use std::{path::PathBuf, sync::atomic::{AtomicU64,Ordering}, io::Write};
static NEXT:AtomicU64=AtomicU64::new(0);
fn path()->PathBuf { std::env::temp_dir().join(format!("kryptn-c4-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::SeqCst))) }
fn setup() -> (World,kryptn_core::crypto::Keypair,Capability,Anchor,Request) {
 let w=world(10,1);let actor=kp("actor");let cap=issue(&w.root,None,spec(&actor.public(),&["read"],"acct/",10,500,1)).unwrap();
 let a=anchor(&w,1,40,vec![],&[&actor.public()]);let req=make_request(&actor,intent("read","acct/1",1,1),vec![]);(w,actor,cap,a,req)
}
#[test]
fn journal_capacity_refusal_is_nonpoisoning_and_generation_export_never_overwrites() {
 let p=path();let q=path();let (mut j,_)=Journal::open_with_capacity(&p,true,48).unwrap();
 j.append(&[1;24]).unwrap(); assert_eq!(j.append(&[2;16]),Err(Reject::JournalFull));
 assert_eq!(j.usage().unwrap(),32);j.append(&[3;8]).unwrap();assert_eq!(j.usage().unwrap(),48);
 let next=j.checkpoint_to(&q,&[vec![4;8]]).unwrap();assert_eq!(next.usage().unwrap(),16);
 assert!(j.checkpoint_to(&q,&[]).is_err());assert!(Journal::open(&p,false).is_err());
 drop(next);drop(j);std::fs::remove_file(p).unwrap();std::fs::remove_file(q).unwrap();
}
#[test]
fn repeated_denials_do_not_fill_journal_and_full_commit_leaves_memory_at_durable_state() {
 let (w,actor,cap,a,req)=setup();let p=path();let r=Resource::create_persistent(w.res.config().clone(),&p).unwrap();
 // Persist the epoch, but no reservation.
 let wrong=make_request(&actor,intent("write","acct/1",1,1),vec![]);
 assert_eq!(r.authorize(&wrong,&[cap.clone()],50,&a),Err(Reject::OutOfScope));
 let before=r.journal_usage().unwrap().unwrap().0;
 for _ in 0..100 { assert_eq!(r.authorize(&wrong,&[cap.clone()],50,&a),Err(Reject::OutOfScope)); }
 assert_eq!(r.journal_usage().unwrap().unwrap().0,before);
 let bytes=std::fs::read(&p).unwrap();let mut start=0;let mut record=&bytes[..];
 while start<bytes.len() { let len=u64::from_be_bytes(bytes[start..start+8].try_into().unwrap()) as usize;record=&bytes[start..start+8+len];start+=8+len; }
 let capacity=r.journal_usage().unwrap().unwrap().1;let copies=(capacity-before)/(record.len() as u64);
 // Controlled external disk fill with valid redundant records; not a second authorised writer.
 let mut f=std::fs::OpenOptions::new().append(true).open(&p).unwrap();f.write_all(&record.repeat(copies as usize)).unwrap();f.sync_all().unwrap();drop(f);
 let digest=r.state_digest();assert_eq!(r.authorize(&req,&[cap.clone()],50,&a),Err(Reject::JournalFull));
 assert_eq!(r.spent(&cap.digest()),0);assert_eq!(r.state_digest(),digest);
 let q=path();assert_eq!(r.checkpoint_to(&q).unwrap(),digest);
 let next=Anchor::sign(&w.anchor_key,2,50,vec![cap.digest()],vec![(actor.public(),0)]);
 assert_eq!(r.authorize(&req,&[cap.clone()],50,&next),Err(Reject::JournalFull));
 assert_eq!(r.authorize(&req,&[cap.clone()],50,&a),Err(Reject::AnchorRollback));
 let q2=path();let restrictive=r.checkpoint_to(&q2).unwrap();drop(r);
 let recovered=Resource::open_persistent(w.res.config().clone(),&q2,restrictive).unwrap();
 assert_eq!(recovered.authorize(&req,&[cap.clone()],50,&a),Err(Reject::AnchorRollback));drop(recovered);
 // An earlier export is stale: only activate a generation against the latest external reference.
 assert!(Resource::open_persistent(w.res.config().clone(),&q,restrictive).is_err());
 for file in [p,q,q2] {std::fs::remove_file(file).unwrap();}
}
#[test]
fn signed_restore_checks_context_signature_future_expiry_and_exact_state_across_generations() {
 let (w,_,cap,a,req)=setup();let p=path();let q=path();let cfg=w.res.config().clone();
 let r=Resource::create_persistent(cfg.clone(),&p).unwrap();r.authorize(&req,&[cap.clone()],50,&a).unwrap();
 let digest=r.checkpoint_to(&q).unwrap();
 let reference=RestoreAnchor::issue(&w.anchor_key,"resource:resource-A",digest,50);
 let encoded=reference.to_bytes();let reference=RestoreAnchor::from_bytes(&encoded).unwrap();
 for now in [49,61] { assert!(matches!(Resource::open_anchored(cfg.clone(),&q,&reference,now),Err(Reject::StaleAnchor))); }
 let mut bad=reference.clone();bad.sig[0]^=1;assert!(Resource::open_anchored(cfg.clone(),&q,&bad,50).is_err());
 let bad=RestoreAnchor::issue(&w.anchor_key,"resource:another",digest,50);assert!(Resource::open_anchored(cfg.clone(),&q,&bad,50).is_err());
 let restored=Resource::open_anchored(cfg.clone(),&q,&reference,60).unwrap();
 assert_eq!(restored.authorize(&req,&[cap.clone()],50,&a),Err(Reject::Replay));drop(restored);
 let next=Anchor::sign(&w.anchor_key,2,50,vec![cap.digest()],vec![(cap.subject.clone(),0)]);
 assert_eq!(r.authorize(&req,&[cap.clone()],50,&next),Err(Reject::Revoked));
 let latest=RestoreAnchor::issue(&w.anchor_key,"resource:resource-A",r.state_digest(),50);
 assert!(matches!(Resource::open_anchored(cfg,&q,&latest,50),Err(Reject::AnchorRollback)));
 drop(r);std::fs::remove_file(p).unwrap();std::fs::remove_file(q).unwrap();
}
#[test]
fn recovery_arithmetic_and_preproposal_veto_fail_closed_without_panics() {
 let authority=kp("authority");let cust=kp("cust");let new=kp("new");
 let mut policy=RecoveryPolicy { custodians:vec![cust.public()],m:1,delay:30,notify_bound:10,react_bound:10,channels:2,authority:authority.public() };
 policy.notify_bound=u64::MAX;assert!(policy.validate().is_err());policy.notify_bound=10;
 let at=u64::MAX-10;let sigs=[custodian_sign(&cust,&new.public(),at)];assert!(Ceremony::propose(policy.clone(),new.public(),at,&sigs).is_err());
 let mut c=Ceremony::propose(policy,new.public(),100,&[custodian_sign(&cust,&new.public(),100)]).unwrap();
 assert_eq!(c.veto(99,&authority_veto(&authority,&new.public(),100)),Err(Reject::RecoveryNotReady));
 c.veto(100,&authority_veto(&authority,&new.public(),100)).unwrap();assert_eq!(c.execute(130),Err(Reject::RecoveryVetoed));
}
#[test]
fn cosigner_exact_fresh_restore_and_checkpoint_export_preserve_fork_memory() {
 let p=path();let q=path();let mut c=Cosigner::create_persistent(kp("cs"),&p).unwrap();let entries=vec![b"a".to_vec()];let cp=Checkpoint { size:1,head:head_of(&entries),time:10 };c.cosign(&cp,&entries).unwrap();
 let digest=c.checkpoint_to(&q).unwrap();let customer=kp("customer");let reference=RestoreAnchor::issue(&customer,"cosigner:log-a",digest,10);
 let mut next=Cosigner::open_anchored(kp("cs"),&q,&customer.public(),"log-a",&reference,20,10).unwrap();
 let fork=vec![b"b".to_vec()];assert_eq!(next.cosign(&Checkpoint { size:1,head:head_of(&fork),time:11 },&fork),Err(Reject::NotAnExtension));drop(next);
 assert!(Cosigner::open_anchored(kp("cs"),&q,&customer.public(),"log-a",&reference,21,10).is_err());
 assert!(Cosigner::open_anchored(kp("cs"),&q,&customer.public(),"log-b",&reference,20,10).is_err());
 drop(c);std::fs::remove_file(p).unwrap();std::fs::remove_file(q).unwrap();
}
#[test]
fn abrupt_child_process() {
 if let Some(p)=std::env::var_os("KRYPTN_C4_CRASH_PATH") {
  let (w,_,cap,a,req)=setup();let r=Resource::create_persistent(w.res.config().clone(),PathBuf::from(&p).as_path()).unwrap();r.authorize(&req,&[cap],50,&a).unwrap();
  std::fs::write(PathBuf::from(p).with_extension("reference"),r.state_digest()).unwrap();std::process::exit(0);
 }
}
#[test]
fn acknowledged_reservation_survives_exit_without_rust_destructors() {
 let p=path();let status=std::process::Command::new(std::env::current_exe().unwrap()).args(["--exact","abrupt_child_process"]).env("KRYPTN_C4_CRASH_PATH",&p).status().unwrap();assert!(status.success());
 let (w,_,cap,a,req)=setup();let digest=std::fs::read(p.with_extension("reference")).unwrap().try_into().unwrap();
 let r=Resource::open_persistent(w.res.config().clone(),&p,digest).unwrap();assert_eq!(r.authorize(&req,&[cap],50,&a),Err(Reject::Replay));drop(r);
 std::fs::remove_file(&p).unwrap();std::fs::remove_file(p.with_extension("reference")).unwrap();
}

#[test]
fn research_counterexample_two_live_generations_need_external_writer_fencing() {
 let (w,actor,cap,a,req)=setup();let p=path();let q=path();let cfg=w.res.config().clone();
 let live=Resource::create_persistent(cfg.clone(),&p).unwrap();live.authorize(&req,&[cap.clone()],50,&a).unwrap();
 let digest=live.checkpoint_to(&q).unwrap();
 let reference=RestoreAnchor::issue(&w.anchor_key,"resource:resource-A",digest,50);
 let copy=Resource::open_anchored(cfg,&q,&reference,50).unwrap();
 let pending=make_request(&actor,intent("read","acct/1",1,2),vec![]);
 // This deliberately violates the single-active-generation assumption. Export is not safe
 // activation: independent file locks cannot serialize reservations across different paths.
 assert!(live.authorize(&pending,&[cap.clone()],50,&a).is_ok());
 assert!(copy.authorize(&pending,&[cap],50,&a).is_ok());
 drop(copy);drop(live);std::fs::remove_file(p).unwrap();std::fs::remove_file(q).unwrap();
}
