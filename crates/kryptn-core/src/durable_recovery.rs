//! Experimental policy-bound durable recovery decision, not resource/root-state migration.
//! One trusted local journal, independent latest reference, temporary encodings. No keys stored.
use crate::{crypto::{sha256,verify,Digest,Keypair,PubKey},enc::{Enc,Dec,Encoder},durable::Journal,recovery::RecoveryPolicy,restore::RestoreAnchor,Reject};
use std::{path::Path,collections::HashSet};
pub fn policy_digest(p:&RecoveryPolicy)->Result<Digest,Reject> {
 p.validate()?;
 let unique:HashSet<_>=p.custodians.iter().collect();
 if unique.len()!=p.custodians.len()||p.custodians.iter().any(|k|k.0.len()!=32)||p.authority.0.len()!=32||p.custodians.contains(&p.authority) {return Err(Reject::UnsoundPolicy("recovery role keys"));}
 let mut e=Enc::new("kryptn/recovery-policy/v0");e.u64(p.custodians.len() as u64);
 for k in &p.custodians {e.bytes(&k.0);}
 e.u64(p.m as u64).u64(p.delay).u64(p.notify_bound).u64(p.react_bound).u64(p.channels as u64).bytes(&p.authority.0);Ok(sha256(&e.finish()))
}
#[derive(Clone,Debug)]
pub struct RecoveryRequest {id:String,audience:String,source:Digest,policy:Digest,reference_key:PubKey,new_root:PubKey,proposed_at:u64,ready_at:u64,successor_binding:Option<Digest>}
impl RecoveryRequest {
 pub fn new(policy:&RecoveryPolicy,id:&str,audience:&str,source:Digest,reference_key:PubKey,new_root:PubKey,proposed_at:u64)->Result<Self,Reject> {
  let digest=policy_digest(policy)?;
  if id.is_empty()||audience.is_empty()||new_root.0.len()!=32||reference_key.0.len()!=32||new_root==policy.authority||new_root==reference_key||reference_key==policy.authority||policy.custodians.contains(&reference_key)||policy.custodians.contains(&new_root) {return Err(Reject::UnsoundPolicy("recovery request roles/context"));}
  let ready_at=proposed_at.checked_add(policy.delay).ok_or(Reject::UnsoundPolicy("recovery deadline overflow"))?;
  Ok(Self {id:id.into(),audience:audience.into(),source,policy:digest,reference_key,new_root,proposed_at,ready_at,successor_binding:None})
 }
 /// Delayed old-custodian approval of an exact successor binding after root installation.
 /// The already installed root, rather than superseded authority, holds the veto.
 pub fn for_policy_rollover(policy:&RecoveryPolicy,id:&str,audience:&str,source:Digest,reference_key:PubKey,current_root:PubKey,successor_binding:Digest,proposed_at:u64)->Result<Self,Reject> {
  let mut q=Self::new(policy,id,audience,source,reference_key,current_root,proposed_at)?;
  q.successor_binding=Some(successor_binding);Ok(q)
 }
 pub fn successor_binding(&self)->Option<Digest> {self.successor_binding}
 pub fn digest(&self)->Digest {sha256(&self.body())}
 fn body(&self)->Vec<u8> {
  let mut e=Enc::new(if self.successor_binding.is_some() {"kryptn/bound-recovery-request/v1"}else{"kryptn/bound-recovery-request/v0"});e.str(&self.id).str(&self.audience).bytes(&self.source).bytes(&self.policy).bytes(&self.reference_key.0).bytes(&self.new_root.0).u64(self.proposed_at).u64(self.ready_at);if let Some(binding)=self.successor_binding {e.bytes(&binding);}e.finish()
 }
 fn veto_message(&self)->Vec<u8> {let mut e=Enc::new("kryptn/bound-recovery-veto/v0");e.bytes(&self.digest());e.finish()}
 pub fn approve(&self,key:&Keypair)->(PubKey,Vec<u8>) {(key.public(),key.sign(&self.body()))}
 pub fn veto(&self,key:&Keypair)->Vec<u8> {key.sign(&self.veto_message())}
 pub fn audience(&self)->&str {&self.audience}
 pub fn reference_key(&self)->&PubKey {&self.reference_key}
 pub fn policy_digest(&self)->Digest {self.policy}
 pub fn ready_at(&self)->u64 {self.ready_at}
 pub fn source_state(&self)->Digest {self.source}
 pub fn new_root(&self)->&PubKey {&self.new_root}
 pub fn restore_context(&self)->String {format!("durable-recovery:{}",self.digest().iter().map(|b|format!("{b:02x}")).collect::<String>())}
 fn validate(&self,policy:&RecoveryPolicy)->Result<(),Reject> {
  let mut rebuilt=Self::new(policy,&self.id,&self.audience,self.source,self.reference_key.clone(),self.new_root.clone(),self.proposed_at)?;
  rebuilt.successor_binding=self.successor_binding;
  if rebuilt.body()!=self.body() {return Err(Reject::UnsoundPolicy("recovery policy/request mismatch"));}Ok(())
 }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum RecoveryPhase {Pending,Vetoed,Completed}
#[derive(Clone)]
struct Record {phase:RecoveryPhase,time:u64,approvals:Vec<(PubKey,Vec<u8>)>,veto:Vec<u8>}
fn encode(q:&RecoveryRequest,r:&Record)->Vec<u8> {
 let mut e=Enc::new("kryptn/durable-recovery-state/v0");e.bytes(&q.digest()).u64(r.phase as u64).u64(r.time).u64(r.approvals.len() as u64);
 for (pk,sig) in &r.approvals {e.bytes(&pk.0).bytes(sig);}
 e.bytes(&r.veto);e.finish()
}
fn decode(q:&RecoveryRequest,bytes:&[u8])->Result<Record,Reject> {
 let mut d=Dec::new(bytes,"kryptn/durable-recovery-state/v0")?;
 if d.digest()?!=q.digest() {return Err(Reject::WrongAudience);}
 let phase=match d.u64()? {0=>RecoveryPhase::Pending,1=>RecoveryPhase::Vetoed,2=>RecoveryPhase::Completed,_=>return Err(Reject::Malformed("recovery phase"))};
 let time=d.u64()?;let mut approvals=vec![];
 for _ in 0..d.count(16)? {approvals.push((PubKey(d.bytes()?.to_vec()),d.bytes()?.to_vec()));}
 let veto=d.bytes()?.to_vec();d.finish()?;Ok(Record {phase,time,approvals,veto})
}
fn validate_record(p:&RecoveryPolicy,q:&RecoveryRequest,r:&Record)->Result<(),Reject> {
 q.validate(p)?;
 let mut distinct=HashSet::new();
 for (key,sig) in &r.approvals {
  if !p.custodians.contains(key)||!distinct.insert(key)||!verify(key,&q.body(),sig) {return Err(Reject::BadSignature("recovery approval"));}
 }
 if distinct.len()<p.m {return Err(Reject::RecoveryInsufficientCustodians);}
 match r.phase {
  RecoveryPhase::Pending=>if r.time!=q.proposed_at||!r.veto.is_empty() {return Err(Reject::Malformed("pending recovery"));},
  RecoveryPhase::Vetoed=>if r.time<q.proposed_at||r.time>=q.ready_at||!verify(if q.successor_binding.is_some() {&q.new_root}else{&p.authority},&q.veto_message(),&r.veto) {return Err(Reject::BadSignature("recovery veto"));},
  RecoveryPhase::Completed=>if r.time<q.ready_at||!r.veto.is_empty() {return Err(Reject::RecoveryNotReady);},
 }Ok(())
}
/// Durable decision only. Completion does not change a resource, clear reservations or install
/// a root. Caller must use a separately reviewed exact-source-state migration procedure.
pub struct DurableRecovery {journal:Journal,policy:RecoveryPolicy,request:RecoveryRequest,record:Record,digest:Digest,failed:bool}
impl DurableRecovery {
 pub fn create(path:&Path,policy:RecoveryPolicy,request:RecoveryRequest,approvals:Vec<(PubKey,Vec<u8>)>)->Result<Self,Reject> {
  let record=Record {phase:RecoveryPhase::Pending,time:request.proposed_at,approvals,veto:vec![]};validate_record(&policy,&request,&record)?;
  let (mut journal,_)=Journal::open(path,true)?;let bytes=encode(&request,&record);journal.append(&bytes)?;
  Ok(Self {journal,policy,request,record,digest:sha256(&bytes),failed:false})
 }
 pub fn open(path:&Path,policy:RecoveryPolicy,request:RecoveryRequest,reference:&RestoreAnchor,now:u64,max_age:u64)->Result<Self,Reject> {
  request.validate(&policy)?;reference.verify(&request.reference_key,&request.restore_context(),now,max_age)?;
  let (journal,records)=Journal::open(path,false)?;let bytes=records.last().ok_or(Reject::StorageUnavailable)?;
  if sha256(bytes)!=reference.state {return Err(Reject::AnchorRollback);}
  let record=decode(&request,bytes)?;validate_record(&policy,&request,&record)?;
  Ok(Self {journal,policy,request,record,digest:sha256(bytes),failed:false})
 }
 pub fn state_digest(&self)->Digest {self.digest}
 pub fn phase(&self)->RecoveryPhase {self.record.phase}
 pub fn request(&self)->&RecoveryRequest {&self.request}
 fn transition(&mut self,next:Record)->Result<(),Reject> {
  if self.failed {return Err(Reject::StorageUnavailable);}
  validate_record(&self.policy,&self.request,&next)?;let bytes=encode(&self.request,&next);
  self.failed=true;self.journal.append(&bytes)?;self.record=next;self.digest=sha256(&bytes);self.failed=false;Ok(())
 }
 pub fn veto(&mut self,now:u64,sig:&[u8])->Result<(),Reject> {
  if self.failed {return Err(Reject::StorageUnavailable);}
  if self.record.phase!=RecoveryPhase::Pending {return Err(Reject::RecoveryNotReady);}
  let mut next=self.record.clone();next.phase=RecoveryPhase::Vetoed;next.time=now;next.veto=sig.into();self.transition(next)
 }
 pub fn complete(&mut self,now:u64)->Result<PubKey,Reject> {
  if self.failed {return Err(Reject::StorageUnavailable);}
  if self.record.phase==RecoveryPhase::Vetoed {return Err(Reject::RecoveryVetoed);}
  if now<self.request.ready_at {return Err(Reject::RecoveryNotReady);}
  if self.record.phase!=RecoveryPhase::Completed {let mut next=self.record.clone();next.phase=RecoveryPhase::Completed;next.time=now;self.transition(next)?;}
  Ok(self.request.new_root.clone())
 }
}

impl DurableRecovery {
 pub fn veto_authority(&self)->&PubKey {if self.request.successor_binding.is_some() {&self.request.new_root}else{&self.policy.authority}}
 pub fn custody_policy_authority(&self)->&PubKey {&self.policy.authority}
 /// Fresh authenticated completed evidence; a decision alone is not installed authority.
 pub fn completed_evidence(&self,reference:&RestoreAnchor,now:u64,max_age:u64)->Result<Vec<u8>,Reject> {
  if self.failed {return Err(Reject::StorageUnavailable);}
  if self.record.phase!=RecoveryPhase::Completed||now<self.record.time {return Err(Reject::RecoveryNotReady);}
  validate_record(&self.policy,&self.request,&self.record)?;
  reference.verify(&self.request.reference_key,&self.request.restore_context(),now,max_age)?;
  if reference.state!=self.digest {return Err(Reject::AnchorRollback);}
  let mut e=Enc::new("kryptn/completed-recovery-evidence/v0");e.bytes(&self.request.body()).bytes(&encode(&self.request,&self.record)).bytes(&reference.to_bytes());Ok(e.finish())
 }
}
