//! Experimental customer-owned single-host authority directory. A stable control-file lock
//! fences all generations in THIS directory. No distributed/hostile-copy protection is claimed.
//! Activation is explicit; generations are never deleted or overwritten.
use crate::{crypto::{sha256,Digest},durable::Journal,enc::{Dec,Enc,Encoder},model::{Anchor,Capability,Request},resource::{Resource,ResourceConfig,Receipt},restore::RestoreAnchor,Reject};
use std::path::{Path,PathBuf};
#[derive(Clone)]
struct Head { authority:String, config:Digest, generation:u64, revision:u64, state:Digest, blocked:bool, recovery:Option<RootRecoveryBinding> }
fn encode(h:&Head)->Vec<u8> {
 let mut e=Enc::new(if h.recovery.is_some() {"kryptn/generation-head/v1"}else{"kryptn/generation-head/v0"});
 e.str(&h.authority).bytes(&h.config).u64(h.generation).u64(h.revision).bytes(&h.state).bool(h.blocked);if let Some(r)=&h.recovery {e.bytes(&r.bytes());}e.finish()
}
fn decode(bytes:&[u8])->Result<Head,Reject> {
 let enrolled=Dec::new(bytes,"kryptn/generation-head/v1").is_ok();
 let mut d=Dec::new(bytes,if enrolled {"kryptn/generation-head/v1"}else{"kryptn/generation-head/v0"})?;
 let h=Head {authority:d.str()?.into(),config:d.digest()?,generation:d.u64()?,revision:d.u64()?,state:d.digest()?,blocked:d.bool()?,recovery:if enrolled {Some(RootRecoveryBinding::decode(d.bytes()?)?)}else{None}};d.finish()?;Ok(h)
}
fn generation_path(root:&Path,generation:u64)->PathBuf {root.join(format!("generation-{generation}.journal"))}
/// Opaque, inspected checkpoint; a changed head invalidates the candidate.
#[derive(Clone,Debug)]
pub struct PreparedGeneration {generation:u64,revision:u64,state:Digest}
impl PreparedGeneration {pub fn generation(&self)->u64 {self.generation}}
pub struct FencedResource {
 root:PathBuf,
 control:Journal,
 resource:Resource,
 head:Head,
 digest:Digest,
 failed:bool,
}
impl FencedResource {
 pub fn create(cfg:ResourceConfig,root:&Path,authority:&str)->Result<Self,Reject> {
  if authority.is_empty() {return Err(Reject::Malformed("empty authority id"));}
  std::fs::create_dir(root).map_err(|_|Reject::StorageUnavailable)?;
  std::fs::File::open(root.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or(Path::new("."))).and_then(|f|f.sync_all()).map_err(|_|Reject::StorageUnavailable)?;
  let (mut control,_)=Journal::open(&root.join("control.journal"),true)?;
  let resource=Resource::create_persistent(cfg,&generation_path(root,0))?;
  let head=Head {authority:authority.into(),config:resource.configuration_digest(),generation:0,revision:0,state:resource.state_digest(),blocked:false,recovery:None};
  let bytes=encode(&head);control.append(&bytes)?;
  Ok(Self {root:root.into(),control,resource,head,digest:sha256(&bytes),failed:false})
 }
 pub fn restore_context(cfg:&ResourceConfig,authority:&str)->String {format!("fenced-resource:{}:{authority}",cfg.audience)}
 pub fn open(cfg:ResourceConfig,root:&Path,authority:&str,reference:&RestoreAnchor,now:u64)->Result<Self,Reject> {
  Self::resume(cfg,root,authority,None,reference,now)
 }
 /// Refuses stale/retired generation selection; paths are always derived from the control head.
 pub fn open_generation(cfg:ResourceConfig,root:&Path,authority:&str,generation:u64,reference:&RestoreAnchor,now:u64)->Result<Self,Reject> {
  Self::resume(cfg,root,authority,Some(generation),reference,now)
 }
 fn resume(cfg:ResourceConfig,root:&Path,authority:&str,requested:Option<u64>,reference:&RestoreAnchor,now:u64)->Result<Self,Reject> {
  reference.verify(&cfg.anchor_key,&Self::restore_context(&cfg,authority),now,cfg.max_anchor_staleness)?;
  // This lock remains held for the whole lifetime, including prepare/activation and operations.
  let (control,records)=Journal::open(&root.join("control.journal"),false)?;
  let bytes=records.last().ok_or(Reject::StorageUnavailable)?;
  if sha256(bytes)!=reference.state {return Err(Reject::AnchorRollback);}
  let head=decode(bytes)?;
  if head.authority!=authority {return Err(Reject::WrongAudience);}
  if head.blocked {return Err(Reject::RecoveryNotReady);}
  if requested.map_or(false,|g|g!=head.generation) {return Err(Reject::RetiredGeneration);}
  let resource=Resource::open_persistent(cfg,&generation_path(root,head.generation),head.state)?;
  if resource.configuration_digest()!=head.config {return Err(Reject::UntrustedRoot);}
  Ok(Self {root:root.into(),control,resource,head,digest:sha256(bytes),failed:false})
 }
 pub fn state_digest(&self)->Digest {self.digest}
 pub fn active_generation(&self)->u64 {self.head.generation}
 pub fn config(&self)->&ResourceConfig {self.resource.config()}
 pub fn spent(&self,cap:&Digest)->u64 {self.resource.spent(cap)}
 /// Read-only historical evidence: whether this exact intent (audience, operation, resource,
 /// amount, policy version and nonce) holds a replay reservation in the available, fenced head.
 /// Fails with `RecoveryNotReady` when the store is failed or blocked; an error means the outcome
 /// is UNKNOWN, not that no reservation exists. `true` grants nothing: replay protection still
 /// refuses a re-run, and it is not evidence that any downstream effect occurred.
 pub fn has_reservation(&self,intent:&crate::model::Intent)->Result<bool,Reject> {
  self.available()?;Ok(self.resource.has_reservation(intent))
 }
 /// Read-only availability check: `RecoveryNotReady` if this instance is failed or its head is
 /// blocked. Never clears failed or blocked state.
 pub fn available(&self)->Result<(),Reject> {if self.failed||self.head.blocked {Err(Reject::RecoveryNotReady)}else{Ok(())}}
 fn commit_head(&mut self,next:Head)->Result<(),Reject> {
  self.failed=true;let bytes=encode(&next);self.control.append(&bytes)?;
  self.head=next;self.digest=sha256(&bytes);self.failed=false;Ok(())
 }
 pub fn authorize(&mut self,request:&Request,chain:&[Capability],now:u64,anchor:&Anchor)->Result<Receipt,Reject> {
  self.authorize_with_fault(request,chain,now,anchor,false)
 }
 /// Synthetic fault seam: resource is durable, but control acknowledgement has not been written.
 /// No receipt is returned; reopening the mismatched pair fails closed, never rolls it back.
 #[doc(hidden)]
 pub fn authorize_with_fault(&mut self,request:&Request,chain:&[Capability],now:u64,anchor:&Anchor,fail_after_resource:bool)->Result<Receipt,Reject> {
  self.available()?;
  let result=self.resource.authorize(request,chain,now,anchor);
  let state=self.resource.state_digest();
  if fail_after_resource {self.failed=true;return Err(Reject::StorageUnavailable);}
  let blocked=matches!(&result,Err(Reject::StorageUnavailable)) || (matches!(&result,Err(Reject::JournalFull))&&state!=self.head.state&&!self.resource.durable_is_current());
  if state!=self.head.state || blocked {
   let mut next=self.head.clone();next.revision=next.revision.checked_add(1).ok_or(Reject::StorageUnavailable)?;
   next.state=state;next.blocked=blocked;self.commit_head(next)?;
  }
  if blocked {self.failed=true;}
  result
 }
 /// Restrictive epoch adoption through the fenced head (see `Resource::observe_anchor`).
 pub fn observe_anchor(&mut self,anchor:&Anchor)->Result<(),Reject> {
  self.available()?;
  let result=self.resource.observe_anchor(anchor);
  let state=self.resource.state_digest();
  let blocked=matches!(&result,Err(Reject::StorageUnavailable)) || (matches!(&result,Err(Reject::JournalFull))&&state!=self.head.state&&!self.resource.durable_is_current());
  if state!=self.head.state || blocked {
   let mut next=self.head.clone();next.revision=next.revision.checked_add(1).ok_or(Reject::StorageUnavailable)?;
   next.state=state;next.blocked=blocked;self.commit_head(next)?;
  }
  if blocked {self.failed=true;}
  result
 }
 pub fn last_epoch(&self)->u64 {self.resource.last_epoch()}
 pub fn prepare_checkpoint(&self)->Result<PreparedGeneration,Reject> {
  self.available()?;
  let mut generation=self.head.generation.checked_add(1).ok_or(Reject::StorageUnavailable)?;
  while generation_path(&self.root,generation).exists() {generation=generation.checked_add(1).ok_or(Reject::StorageUnavailable)?;}
  let state=self.resource.checkpoint_to(&generation_path(&self.root,generation))?;
  Ok(PreparedGeneration {generation,revision:self.head.revision,state})
 }
 /// Inspect an orphaned, previously prepared generation without activating or overwriting it.
 pub fn inspect_candidate(&self,generation:u64)->Result<PreparedGeneration,Reject> {
  self.available()?;
  if generation<=self.head.generation {return Err(Reject::RetiredGeneration);}
  let candidate=Resource::open_persistent(self.config().clone(),&generation_path(&self.root,generation),self.head.state)?;
  drop(candidate);Ok(PreparedGeneration {generation,revision:self.head.revision,state:self.head.state})
 }
 pub fn activate(&mut self,candidate:PreparedGeneration)->Result<(),Reject> {self.activate_with_fault(candidate,false)}
 /// Synthetic crash seam after the durable head switch. Restart selects only the new generation.
 #[doc(hidden)]
 pub fn activate_with_fault(&mut self,candidate:PreparedGeneration,fail_after_head:bool)->Result<(),Reject> {
  self.available()?;
  if candidate.generation<=self.head.generation {return Err(Reject::RetiredGeneration);}
  if candidate.revision!=self.head.revision || candidate.state!=self.resource.state_digest() {return Err(Reject::AnchorRollback);}
  let replacement=Resource::open_persistent(self.config().clone(),&generation_path(&self.root,candidate.generation),candidate.state)?;
  let mut next=self.head.clone();next.generation=candidate.generation;next.state=candidate.state;
  next.revision=next.revision.checked_add(1).ok_or(Reject::StorageUnavailable)?;
  self.commit_head(next)?;
  if fail_after_head {self.failed=true;return Err(Reject::StorageUnavailable);}
  self.resource=replacement;Ok(())
 }
}


/// Locked diagnostic/reconciliation session; exposes no operation-authorisation method.
/// Requires the current head reference AND an independently held customer-root approval.
/// Does not replace a root, clear blocked/torn state, or reconcile external business effects.
pub struct Reconciliation { pending:FencedResource, reference:RestoreAnchor }
impl Reconciliation {
 pub fn proposed_state(&self)->Digest {self.pending.resource.state_digest()}
 pub fn approval_context(&self)->String {
  self_context(&self.pending)
 }
 /// Recheck current locked state, preserve the exact signed approval, then advance the head.
 pub fn approve(self,approval:&RestoreAnchor,now:u64)->Result<FencedResource,Reject> {self.approve_with_fault(approval,now,false)}
 /// Synthetic interruption after durable evidence, before the head acknowledgement.
 #[doc(hidden)]
 pub fn approve_with_fault(mut self,approval:&RestoreAnchor,now:u64,fail_after_evidence:bool)->Result<FencedResource,Reject> {
  let r=&mut self.pending;
  self.reference.verify(&r.config().anchor_key,&FencedResource::restore_context(r.config(),&r.head.authority),now,r.config().max_anchor_staleness)?;
  approval.verify(&r.config().trust_root,&self_context(r),now,r.config().max_anchor_staleness)?;
  if approval.state!=r.resource.state_digest() {return Err(Reject::AnchorRollback);}
  let proof=approval.to_bytes();
  let proof_path=r.root.join(format!("reconciliation-{}.journal",hex_digest(&sha256(&proof))));
  // Retrying an interrupted audit write may reuse only exactly the same complete evidence.
  if proof_path.exists() {
   let (_audit,records)=Journal::open(&proof_path,false)?;
   if records!=vec![proof.clone()] {return Err(Reject::StorageUnavailable);}
  } else {
   let (mut audit,_)=Journal::open(&proof_path,true)?;audit.append(&proof)?;
  }
  if fail_after_evidence {return Err(Reject::StorageUnavailable);}
  let mut next=r.head.clone();next.state=approval.state;
  next.revision=next.revision.checked_add(1).ok_or(Reject::StorageUnavailable)?;
  r.commit_head(next)?;
  Ok(self.pending)
 }
}
fn self_context(r:&FencedResource)->String {
 let mut e=Enc::new("kryptn/fenced-reconciliation-context/v0");
 e.str(&r.head.authority).bytes(&r.head.config).bytes(&r.digest).u64(r.head.generation).u64(r.head.revision);
 format!("fenced-reconciliation:{}",hex_digest(&sha256(&e.finish())))
}
fn hex_digest(d:&Digest)->String {d.iter().map(|b|format!("{b:02x}")).collect()}
impl FencedResource {
 /// Inspect only an intact resource journal that conservatively extends its committed head.
 /// Holds the permanent control/resource locks until approval or drop. No automatic resume.
 pub fn inspect_reconciliation(cfg:ResourceConfig,root:&Path,authority:&str,reference:&RestoreAnchor,now:u64)->Result<Reconciliation,Reject> {
  reference.verify(&cfg.anchor_key,&Self::restore_context(&cfg,authority),now,cfg.max_anchor_staleness)?;
  if cfg.trust_root==cfg.anchor_key {return Err(Reject::UnsoundPolicy("reconciliation roles require distinct keys"));}
  let (control,records)=Journal::open(&root.join("control.journal"),false)?;
  let bytes=records.last().ok_or(Reject::StorageUnavailable)?;
  if sha256(bytes)!=reference.state {return Err(Reject::AnchorRollback);}
  let head=decode(bytes)?;
  if head.authority!=authority {return Err(Reject::WrongAudience);}
  if head.blocked {return Err(Reject::RecoveryNotReady);}
  let resource=Resource::open_extension(cfg,&generation_path(root,head.generation),head.state)?;
  if resource.configuration_digest()!=head.config {return Err(Reject::UntrustedRoot);}
  Ok(Reconciliation {pending:Self {root:root.into(),control,resource,head,digest:sha256(bytes),failed:true},reference:reference.clone()})
 }
}


use crate::{crypto::PubKey,durable_recovery::{DurableRecovery,policy_digest},recovery::RecoveryPolicy};
/// One-shot, pre-established recovery policy. Enrollment requires the existing customer root;
/// installation also requires the independent customer's configured migration approver.
#[derive(Clone)]
pub struct RootRecoveryBinding {policy:Digest,authority:PubKey,reference:PubKey,approver:PubKey}
impl RootRecoveryBinding {
 pub fn new(policy:&RecoveryPolicy,reference:PubKey,approver:PubKey)->Result<Self,Reject> {
  let digest=policy_digest(policy)?;
  if reference.0.len()!=32||approver.0.len()!=32||reference==approver||reference==policy.authority||approver==policy.authority||policy.custodians.contains(&reference)||policy.custodians.contains(&approver) {return Err(Reject::UnsoundPolicy("root migration roles"));}
  Ok(Self {policy:digest,authority:policy.authority.clone(),reference,approver})
 }
 fn bytes(&self)->Vec<u8> {let mut e=Enc::new("kryptn/root-recovery-binding/v0");e.bytes(&self.policy).bytes(&self.authority.0).bytes(&self.reference.0).bytes(&self.approver.0);e.finish()}
 fn decode(bytes:&[u8])->Result<Self,Reject> {let mut d=Dec::new(bytes,"kryptn/root-recovery-binding/v0")?;let value=Self {policy:d.digest()?,authority:PubKey(d.bytes()?.into()),reference:PubKey(d.bytes()?.into()),approver:PubKey(d.bytes()?.into())};d.finish()?;Ok(value)}
 pub fn digest(&self)->Digest {sha256(&self.bytes())}
}
/// Opaque prepared export. It cannot install a root without final source/decision/customer checks.
pub struct RootMigration {source:Digest,generation:u64,state:Digest,new_root:PubKey,decision:Digest}
impl RootMigration {
 pub fn generation(&self)->u64 {self.generation}
 pub fn proposed_state(&self)->Digest {self.state}
 fn digest(&self)->Digest {let mut e=Enc::new("kryptn/root-migration-plan/v0");e.bytes(&self.source).u64(self.generation).bytes(&self.state).bytes(&self.new_root.0).bytes(&self.decision);sha256(&e.finish())}
 pub fn approval_state(&self)->Digest {self.digest()}
 pub fn approval_context(&self)->String {format!("fenced-root-install:{}",hex_digest(&self.digest()))}
}
impl FencedResource {
 pub fn recovery_enrollment_context(&self,binding:&RootRecoveryBinding)->String {let mut e=Enc::new("kryptn/recovery-enrollment/v0");e.bytes(&self.digest).bytes(&binding.digest());format!("fenced-recovery-enroll:{}",hex_digest(&sha256(&e.finish())))}
 pub fn enroll_recovery(&mut self,binding:RootRecoveryBinding,approval:&RestoreAnchor,now:u64)->Result<(),Reject> {
  self.available()?;
  if self.head.recovery.is_some()||binding.authority!=self.config().trust_root||binding.reference!=self.config().anchor_key {return Err(Reject::UnsoundPolicy("recovery enrollment binding"));}
  approval.verify(&self.config().trust_root,&self.recovery_enrollment_context(&binding),now,self.config().max_anchor_staleness)?;
  if approval.state!=binding.digest() {return Err(Reject::AnchorRollback);}
  self.retain_evidence("enrollment",&approval.to_bytes())?;
  let mut next=self.head.clone();next.recovery=Some(binding);next.revision=next.revision.checked_add(1).ok_or(Reject::StorageUnavailable)?;self.commit_head(next)
 }
 fn retain_evidence(&self,kind:&str,bytes:&[u8])->Result<(),Reject> {
  let path=self.root.join(format!("{kind}-{}.journal",hex_digest(&sha256(bytes))));
  if path.exists() {let (_audit,records)=Journal::open(&path,false)?;if records!=vec![bytes.to_vec()] {return Err(Reject::StorageUnavailable);}}
  else {let (mut audit,_)=Journal::open(&path,true)?;audit.append(bytes)?;}Ok(())
 }
 fn verify_root_decision(&self,decision:&DurableRecovery,reference:&RestoreAnchor,now:u64)->Result<(),Reject> {
  self.available()?;
  let binding=self.head.recovery.as_ref().ok_or(Reject::RecoveryNotReady)?;let q=decision.request();
  decision.completed_evidence(reference,now,self.config().max_anchor_staleness)?;
  if q.successor_binding().is_some()||q.source_state()!=self.digest||q.audience()!=self.config().audience||q.policy_digest()!=binding.policy||decision.veto_authority()!=&binding.authority||binding.authority!=self.config().trust_root||q.reference_key()!=&binding.reference {return Err(Reject::UntrustedRoot);}
  if self.resource.state_digest()!=self.head.state {return Err(Reject::AnchorRollback);}Ok(())
 }
 pub fn prepare_root_migration(&self,decision:&DurableRecovery,reference:&RestoreAnchor,now:u64)->Result<RootMigration,Reject> {
  self.verify_root_decision(decision,reference,now)?;
  let mut generation=self.head.generation.checked_add(1).ok_or(Reject::StorageUnavailable)?;
  while generation_path(&self.root,generation).exists() {generation=generation.checked_add(1).ok_or(Reject::StorageUnavailable)?;}
  let new_root=decision.request().new_root().clone();let state=self.resource.checkpoint_with_root(new_root.clone(),&generation_path(&self.root,generation))?;
  Ok(RootMigration {source:self.digest,generation,state,new_root,decision:decision.state_digest()})
 }
 pub fn install_root(&mut self,plan:RootMigration,decision:&DurableRecovery,reference:&RestoreAnchor,approval:&RestoreAnchor,now:u64)->Result<(),Reject> {self.install_root_with_fault(plan,decision,reference,approval,now,0)}
 /// Synthetic failure windows: 1 after evidence, 2 after committed head. Never reverts state.
 #[doc(hidden)]
 pub fn install_root_with_fault(&mut self,plan:RootMigration,decision:&DurableRecovery,reference:&RestoreAnchor,approval:&RestoreAnchor,now:u64,fault:u8)->Result<(),Reject> {
  self.verify_root_decision(decision,reference,now)?;
  if plan.source!=self.digest||plan.decision!=decision.state_digest()||plan.new_root!=*decision.request().new_root()||plan.generation<=self.head.generation {return Err(Reject::AnchorRollback);}
  let binding=self.head.recovery.as_ref().ok_or(Reject::RecoveryNotReady)?;
  approval.verify(&binding.approver,&plan.approval_context(),now,self.config().max_anchor_staleness)?;
  if approval.state!=plan.approval_state() {return Err(Reject::AnchorRollback);}
  let mut cfg=self.config().clone();cfg.trust_root=plan.new_root.clone();
  let replacement=Resource::open_persistent(cfg,&generation_path(&self.root,plan.generation),plan.state)?;
  let mut evidence=Enc::new("kryptn/root-install-evidence/v0");evidence.bytes(&self.digest).bytes(&decision.completed_evidence(reference,now,self.config().max_anchor_staleness)?).bytes(&approval.to_bytes());self.retain_evidence("root-install",&evidence.finish())?;
  if fault==1 {return Err(Reject::StorageUnavailable);}
  let mut next=self.head.clone();next.config=replacement.configuration_digest();next.generation=plan.generation;next.state=plan.state;next.revision=next.revision.checked_add(1).ok_or(Reject::StorageUnavailable)?;
  self.commit_head(next)?;
  if fault==2 {self.failed=true;return Err(Reject::StorageUnavailable);}
  self.resource=replacement;Ok(())
 }
}

impl FencedResource {
 /// Exact customer approval context for a completed, delayed successor-policy decision.
 pub fn recovery_rollover_context(&self,next:&RootRecoveryBinding,decision:&DurableRecovery)->String {
  let mut e=Enc::new("kryptn/recovery-rollover-approval/v0");e.bytes(&self.digest).bytes(&next.digest()).bytes(&decision.state_digest());
  format!("fenced-recovery-rollover:{}",hex_digest(&sha256(&e.finish())))
 }
 /// Replace only recovery governance, after root installation. Old policy/proofs remain in
 /// the append-only head/evidence history. No data authority or budget is granted.
 pub fn rollover_recovery(&mut self,next:RootRecoveryBinding,decision:&DurableRecovery,reference:&RestoreAnchor,approval:&RestoreAnchor,now:u64)->Result<(),Reject> {
  self.available()?;
  let old=self.head.recovery.as_ref().ok_or(Reject::RecoveryNotReady)?;let q=decision.request();
  decision.completed_evidence(reference,now,self.config().max_anchor_staleness)?;
  if old.authority==self.config().trust_root||next.authority!=self.config().trust_root||next.reference!=self.config().anchor_key||q.new_root()!=&self.config().trust_root||q.successor_binding()!=Some(next.digest())||q.source_state()!=self.digest||q.audience()!=self.config().audience||q.policy_digest()!=old.policy||decision.custody_policy_authority()!=&old.authority||q.reference_key()!=&old.reference {return Err(Reject::UntrustedRoot);}
  if self.resource.state_digest()!=self.head.state {return Err(Reject::AnchorRollback);}
  approval.verify(&old.approver,&self.recovery_rollover_context(&next,decision),now,self.config().max_anchor_staleness)?;
  if approval.state!=next.digest() {return Err(Reject::AnchorRollback);}
  let mut proof=Enc::new("kryptn/recovery-rollover-evidence/v0");proof.bytes(&self.digest).bytes(&next.bytes()).bytes(&decision.completed_evidence(reference,now,self.config().max_anchor_staleness)?).bytes(&approval.to_bytes());
  self.retain_evidence("recovery-rollover",&proof.finish())?;
  let mut head=self.head.clone();head.recovery=Some(next);head.revision=head.revision.checked_add(1).ok_or(Reject::StorageUnavailable)?;
  self.commit_head(head)
 }
}
