//! Generic monotone key-generation registry. Persist/authenticate these bytes together with
//! the published anchor; omission of inactive entries loses anti-resurrection protection.
use crate::{crypto::PubKey,enc::{Enc,Dec,Encoder},Reject};
use std::collections::BTreeMap;
#[derive(Clone,Default)]
pub struct GenerationLedger {entries:BTreeMap<PubKey,(u64,bool)>}
impl GenerationLedger {
 pub fn from_active(keys:Vec<(PubKey,u64)>)->Result<Self,Reject> {
  let mut entries=BTreeMap::new();for (key,generation) in keys {if key.0.len()!=32||entries.insert(key,(generation,true)).is_some() {return Err(Reject::Malformed("generation registry"));}}Ok(Self {entries})
 }
 pub fn register(&mut self,key:PubKey,generation:u64)->Result<bool,Reject> {
  if key.0.len()!=32 {return Err(Reject::Malformed("generation key"));}
  if let Some((floor,active))=self.entries.get(&key) {
   if generation<*floor||(!active&&generation<=*floor) {return Err(Reject::StaleGeneration);}
   if *active&&generation==*floor {return Ok(false);}
  }
  self.entries.insert(key,(generation,true));Ok(true)
 }
 pub fn retire(&mut self,key:&PubKey)->bool {
  if let Some((_,active))=self.entries.get_mut(key) {let changed=*active;*active=false;changed}else{false}
 }
 pub fn active(&self)->Vec<(PubKey,u64)> {self.entries.iter().filter(|(_,(_,active))|*active).map(|(k,(g,_))|(k.clone(),*g)).collect()}
 pub fn to_bytes(&self)->Vec<u8> {let mut e=Enc::new("kryptn/generation-ledger/v0");e.u64(self.entries.len() as u64);for (key,(generation,active)) in &self.entries {e.bytes(&key.0).u64(*generation).bool(*active);}e.finish()}
 pub fn from_bytes(bytes:&[u8])->Result<Self,Reject> {
  let mut d=Dec::new(bytes,"kryptn/generation-ledger/v0")?;let mut entries=BTreeMap::new();
  for _ in 0..d.count(24)? {let key=PubKey(d.bytes()?.to_vec());let generation=d.u64()?;let active=d.bool()?;if key.0.len()!=32||entries.insert(key,(generation,active)).is_some() {return Err(Reject::Malformed("generation registry"));}}
  d.finish()?;let ledger=Self {entries};if ledger.to_bytes()!=bytes {return Err(Reject::Malformed("noncanonical generation registry"));}Ok(ledger)
 }
}
