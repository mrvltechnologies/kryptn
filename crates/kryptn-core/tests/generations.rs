mod common;
use common::*;
use kryptn_core::{generations::GenerationLedger,Reject};
#[test]
fn retirement_and_roundtrip_keep_a_strictly_increasing_reactivation_floor() {
 let key=kp("actor").public();let mut g=GenerationLedger::from_active(vec![(key.clone(),2)]).unwrap();assert!(!g.register(key.clone(),2).unwrap());assert!(g.retire(&key));assert!(!g.retire(&key));assert!(g.active().is_empty());
 let mut restored=GenerationLedger::from_bytes(&g.to_bytes()).unwrap();assert_eq!(restored.register(key.clone(),1),Err(Reject::StaleGeneration));assert_eq!(restored.register(key.clone(),2),Err(Reject::StaleGeneration));assert!(restored.register(key.clone(),3).unwrap());assert_eq!(restored.active(),vec![(key,3)]);
}
#[test]
fn maximum_generation_retirement_does_not_wrap_and_unrelated_keys_stay_active() {
 let key=kp("a").public();let other=kp("b").public();let mut g=GenerationLedger::from_active(vec![(key.clone(),u64::MAX),(other.clone(),0)]).unwrap();assert!(g.retire(&key));assert!(g.register(key,u64::MAX).is_err());assert_eq!(g.active(),vec![(other,0)]);
}
#[test]
fn malformed_duplicate_and_noncanonical_registry_records_are_refused() {
 use kryptn_core::enc::{Enc,Encoder};
 let k=kp("k").public();assert!(GenerationLedger::from_active(vec![(k.clone(),0),(k.clone(),0)]).is_err());
 let mut e=Enc::new("kryptn/generation-ledger/v0");e.u64(2);for _ in 0..2 {e.bytes(&k.0).u64(0).bool(true);}assert!(GenerationLedger::from_bytes(&e.finish()).is_err());assert!(GenerationLedger::from_bytes(&[0]).is_err());
 let mut keys=vec![kp("a").public(),kp("b").public()];keys.sort();keys.reverse();let mut e=Enc::new("kryptn/generation-ledger/v0");e.u64(2);for key in keys {e.bytes(&key.0).u64(0).bool(true);}assert!(GenerationLedger::from_bytes(&e.finish()).is_err());
}
