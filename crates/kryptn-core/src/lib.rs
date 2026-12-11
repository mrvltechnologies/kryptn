//! KRYPTN Core developer preview (EXPERIMENTAL, NO SECURITY CLAIM).
//!
//! Nothing here is audited or formally verified; formal models are abstract and bounded and are not proofs of
//! this code. Encoding (`enc`) and the hash-chain log (`log`) are TEMPORARY stand-ins for the
//! provisional selections (deterministic CBOR/COSE and C2SP/RFC 9162 proofs).
#![forbid(unsafe_code)]

pub mod durable;
pub mod generation;
pub mod restore;
pub mod crypto;
pub mod enc;
pub mod error;
pub mod log;
pub mod model;
pub mod recovery;
pub mod release;
pub mod resource;

pub use error::Reject;

pub mod durable_recovery;
pub mod generations;
