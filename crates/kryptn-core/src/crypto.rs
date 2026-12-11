//! Thin wrapper over the provisional provider (aws-lc-rs, Ed25519 + SHA-256). No primitives are
//! implemented here. A provider trait is deliberately NOT introduced yet (no premature
//! abstraction); agility fields are a spec item, see the spec's algorithm-agility requirement.
use aws_lc_rs::digest::{digest, SHA256};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};

pub type Digest = [u8; 32];

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PubKey(pub Vec<u8>);

pub struct Keypair {
    kp: Ed25519KeyPair,
}

impl Keypair {
    /// SYNTHETIC deterministic key from a 32-byte seed. For tests/demos only; never for real keys.
    pub fn from_synthetic_seed(label: &str) -> Keypair {
        let seed = sha256(format!("kryptn-synthetic-seed/{label}").as_bytes());
        Keypair { kp: Ed25519KeyPair::from_seed_unchecked(&seed).expect("32-byte seed") }
    }
    pub fn public(&self) -> PubKey {
        PubKey(self.kp.public_key().as_ref().to_vec())
    }
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.kp.sign(msg).as_ref().to_vec()
    }
}

pub fn verify(pk: &PubKey, msg: &[u8], sig: &[u8]) -> bool {
    UnparsedPublicKey::new(&ED25519, &pk.0).verify(msg, sig).is_ok()
}

pub fn sha256(data: &[u8]) -> Digest {
    let d = digest(&SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}
