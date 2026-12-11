//! Experimental external restore reference, separate from the state file. Freshness alone does
//! not establish latestness: the customer reference service MUST return its latest state.
use crate::{crypto::{Digest, Keypair, PubKey, verify}, enc::{Enc, Dec, Encoder}, Reject};
#[derive(Clone, Debug)]
pub struct RestoreAnchor {
    pub context: String,
    pub state: Digest,
    pub time: u64,
    pub sig: Vec<u8>,
}
impl RestoreAnchor {
    fn body(&self) -> Vec<u8> {
        let mut e=Enc::new("kryptn/restore-reference/v0");
        e.str(&self.context).bytes(&self.state).u64(self.time); e.finish()
    }
    pub fn issue(key: &Keypair, context: &str, state: Digest, time: u64) -> Self {
        let mut a=Self { context:context.into(), state, time, sig:vec![] }; a.sig=key.sign(&a.body()); a
    }
    pub fn verify(&self, key: &PubKey, context: &str, now: u64, max_age: u64) -> Result<(), Reject> {
        if self.context != context { return Err(Reject::WrongAudience); }
        if !verify(key, &self.body(), &self.sig) { return Err(Reject::BadSignature("restore reference")); }
        if now < self.time || now-self.time > max_age { return Err(Reject::StaleAnchor); }
        Ok(())
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut e=Enc::new("kryptn/restore-reference-wire/v0"); e.bytes(&self.body()).bytes(&self.sig); e.finish()
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Reject> {
        let mut d=Dec::new(bytes,"kryptn/restore-reference-wire/v0")?;
        let mut body=Dec::new(d.bytes()?,"kryptn/restore-reference/v0")?;
        let context=body.str()?.into(); let state=body.digest()?; let time=body.u64()?; body.finish()?;
        let sig=d.bytes()?.to_vec(); d.finish()?; Ok(Self { context,state,time,sig })
    }
}
