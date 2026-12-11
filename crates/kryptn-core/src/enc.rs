//! TEMPORARY canonical encoding: fixed-order, length-prefixed, domain-separated, no optional
//! fields, no maps. Deterministic by construction. To be REPLACED by deterministic CBOR/COSE
//! (provisional) after specialist review. Not a format for external use.
//!
//! Abstraction boundary: every encoder in the crate goes
//! through [`Encoder`], and the crate-wide alias [`Enc`] names the active implementation. Every
//! decoder goes through [`Dec`], a bounds-checked reader that never panics and never allocates
//! based on an attacker-supplied length. The trait is a seam, NOT an approved interface: a CBOR/COSE
//! implementation may need a different shape (maps, tags) and this trait may change with it.
use crate::error::Reject;

/// Encoder seam. A replacement (deterministic CBOR) implements this trait and `Enc` is
/// re-pointed; call sites do not change unless the replacement needs a different shape.
pub trait Encoder: Sized {
    fn new(domain: &str) -> Self;
    fn u64(&mut self, v: u64) -> &mut Self;
    fn bytes(&mut self, b: &[u8]) -> &mut Self;
    fn str(&mut self, s: &str) -> &mut Self {
        self.bytes(s.as_bytes())
    }
    fn strs(&mut self, v: &[String]) -> &mut Self {
        self.u64(v.len() as u64);
        for s in v {
            self.str(s);
        }
        self
    }
    fn bool(&mut self, b: bool) -> &mut Self;
    fn finish(self) -> Vec<u8>;
}

/// The active encoder implementation (TEMPORARY).
pub type Enc = TempEnc;

pub struct TempEnc(Vec<u8>);

impl Encoder for TempEnc {
    fn new(domain: &str) -> Self {
        let mut e = TempEnc(Vec::new());
        e.str(domain);
        e
    }
    fn u64(&mut self, v: u64) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.0.extend_from_slice(&(b.len() as u64).to_be_bytes());
        self.0.extend_from_slice(b);
        self
    }
    fn bool(&mut self, b: bool) -> &mut Self {
        self.0.push(b as u8);
        self
    }
    fn finish(self) -> Vec<u8> {
        self.0
    }
}

/// Bounds-checked reader for the TEMPORARY encoding. Strict: booleans must be 0/1, strings must be
/// UTF-8, and callers must call [`Dec::finish`] so trailing bytes are refused (canonical form:
/// decode then re-encode reproduces the input exactly).
pub struct Dec<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Dec<'a> {
    /// Start reading; checks the leading domain-separation string.
    pub fn new(buf: &'a [u8], domain: &str) -> Result<Dec<'a>, Reject> {
        let mut d = Dec { buf, pos: 0 };
        if d.bytes()? != domain.as_bytes() {
            return Err(Reject::Malformed("wrong domain"));
        }
        Ok(d)
    }
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], Reject> {
        if n > self.remaining() {
            return Err(Reject::Malformed("truncated"));
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    pub fn u64(&mut self) -> Result<u64, Reject> {
        let s = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(s);
        Ok(u64::from_be_bytes(a))
    }
    pub fn bytes(&mut self) -> Result<&'a [u8], Reject> {
        let n = self.u64()?;
        let n = usize::try_from(n).map_err(|_| Reject::Malformed("length overflow"))?;
        self.take(n)
    }
    pub fn str(&mut self) -> Result<&'a str, Reject> {
        std::str::from_utf8(self.bytes()?).map_err(|_| Reject::Malformed("utf8"))
    }
    /// A count of items each at least `min_item` bytes long; refuses counts that cannot fit in the
    /// remaining input (prevents allocation driven by a lying length).
    pub fn count(&mut self, min_item: usize) -> Result<usize, Reject> {
        let n = self.u64()?;
        let n = usize::try_from(n).map_err(|_| Reject::Malformed("count overflow"))?;
        if min_item > 0 && n > self.remaining() / min_item {
            return Err(Reject::Malformed("count exceeds input"));
        }
        Ok(n)
    }
    pub fn strs(&mut self) -> Result<Vec<String>, Reject> {
        let n = self.count(8)?;
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            v.push(self.str()?.to_string());
        }
        Ok(v)
    }
    pub fn bool(&mut self) -> Result<bool, Reject> {
        match self.take(1)?[0] {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Reject::Malformed("bool")),
        }
    }
    pub fn digest(&mut self) -> Result<[u8; 32], Reject> {
        let b = self.bytes()?;
        <[u8; 32]>::try_from(b).map_err(|_| Reject::Malformed("digest length"))
    }
    /// Refuse trailing bytes.
    pub fn finish(self) -> Result<(), Reject> {
        if self.remaining() != 0 {
            return Err(Reject::Malformed("trailing bytes"));
        }
        Ok(())
    }
}
