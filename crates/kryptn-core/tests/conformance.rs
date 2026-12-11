//! Conformance runner: consumes the language-neutral vectors in `<repo>/tests/conformance/*.json`.
//!
//! TEMPORARY-ENCODING CAVEAT: the vectors are scenario descriptions (keys by label, capabilities by
//! field values). They deliberately contain NO wire bytes or signatures, so they do not depend on the
//! temporary `enc`/`log` formats; but the behaviours they pin are those of the current stand-ins
//! and WILL be revised when the provisional deterministic CBOR/COSE encoding and C2SP/RFC 9162 proofs land.
//! Passing these vectors is not a security claim and not interoperability evidence.
mod common;
use common::*;
use kryptn_core::crypto::{Keypair, PubKey};
use kryptn_core::error::Reject;
use kryptn_core::log::*;
use kryptn_core::model::*;
use kryptn_core::recovery::*;
use kryptn_core::resource::*;
use std::collections::HashMap;

// ---- minimal JSON (non-negative integers only; vectors never use floats/negatives) -------------
#[derive(Debug, Clone)]
enum J {
    Null,
    Bool(bool),
    Num(u64),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}
struct P<'a> {
    b: &'a [u8],
    i: usize,
}
impl<'a> P<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len() && (self.b[self.i] as char).is_ascii_whitespace() {
            self.i += 1;
        }
    }
    fn eat(&mut self, c: u8) {
        self.ws();
        assert_eq!(self.b[self.i], c, "json: expected {:?} at byte {}", c as char, self.i);
        self.i += 1;
    }
    fn val(&mut self) -> J {
        self.ws();
        match self.b[self.i] {
            b'{' => {
                self.i += 1;
                let mut v = vec![];
                self.ws();
                if self.b[self.i] == b'}' {
                    self.i += 1;
                    return J::Obj(v);
                }
                loop {
                    let k = match self.val() {
                        J::Str(s) => s,
                        _ => panic!("json: key must be string"),
                    };
                    self.eat(b':');
                    v.push((k, self.val()));
                    self.ws();
                    if self.b[self.i] == b',' {
                        self.i += 1;
                    } else {
                        self.eat(b'}');
                        return J::Obj(v);
                    }
                }
            }
            b'[' => {
                self.i += 1;
                let mut v = vec![];
                self.ws();
                if self.b[self.i] == b']' {
                    self.i += 1;
                    return J::Arr(v);
                }
                loop {
                    v.push(self.val());
                    self.ws();
                    if self.b[self.i] == b',' {
                        self.i += 1;
                    } else {
                        self.eat(b']');
                        return J::Arr(v);
                    }
                }
            }
            b'"' => {
                self.i += 1;
                let mut s = String::new();
                while self.b[self.i] != b'"' {
                    if self.b[self.i] == b'\\' {
                        self.i += 1;
                        s.push(match self.b[self.i] {
                            b'n' => '\n',
                            b't' => '\t',
                            c => c as char,
                        });
                    } else {
                        s.push(self.b[self.i] as char);
                    }
                    self.i += 1;
                }
                self.i += 1;
                J::Str(s)
            }
            b't' => {
                self.i += 4;
                J::Bool(true)
            }
            b'f' => {
                self.i += 5;
                J::Bool(false)
            }
            b'n' => {
                self.i += 4;
                J::Null
            }
            c if c.is_ascii_digit() => {
                let st = self.i;
                while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                    self.i += 1;
                }
                J::Num(std::str::from_utf8(&self.b[st..self.i]).unwrap().parse().expect("json number"))
            }
            c => panic!("json: unexpected {:?} at {}", c as char, self.i),
        }
    }
}
fn parse(s: &str) -> J {
    let mut p = P { b: s.as_bytes(), i: 0 };
    let v = p.val();
    p.ws();
    assert_eq!(p.i, s.len(), "json: trailing data");
    v
}
impl J {
    fn get(&self, k: &str) -> Option<&J> {
        match self {
            J::Obj(v) => v.iter().find(|(a, _)| a == k).map(|(_, v)| v),
            _ => None,
        }
    }
    fn s(&self) -> &str {
        match self {
            J::Str(s) => s,
            o => panic!("expected string, got {o:?}"),
        }
    }
    fn n(&self) -> u64 {
        match self {
            J::Num(n) => { assert!(*n <= 9_007_199_254_740_991, "large integers must use decimal strings"); *n },
            J::Str(s) => {
                assert!(!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0')), "noncanonical u64");
                s.parse().expect("decimal u64 out of range")
            },
            o => panic!("expected number, got {o:?}"),
        }
    }
    fn arr(&self) -> &[J] {
        match self {
            J::Arr(a) => a,
            o => panic!("expected array, got {o:?}"),
        }
    }
    fn strs(&self) -> Vec<String> {
        self.arr().iter().map(|x| x.s().to_string()).collect()
    }
    fn gs(&self, k: &str) -> &str {
        self.get(k).unwrap_or_else(|| panic!("missing {k}")).s()
    }
    fn gn(&self, k: &str, d: u64) -> u64 {
        self.get(k).map(|x| x.n()).unwrap_or(d)
    }
    fn gb(&self, k: &str, d: bool) -> bool {
        match self.get(k) {
            Some(J::Bool(b)) => *b,
            None => d,
            o => panic!("expected bool, got {o:?}"),
        }
    }
}

fn reject_name(r: &Reject) -> String {
    let s = format!("{:?}", r);
    s.split('(').next().unwrap().to_string()
}
fn check(expect: &str, got: Result<String, Reject>, ctx: &str) {
    match (&got, expect) {
        (Ok(_), "ok") => {}
        (Ok(v), e) if v == e => {}
        (Err(r), e) if reject_name(r) == e => {}
        _ => panic!("{ctx}: expected {expect}, got {got:?}"),
    }
}
fn is_reject_name(e: &str) -> bool {
    !matches!(e, "ok" | "Included" | "Undetermined" | "Omitted")
}

// ---- resource vectors ----------------------------------------------------------------------------------
fn resource_vector(v: &J) {
    let id = v.gs("id");
    let cfgj = v.get("config");
    let cg = |k: &str, d: u64| cfgj.map(|c| c.gn(k, d)).unwrap_or(d);
    let wit = [("w0", "d1"), ("w1", "d2"), ("w2", "d1")];
    let cfg = ResourceConfig {
        audience: "resource-A".into(),
        policy_version: 1,
        trust_root: kp("root").public(),
        anchor_key: kp("anchor").public(),
        max_depth: cg("max_depth", 4) as usize,
        max_anchor_staleness: cg("max_anchor_staleness", 100),
        approval_required_ops: cfgj.and_then(|c| c.get("approval_required_ops")).map(|a| a.strs()).unwrap_or_else(|| vec!["pay".into()]),
        witnesses: wit.iter().map(|(w, d)| WitnessReg { witness: kp(w).public(), domain: d.to_string() }).collect(),
        quorum_domains: cg("quorum_domains", 2) as usize,
    };
    let res = Resource::new(cfg);
    // build the (possibly tree-shaped, possibly non-conforming) capability list with unchecked issuance
    let mut caps: Vec<Capability> = vec![];
    let mut subjects: Vec<(String, u64)> = vec![];
    for (idx, c) in v.get("chain").expect("chain").arr().iter().enumerate() {
        let parent = match c.get("parent") {
            None if idx == 0 => None,
            None => Some(caps[idx - 1].clone()),
            Some(J::Str(s)) if s == "none" => None,
            Some(J::Str(s)) if s == "fake" => None, // handled below
            Some(J::Num(n)) => Some(caps[*n as usize].clone()),
            o => panic!("{id}: bad parent {o:?}"),
        };
        let issuer = kp(c.gs("issuer"));
        let spec = CapSpec {
            subject: kp(c.gs("subject")).public(),
            ops: c.get("ops").unwrap().strs(),
            resource_prefix: c.gs("prefix").to_string(),
            budget: c.gn("budget", 0),
            not_after: c.gn("not_after", 0),
            generation: c.gn("generation", 0),
            executor: c.gb("executor", false),
            serial: c.gn("serial", idx as u64 + 1),
        };
        let mut cap = issue_unchecked(&issuer, parent.as_ref(), spec);
        if matches!(c.get("parent"), Some(J::Str(s)) if s == "fake") {
            // root link that claims a parent that is not in the chain: re-sign over the claim
            let mut spec2 = CapSpec { subject: cap.subject.clone(), ops: cap.ops.clone(), resource_prefix: cap.resource_prefix.clone(), budget: cap.budget, not_after: cap.not_after, generation: cap.generation, executor: cap.executor, serial: cap.serial };
            spec2.serial = cap.serial;
            let phantom = issue_unchecked(&kp("root"), None, CapSpec { subject: kp("phantom").public(), ops: vec!["read".into()], resource_prefix: "".into(), budget: 1, not_after: 1, generation: 0, executor: false, serial: 999 });
            cap = issue_unchecked(&issuer, Some(&phantom), spec2);
        }
        subjects.push((c.gs("subject").to_string(), cap.generation));
        caps.push(cap);
    }
    let polarity = v.gs("polarity");
    let mut any_reject = false;
    let mut epoch_default = 1;
    for (si, st) in v.get("steps").expect("steps").arr().iter().enumerate() {
        let ctx = format!("{id} step {si} ({})", v.gs("desc"));
        let now = st.gn("now", 50);
        let use_chain: Vec<usize> = st.get("use_chain").map(|a| a.arr().iter().map(|x| x.n() as usize).collect()).unwrap_or_else(|| (0..caps.len()).collect());
        let chain: Vec<Capability> = use_chain.iter().map(|&i| caps[i].clone()).collect();
        let requester = st.get("requester").map(|r| r.s().to_string()).unwrap_or_else(|| subjects[*use_chain.last().unwrap()].0.clone());
        let ij = st.get("intent").expect("intent");
        let intent = Intent {
            audience: ij.get("audience").map(|x| x.s().to_string()).unwrap_or("resource-A".into()),
            op: ij.gs("op").into(),
            resource: ij.gs("resource").into(),
            policy_version: ij.gn("policy_version", 1),
            amount: ij.gn("amount", 1),
            nonce: ij.gn("nonce", 1),
        };
        let with = |base: &Intent, o: &J| Intent {
            audience: o.get("audience").map(|x| x.s().to_string()).unwrap_or(base.audience.clone()),
            op: o.get("op").map(|x| x.s().to_string()).unwrap_or(base.op.clone()),
            resource: o.get("resource").map(|x| x.s().to_string()).unwrap_or(base.resource.clone()),
            policy_version: o.gn("policy_version", base.policy_version),
            amount: o.gn("amount", base.amount),
            nonce: o.gn("nonce", base.nonce),
        };
        let appr_intent = st.get("approvals_for").map(|o| with(&intent, o)).unwrap_or(intent.clone());
        let approvals: Vec<Approval> = st.get("approvals").map(|a| a.strs()).unwrap_or_default().iter().map(|w| approve(&kp(w), &appr_intent)).collect();
        let sig_intent = st.get("request_signed_for").map(|o| with(&intent, o)).unwrap_or(intent.clone());
        let rk = kp(&requester);
        let signed = make_request(&rk, sig_intent, vec![]);
        let req = Request { intent: intent.clone(), approvals, requester_sig: signed.requester_sig };
        let anj = st.get("anchor");
        let ag = |k: &str, d: u64| anj.map(|a| a.gn(k, d)).unwrap_or(d);
        let revoked: Vec<_> = anj.and_then(|a| a.get("revoked")).map(|r| r.arr().iter().map(|x| caps[x.n() as usize].digest()).collect()).unwrap_or_default();
        let gens: Vec<(PubKey, u64)> = match anj.and_then(|a| a.get("generations")) {
            Some(J::Obj(o)) => o.iter().map(|(k, g)| (kp(k).public(), g.n())).collect(),
            _ => subjects.iter().map(|(s, g)| (kp(s).public(), *g)).collect(),
        };
        let signer: Keypair = kp(anj.and_then(|a| a.get("signed_by")).map(|s| s.s()).unwrap_or("anchor"));
        let anchor = Anchor::sign(&signer, ag("epoch", epoch_default), ag("time", now.saturating_sub(10)), revoked, gens);
        epoch_default = 1;
        let expect = st.gs("expect");
        any_reject |= is_reject_name(expect);
        let got = res.authorize(&req, &chain, now, &anchor).map(|_| "ok".to_string());
        check(expect, got, &ctx);
        if let Some(exp_spent) = st.get("spent_after") {
            for (ci, amount) in exp_spent.arr().iter().map(|p| (p.arr()[0].n() as usize, p.arr()[1].n())) {
                assert_eq!(res.spent(&caps[ci].digest()), amount, "{ctx}: spent of chain[{ci}]");
            }
        }
    }
    match polarity {
        "positive" => assert!(!any_reject, "{id}: positive vector expects a refusal"),
        "negative" => assert!(any_reject, "{id}: negative vector has no refusal step"),
        p => panic!("{id}: bad polarity {p}"),
    }
}

// ---- checkpoint / log vectors ----------------------------------------------------------------------------
fn ents(j: &J) -> Vec<Vec<u8>> {
    j.strs().into_iter().map(|s| s.into_bytes()).collect()
}
fn checkpoint_vector(v: &J) {
    let id = v.gs("id");
    let pj = v.get("policy");
    let policy = pj.map(|p| CosignerPolicy { cosigners: p.get("cosigners").unwrap().strs().iter().map(|l| kp(l).public()).collect(), k: p.gn("k", 1) as usize, f: p.gn("f", 0) as usize });
    let mut cosigners: HashMap<String, Cosigner> = HashMap::new();
    let mut last_sig: HashMap<String, (Checkpoint, (PubKey, Vec<u8>))> = HashMap::new();
    let mut last_accepted: Option<Checkpoint> = None;
    let mut any_reject = false;
    for (si, st) in v.get("steps").unwrap().arr().iter().enumerate() {
        let ctx = format!("{id} step {si} ({})", v.gs("desc"));
        let expect = st.gs("expect");
        any_reject |= is_reject_name(expect) || expect == "Omitted";
        let got: Result<String, Reject> = match st.gs("op") {
            "policy" => {
                let p = CosignerPolicy { cosigners: (0..st.gn("n", 0)).map(|i| kp(&format!("pol{i}")).public()).collect(), k: st.gn("k", 0) as usize, f: st.gn("f", 0) as usize };
                p.validate().map(|_| "ok".into())
            }
            "cosign" => {
                let label = st.gs("cosigner").to_string();
                let entries = ents(st.get("entries").unwrap());
                let claim = st.get("claim_entries").map(ents).unwrap_or(entries.clone());
                let cp = Checkpoint { size: claim.len() as u64, head: head_of(&claim), time: st.gn("time", 1) };
                let c = cosigners.entry(label.clone()).or_insert_with(|| Cosigner::new(kp(&label)));
                match c.cosign(&cp, &entries) {
                    Ok(sig) => {
                        last_sig.insert(label, (cp, sig));
                        Ok("ok".into())
                    }
                    Err(e) => Err(e),
                }
            }
            "cosigner_reset" => {
                // models a cosigner that lost its state (restart/restore without anchor)
                let label = st.gs("cosigner").to_string();
                cosigners.insert(label.clone(), Cosigner::new(kp(&label)));
                Ok("ok".into())
            }
            "accept" => {
                let entries = ents(st.get("entries").unwrap());
                let cp = Checkpoint { size: entries.len() as u64, head: head_of(&entries), time: st.gn("time", 1) };
                let sigs: Vec<(PubKey, Vec<u8>)> = st.get("signers").unwrap().strs().iter().filter_map(|l| last_sig.get(l).filter(|(c, _)| *c == cp).map(|(_, s)| s.clone())).collect();
                let r = accept_checkpoint(policy.as_ref().expect("policy"), &CosignedCheckpoint { cp: cp.clone(), sigs }, last_accepted.as_ref());
                if r.is_ok() {
                    last_accepted = Some(cp);
                }
                r.map(|_| "ok".into())
            }
            "promise" => {
                let entries = ents(st.get("entries").unwrap());
                let cp = CosignedCheckpoint { cp: Checkpoint { size: entries.len() as u64, head: head_of(&entries), time: st.gn("cp_time", 0) }, sigs: vec![] };
                let mut p = Promise::issue(&kp("operator"), st.gs("entry").as_bytes(), st.gn("deadline", 0));
                if st.gb("tamper_deadline", false) {
                    p.deadline += 1;
                }
                let check_against = st.get("check_entries").map(ents).unwrap_or(entries);
                check_promise(&p, &cp, &check_against).map(|i| format!("{:?}", i))
            }
            o => panic!("{ctx}: unknown op {o}"),
        };
        check(expect, got, &ctx);
    }
    match v.gs("polarity") {
        "positive" => assert!(!any_reject, "{id}: positive vector expects a refusal"),
        "negative" => assert!(any_reject, "{id}: negative vector has no refusal"),
        p => panic!("{id}: bad polarity {p}"),
    }
}

// ---- recovery vectors ----------------------------------------------------------------------------------------------
fn recovery_vector(v: &J) {
    let id = v.gs("id");
    let pj = v.get("policy").unwrap();
    let cust: Vec<Keypair> = (0..pj.gn("custodians", 5)).map(|i| kp(&format!("cust{i}"))).collect();
    let policy = RecoveryPolicy { custodians: cust.iter().map(|k| k.public()).collect(), m: pj.gn("m", 3) as usize, delay: pj.gn("delay", 50), notify_bound: pj.gn("notify", 10), react_bound: pj.gn("react", 20), channels: pj.gn("channels", 2) as usize, authority: kp("authority").public() };
    let new_root = kp("proposed-root").public();
    let mut cer: Option<Ceremony> = None;
    let mut propose_time = 0;
    let mut any_reject = false;
    for (si, st) in v.get("steps").unwrap().arr().iter().enumerate() {
        let ctx = format!("{id} step {si} ({})", v.gs("desc"));
        let expect = st.gs("expect");
        any_reject |= is_reject_name(expect);
        let got: Result<String, Reject> = match st.gs("op") {
            "validate" => policy.validate().map(|_| "ok".into()),
            "propose" => {
                let now = st.gn("now", 100);
                propose_time = now;
                let sigs: Vec<(PubKey, Vec<u8>)> = st
                    .get("signers")
                    .unwrap()
                    .arr()
                    .iter()
                    .map(|s| match s {
                        J::Num(i) => custodian_sign(&cust[*i as usize], &new_root, now),
                        J::Str(l) => custodian_sign(&kp(l), &new_root, now),
                        o => panic!("bad signer {o:?}"),
                    })
                    .collect();
                match Ceremony::propose(policy.clone(), new_root.clone(), now, &sigs) {
                    Ok(c) => {
                        cer = Some(c);
                        Ok("ok".into())
                    }
                    Err(e) => Err(e),
                }
            }
            "veto" => {
                let by = st.gs("by");
                let sig = authority_veto(&kp(by), &new_root, propose_time);
                cer.as_mut().expect("ceremony").veto(st.gn("now", 0), &sig).map(|_| "ok".into())
            }
            "execute" => cer.as_ref().expect("ceremony").execute(st.gn("now", 0)).map(|r| {
                assert_eq!(r, new_root, "{ctx}: executed root differs from proposal");
                "ok".into()
            }),
            o => panic!("{ctx}: unknown op {o}"),
        };
        check(expect, got, &ctx);
    }
    match v.gs("polarity") {
        "positive" => assert!(!any_reject, "{id}: positive vector expects a refusal"),
        "negative" => assert!(any_reject, "{id}: negative vector has no refusal"),
        p => panic!("{id}: bad polarity {p}"),
    }
}

#[test]
fn conformance_vectors_pass() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/conformance");
    let mut files: Vec<_> = std::fs::read_dir(&dir).expect("tests/conformance missing").filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.extension().map_or(false, |x| x == "json")).collect();
    files.sort();
    assert!(files.len() >= 8, "expected >= 8 vector files, found {}", files.len());
    let (mut total, mut pos, mut neg) = (0, 0, 0);
    let mut ids = std::collections::HashSet::new();
    for f in &files {
        let doc = parse(&std::fs::read_to_string(f).unwrap());
        assert!(doc.gs("encoding_caveat").contains("TEMPORARY"), "{}: vector file must carry the temporary-encoding caveat", f.display());
        for v in doc.get("vectors").unwrap().arr() {
            assert!(ids.insert(v.gs("id").to_string()), "duplicate vector id {}", v.gs("id"));
            match doc.gs("kind") {
                "resource" => resource_vector(v),
                "checkpoint" => checkpoint_vector(v),
                "recovery" => recovery_vector(v),
                k => panic!("unknown kind {k}"),
            }
            total += 1;
            if v.gs("polarity") == "positive" { pos += 1 } else { neg += 1 }
        }
    }
    println!("conformance: {total} vectors ({pos} positive, {neg} negative) in {} files", files.len());
    assert!(pos >= 10 && neg >= 30);
}

#[test]
fn portable_u64_schema_preserves_boundaries_and_refuses_ambiguous_values() {
    assert_eq!(parse("\"9007199254740993\"").n(), 9_007_199_254_740_993);
    assert_eq!(parse("\"18446744073709551615\"").n(), u64::MAX);
    for input in ["9007199254740992", "\"18446744073709551616\"", "\"01\"", "\"+1\"", "\"-1\"", "\"1.0\"", "\"\""] {
        assert!(std::panic::catch_unwind(|| parse(input).n()).is_err(), "accepted {input}");
    }
}
