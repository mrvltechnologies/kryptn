//! Property and fuzz-style tests (std only, deterministic xorshift PRNG, fixed seeds).
//! These are bounded random searches, NOT proofs and NOT coverage-guided fuzzing. Reproduce a
//! failure by re-running: the seed and case index are printed in the assertion message.
mod common;
use common::*;
use kryptn_core::crypto::{Keypair, PubKey};
use kryptn_core::error::Reject;
use kryptn_core::log::*;
use kryptn_core::model::*;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

const OPS: [&str; 4] = ["read", "write", "pay", "delegate"];
const PREFIXES: [&str; 5] = ["a/", "a/b/", "a/b/c/", "x/", ""];
const RESOURCES: [&str; 6] = ["a/1", "a/b/2", "a/b/c/3", "x/4", "z/5", "a"];

fn rand_spec(r: &mut Rng, subject: &PubKey, serial: u64) -> CapSpec {
    let nops = 1 + r.below(3) as usize;
    let mut ops: Vec<String> = Vec::new();
    for _ in 0..nops {
        let o = r.pick(&OPS).to_string();
        if !ops.contains(&o) {
            ops.push(o);
        }
    }
    CapSpec { subject: subject.clone(), ops, resource_prefix: r.pick(&PREFIXES).to_string(), budget: r.below(21), not_after: 50 + r.below(101), generation: 0, executor: r.chance(1, 4), serial }
}


/// A child spec derived from `p` that is mostly (not always) attenuated.
fn derive_spec(r: &mut Rng, p: &Capability, subject: &PubKey, serial: u64) -> CapSpec {
    let mut ops: Vec<String> = p.ops.iter().filter(|_| r.chance(3, 4)).cloned().collect();
    if ops.is_empty() {
        ops.push(p.ops[0].clone());
    }
    if r.chance(1, 8) {
        ops.push(r.pick(&OPS).to_string()); // may widen
        ops.dedup();
    }
    let executor = p.executor || r.chance(1, 5);
    if executor && !r.chance(1, 8) {
        ops.retain(|o| !AUTHORITY_OPS.contains(&o.as_str()));
        if ops.is_empty() {
            ops.push("read".into());
        }
    }
    let widen = r.chance(1, 8);
    CapSpec {
        subject: subject.clone(),
        ops,
        resource_prefix: if widen && r.chance(1, 2) { String::new() } else { format!("{}{}", p.resource_prefix, if r.chance(1, 2) { "" } else { "b/" }) },
        budget: if widen { p.budget + 1 } else { p.budget.saturating_sub(r.below(3)) },
        not_after: if widen && r.chance(1, 2) { p.not_after + 1 } else { p.not_after - r.below(3).min(p.not_after) },
        generation: 0,
        executor,
        serial,
    }
}

/// Independent statement of the attenuation rule (written from the spec text, not from the code).
fn oracle_attenuates(p: &Capability, c: &Capability) -> Result<(), ()> {
    let ops_ok = c.ops.iter().all(|o| p.ops.contains(o));
    let pre_ok = c.resource_prefix.starts_with(&p.resource_prefix);
    let ex_ok = !(p.executor && !c.executor);
    let auth = c.executor && c.ops.iter().any(|o| AUTHORITY_OPS.contains(&o.as_str()));
    if ops_ok && pre_ok && c.budget <= p.budget && c.not_after <= p.not_after && ex_ok && !auth {
        Ok(())
    } else {
        Err(())
    }
}

#[test]
fn issuer_side_attenuation_matches_oracle_on_random_pairs() {
    let seed = 0xA11C_E5EE_D001;
    let mut r = Rng::new(seed);
    let root = kp("root");
    let (a, b) = (kp("alice"), kp("bob"));
    let (mut oks, mut errs) = (0, 0);
    for case in 0..4000 {
        let ps = rand_spec(&mut r, &a.public(), 1);
        // root-issued parent via the unchecked path so executor+authority parents are also exercised
        let parent = issue_unchecked(&root, None, ps);
        let cs = if r.chance(2, 3) { derive_spec(&mut r, &parent, &b.public(), 2) } else { rand_spec(&mut r, &b.public(), 2) };
        let child_preview = Capability {
            issuer: a.public(), subject: b.public(), ops: cs.ops.clone(), resource_prefix: cs.resource_prefix.clone(), budget: cs.budget,
            not_after: cs.not_after, generation: 0, executor: cs.executor, parent: Some(parent.digest()), serial: 2, sig: vec![],
        };
        let got = issue(&a, Some(&parent), cs);
        let want = oracle_attenuates(&parent, &child_preview);
        match (&got, &want) {
            (Ok(c), Ok(())) => {
                oks += 1;
                // widening is impossible: every field is within the parent's
                assert!(c.ops.iter().all(|o| parent.ops.contains(o)) && c.budget <= parent.budget && c.not_after <= parent.not_after, "seed {seed:#x} case {case}");
            }
            (Err(_), Err(())) => errs += 1,
            _ => panic!("seed {seed:#x} case {case}: issue() = {:?} but oracle = {:?}\nparent {:?}\nchild {:?}", got.as_ref().map(|_| ()), want, parent, child_preview),
        }
    }
    assert!(oks > 100 && errs > 100, "degenerate generator: ok {oks} err {errs}");
}

/// Resource-side: random (possibly non-attenuated) validly-signed chains; the verifier must accept
/// exactly when an independent oracle says every link's limits contain the request.
#[test]
fn random_chains_resource_accepts_iff_oracle_and_never_widens() {
    let seed = 0xC4A1_0000_0002;
    let mut r = Rng::new(seed);
    let keys: Vec<Keypair> = (0..5).map(|i| kp(&format!("chain{i}"))).collect();
    let (mut accepted, mut rejected) = (0, 0);
    for case in 0..3000 {
        let w = world(1_000, 2);
        let len = 1 + r.below(5) as usize; // 1..=5, max_depth is 4 so depth rejections occur
        let mut chain: Vec<Capability> = Vec::new();
        for j in 0..len {
            let spec = rand_spec(&mut r, &keys[j].public(), 1 + j as u64);
            let c = if j == 0 { issue_unchecked(&w.root, None, spec) } else { issue_unchecked(&keys[j - 1], Some(&chain[j - 1]), spec) };
            chain.push(c);
        }
        // most of the time build a mostly-attenuated chain so acceptances are common
        if r.chance(3, 4) {
            let mut fixed: Vec<Capability> = vec![chain[0].clone()];
            for j in 1..len {
                let spec = derive_spec(&mut r, &fixed[j - 1], &keys[j].public(), 1 + j as u64);
                fixed.push(issue_unchecked(&keys[j - 1], Some(&fixed[j - 1]), spec));
            }
            chain = fixed;
        }
        let leaf_key = &keys[len - 1];
        let leaf = chain.last().unwrap();
        let min_budget = chain.iter().map(|c| c.budget).min().unwrap();
        let min_exp = chain.iter().map(|c| c.not_after).min().unwrap();
        let (now, op, resource, amount) = if r.chance(7, 10) {
            (
                (40 + r.below(120)).min(min_exp),
                r.pick(&leaf.ops).clone(),
                format!("{}q", leaf.resource_prefix),
                if min_budget == 0 { 1 } else { 1 + r.below(min_budget.min(6)) },
            )
        } else {
            (40 + r.below(120), r.pick(&OPS).to_string(), r.pick(&RESOURCES).to_string(), r.below(7))
        };
        let intent = Intent { audience: AUD.into(), op: op.clone(), resource, policy_version: 1, amount, nonce: r.next() };
        let subjects: Vec<PubKey> = keys.iter().map(|k| k.public()).collect();
        let refs: Vec<&PubKey> = subjects.iter().collect();
        let an = anchor(&w, 1, now, vec![], &refs);
        let approvals = if op == "pay" { vec![approve(&w.w[0], &intent), approve(&w.w[1], &intent)] } else { vec![] };
        let got = w.res.authorize(&make_request(leaf_key, intent.clone(), approvals), &chain, now, &an);

        // ---- independent oracle ----
        let mut want = chain.len() <= 4;
        let leaf = chain.last().unwrap();
        want &= leaf.ops.contains(&intent.op) && intent.resource.starts_with(&leaf.resource_prefix) && intent.amount != 0;
        want &= !(leaf.executor && AUTHORITY_OPS.contains(&intent.op.as_str()));
        for (j, c) in chain.iter().enumerate() {
            want &= now <= c.not_after && intent.amount <= c.budget;
            // The executor rule constrains every executor, including link zero.
            want &= !c.executor || !c.ops.iter().any(|op| ["delegate", "revoke", "recover", "rotate-root"].contains(&op.as_str()));
            if j > 0 {
                want &= oracle_attenuates(&chain[j - 1], c).is_ok();
            }
        }
        match (&got, want) {
            (Ok(_), true) => accepted += 1,
            (Err(_), false) => rejected += 1,
            _ => panic!("seed {seed:#x} case {case}: resource = {:?}, oracle accept = {want}\nchain {:?}\nintent {:?} now {now}", got, chain, intent),
        }
        // the no-widening property stated directly: whatever was accepted is inside EVERY link
        if got.is_ok() {
            for c in &chain {
                assert!(c.ops.contains(&intent.op) && intent.resource.starts_with(&c.resource_prefix) && intent.amount <= c.budget && now <= c.not_after, "seed {seed:#x} case {case}: accepted outside link {:?}", c);
            }
        }
    }
    assert!(accepted > 150 && rejected > 150, "degenerate generator: accepted {accepted} rejected {rejected}");
}

#[test]
fn atomic_budget_never_exceeded_under_many_threads_with_shared_parent() {
    let w = world(1_000, 2);
    let (alice, bot1, bot2) = (kp("alice"), kp("bot1"), kp("bot2"));
    let parent = issue(&w.root, None, spec(&alice.public(), &["read"], "acct/", 100, 900, 1)).unwrap();
    let c1 = issue(&alice, Some(&parent), spec(&bot1.public(), &["read"], "acct/", 70, 800, 2)).unwrap();
    let c2 = issue(&alice, Some(&parent), spec(&bot2.public(), &["read"], "acct/", 70, 800, 3)).unwrap();
    let an = Arc::new(anchor(&w, 1, 40, vec![], &[&alice.public(), &bot1.public(), &bot2.public()]));
    let res = Arc::new(w.res);
    let charged = [Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0))];
    let mut hs = vec![];
    for t in 0..24u64 {
        let (res, an) = (res.clone(), an.clone());
        let which = (t % 2) as usize;
        let (bot, chain) = if which == 0 { (kp("bot1"), vec![parent.clone(), c1.clone()]) } else { (kp("bot2"), vec![parent.clone(), c2.clone()]) };
        let charged = charged[which].clone();
        hs.push(std::thread::spawn(move || {
            let mut r = Rng::new(t + 1);
            for k in 0..150u64 {
                let amount = 1 + r.below(5);
                let i = Intent { audience: AUD.into(), op: "read".into(), resource: "acct/1".into(), policy_version: 1, amount, nonce: t * 10_000 + k };
                if res.authorize(&make_request(&bot, i, vec![]), &chain, 50, &an).is_ok() {
                    charged.fetch_add(amount, Ordering::SeqCst);
                }
            }
        }));
    }
    for h in hs {
        h.join().unwrap();
    }
    let (s1, s2) = (charged[0].load(Ordering::SeqCst), charged[1].load(Ordering::SeqCst));
    assert!(res.spent(&c1.digest()) <= 70 && res.spent(&c2.digest()) <= 70, "leaf budget exceeded");
    assert!(res.spent(&parent.digest()) <= 100, "shared parent budget exceeded: {}", res.spent(&parent.digest()));
    // accounting is exact: resource-side spent equals what the callers were told succeeded
    assert_eq!(res.spent(&c1.digest()), s1);
    assert_eq!(res.spent(&c2.digest()), s2);
    assert_eq!(res.spent(&parent.digest()), s1 + s2);
    // and the parent budget was in fact the binding constraint (not a vacuous pass)
    assert!(s1 + s2 >= 95, "budget barely used ({}): test is not exercising contention", s1 + s2);
}

#[test]
fn identical_request_from_many_threads_is_accepted_exactly_once() {
    let w = world(1_000, 2);
    let alice = kp("alice");
    let c = issue(&w.root, None, spec(&alice.public(), &["read"], "acct/", 1_000, 900, 1)).unwrap();
    let an = Arc::new(anchor(&w, 1, 40, vec![], &[&alice.public()]));
    let res = Arc::new(w.res);
    let i = Intent { audience: AUD.into(), op: "read".into(), resource: "acct/1".into(), policy_version: 1, amount: 3, nonce: 77 };
    let req = Arc::new(make_request(&alice, i, vec![]));
    let ok = Arc::new(AtomicU64::new(0));
    let replay = Arc::new(AtomicU64::new(0));
    let mut hs = vec![];
    for _ in 0..32 {
        let (res, an, req, ok, replay, c) = (res.clone(), an.clone(), req.clone(), ok.clone(), replay.clone(), c.clone());
        hs.push(std::thread::spawn(move || match res.authorize(&req, &[c], 50, &an) {
            Ok(_) => {
                ok.fetch_add(1, Ordering::SeqCst);
            }
            Err(Reject::Replay) => {
                replay.fetch_add(1, Ordering::SeqCst);
            }
            Err(e) => panic!("unexpected {e:?}"),
        }));
    }
    for h in hs {
        h.join().unwrap();
    }
    assert_eq!(ok.load(Ordering::SeqCst), 1);
    assert_eq!(replay.load(Ordering::SeqCst), 31);
    assert_eq!(res.spent(&c.digest()), 3);
}

// ------------------------------------------------------------------------------------------------
// Decoder fuzzing: 10^5 cases per decoder family. Properties: never panics, never allocates from a
// lying length, and decode(x) = Ok(v) implies encode(v) == x (canonical form).
const FUZZ_CASES: usize = 100_000;

fn mutate(r: &mut Rng, valid: &[u8]) -> Vec<u8> {
    let mut v = valid.to_vec();
    match r.below(6) {
        0 => v.truncate(r.below(v.len() as u64 + 1) as usize),
        1 => {
            if !v.is_empty() {
                let i = r.below(v.len() as u64) as usize;
                v[i] ^= 1 << r.below(8);
            }
        }
        2 => { let x = r.bytes_upto(16); v.extend(x); v.push(0) },
        3 => {
            // overwrite an 8-byte window with an extreme length/count
            if v.len() >= 8 {
                let i = r.below((v.len() - 7) as u64) as usize;
                let x = *r.pick(&[u64::MAX, u64::MAX / 2, 1 << 40, 0, v.len() as u64 + 1]);
                v[i..i + 8].copy_from_slice(&x.to_be_bytes());
            }
        }
        4 => {
            if !v.is_empty() {
                let i = r.below(v.len() as u64) as usize;
                v.remove(i);
            }
        }
        _ => v = r.bytes_upto(300),
    }
    v
}

fn sample_objects() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let root = kp("root");
    let alice = kp("alice");
    let cap = issue(&root, None, spec(&alice.public(), &["pay", "read"], "acct/", 10, 100, 1)).unwrap();
    let intent = intent("pay", "acct/1", 2, 3);
    let anchor = Anchor::sign(&kp("anchor"), 3, 9, vec![cap.digest()], vec![(alice.public(), 0)]);
    let e: Vec<Vec<u8>> = (0..3).map(|i| format!("e{i}").into_bytes()).collect();
    let cp = Checkpoint { size: 3, head: head_of(&e), time: 7 };
    let mut c0 = Cosigner::new(kp("c0"));
    let sig = c0.cosign(&cp, &e).unwrap();
    let cc = CosignedCheckpoint { cp: cp.clone(), sigs: vec![sig] };
    let promise = Promise::issue(&kp("op"), b"x", 5);
    (cap.to_bytes(), intent.encode(), anchor.to_bytes(), cp.to_bytes(), cc.to_bytes(), promise.to_bytes(), encode_entries(&e))
}

#[test]
fn valid_encodings_round_trip() {
    let (cap, intent_b, anchor_b, cp, cc, pr, ent) = sample_objects();
    assert_eq!(Capability::from_bytes(&cap).unwrap().to_bytes(), cap);
    assert_eq!(Intent::decode(&intent_b).unwrap().encode(), intent_b);
    assert_eq!(Anchor::from_bytes(&anchor_b).unwrap().to_bytes(), anchor_b);
    assert_eq!(Checkpoint::from_bytes(&cp).unwrap().to_bytes(), cp);
    assert_eq!(CosignedCheckpoint::from_bytes(&cc).unwrap().to_bytes(), cc);
    assert_eq!(Promise::from_bytes(&pr).unwrap().to_bytes(), pr);
    assert_eq!(encode_entries(&decode_entries(&ent).unwrap()), ent);
    // decoded capability still verifies: the wire form carries the signature faithfully
    assert!(Capability::from_bytes(&cap).unwrap().verify_sig());
    // trailing byte and wrong-domain inputs are refused
    let mut t = cap.clone();
    t.push(0);
    assert!(Capability::from_bytes(&t).is_err());
    assert!(Capability::from_bytes(&intent_b).is_err());
}

macro_rules! fuzz_decoder {
    ($name:ident, $seed:expr, $idx:tt, $decode:expr, $encode:expr) => {
        #[test]
        fn $name() {
            let samples = sample_objects();
            let valid = samples.$idx.clone();
            let mut r = Rng::new($seed);
            let (mut ok, mut err) = (0usize, 0usize);
            for case in 0..FUZZ_CASES {
                let input = if r.chance(1, 5) { r.bytes_upto(120) } else { mutate(&mut r, &valid) };
                #[allow(clippy::redundant_closure_call)]
                match ($decode)(&input) {
                    Ok(v) => {
                        ok += 1;
                        let re: Vec<u8> = ($encode)(&v);
                        assert_eq!(re, input, "non-canonical accept at case {case}");
                    }
                    Err(Reject::Malformed(_)) => err += 1,
                    Err(e) => panic!("decoder returned non-Malformed error {e:?}"),
                }
            }
            assert!(err > FUZZ_CASES / 2, "generator too weak: errors {err}");
            let _ = ok;
        }
    };
}
fuzz_decoder!(fuzz_capability_decode, 11, 0, |b: &[u8]| Capability::from_bytes(b), |c: &Capability| c.to_bytes());
fuzz_decoder!(fuzz_intent_decode, 12, 1, |b: &[u8]| Intent::decode(b), |c: &Intent| c.encode());
fuzz_decoder!(fuzz_anchor_decode, 13, 2, |b: &[u8]| Anchor::from_bytes(b), |c: &Anchor| c.to_bytes());
fuzz_decoder!(fuzz_checkpoint_decode, 14, 3, |b: &[u8]| Checkpoint::from_bytes(b), |c: &Checkpoint| c.to_bytes());
fuzz_decoder!(fuzz_cosigned_checkpoint_decode, 15, 4, |b: &[u8]| CosignedCheckpoint::from_bytes(b), |c: &CosignedCheckpoint| c.to_bytes());
fuzz_decoder!(fuzz_promise_decode, 16, 5, |b: &[u8]| Promise::from_bytes(b), |c: &Promise| c.to_bytes());
fuzz_decoder!(fuzz_log_entries_decode, 17, 6, |b: &[u8]| decode_entries(b), |c: &Vec<Vec<u8>>| encode_entries(c));

/// Garbage that DOES decode must still be refused by the verifier, never accepted and never panic.
#[test]
fn fuzzed_decodable_inputs_never_panic_in_verifiers_and_are_never_accepted() {
    let (cap, _, anchor_b, _, cc, pr, _) = sample_objects();
    let w = world(1_000, 2);
    let alice = kp("alice");
    let pol = CosignerPolicy { cosigners: vec![kp("c0").public(), kp("c1").public(), kp("c2").public()], k: 2, f: 0 };
    let mut r = Rng::new(0xFEED);
    let mut decoded_caps = 0;
    for case in 0..20_000 {
        let c = Capability::from_bytes(&mutate(&mut r, &cap));
        let a = Anchor::from_bytes(&mutate(&mut r, &anchor_b));
        if let (Ok(c), Ok(a)) = (c, a) {
            decoded_caps += 1;
            let i = intent("read", "acct/1", 1, case as u64);
            let res = w.res.authorize(&make_request(&alice, i, vec![]), &[c], 50, &a);
            assert!(res.is_err(), "mutated capability/anchor accepted at case {case}");
        }
        if let Ok(cp) = CosignedCheckpoint::from_bytes(&mutate(&mut r, &cc)) {
            // K=2 of 3 required; the sample carries one cosignature from c0 only
            assert!(accept_checkpoint(&pol, &cp, None).is_err());
        }
        if let Ok(p) = Promise::from_bytes(&mutate(&mut r, &pr)) {
            let cpd = CosignedCheckpoint { cp: Checkpoint { size: 0, head: head_of(&[]), time: 99 }, sigs: vec![] };
            // either signature fails or (unmutated) it is a validly-signed promise of a missing entry
            let _ = check_promise(&p, &cpd, &[]);
        }
    }
    let _ = decoded_caps; // most mutations fail to decode or fail signature; either way no panic and no accept
}

#[test]
fn pathological_lengths_do_not_allocate_or_panic() {
    // u64::MAX / huge counts directly after a valid domain header
    for payload in [u64::MAX, u64::MAX / 8, 1 << 62, (usize::MAX / 8) as u64, 0x0100_0000_0000] {
        for domain in ["kryptn/cap/v0", "kryptn/log-entries/v0", "kryptn/anchor/v0", "kryptn/cosigned-checkpoint/v0"] {
            let mut b = Vec::new();
            b.extend_from_slice(&(domain.len() as u64).to_be_bytes());
            b.extend_from_slice(domain.as_bytes());
            for _ in 0..4 {
                b.extend_from_slice(&payload.to_be_bytes());
            }
            assert!(Capability::from_bytes(&b).is_err());
            assert!(decode_entries(&b).is_err());
            assert!(Anchor::from_bytes(&b).is_err());
            assert!(CosignedCheckpoint::from_bytes(&b).is_err());
        }
    }
    assert!(Capability::from_bytes(&[]).is_err());
    assert!(decode_entries(&[0xff; 7]).is_err());
}

/// Log-level property: random logs, honest cosigners never sign a non-extension, always sign an extension.
#[test]
fn random_log_histories_cosigner_signs_iff_extension() {
    let mut r = Rng::new(0x1062);
    let (mut signed, mut refused) = (0, 0);
    for case in 0..1500 {
        let mut c = Cosigner::new(kp("c0"));
        let base_len = 1 + r.below(6) as usize;
        let base: Vec<Vec<u8>> = (0..base_len).map(|_| { let mut b = r.bytes_upto(8); b.push(1); b }).collect();
        let cp0 = Checkpoint { size: base.len() as u64, head: head_of(&base), time: 1 };
        c.cosign(&cp0, &base).unwrap();
        let next: Vec<Vec<u8>> = match r.below(4) {
            0 => base.iter().cloned().chain((0..r.below(4)).map(|_| r.bytes(3))).collect(), // extension (maybe equal)
            1 => base.iter().take(r.below(base.len() as u64) as usize).cloned().collect(),  // truncation (rollback)
            2 => {
                let mut f = base.clone();
                let i = r.below(f.len() as u64) as usize;
                f[i].push(0xEE); // history rewritten
                f.extend((0..r.below(3)).map(|_| r.bytes(2)));
                f
            }
            _ => (0..1 + r.below(7)).map(|_| r.bytes(4)).collect(), // unrelated
        };
        let is_ext = next.len() >= base.len() && next[..base.len()] == base[..];
        let cp1 = Checkpoint { size: next.len() as u64, head: head_of(&next), time: 2 };
        let res = c.cosign(&cp1, &next);
        match (res.is_ok(), is_ext) {
            (true, true) => signed += 1,
            (false, false) => refused += 1,
            (got, want) => panic!("case {case}: cosign ok = {got} but extension = {want}"),
        }
    }
    assert!(signed > 100 && refused > 100);
}
