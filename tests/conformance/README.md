# KRYPTN Core conformance vectors (developer preview)

**TEMPORARY-ENCODING CAVEAT.** These vectors pin the behaviour of the current stand-in encoding and hash-chain log. They WILL change when the provisional deterministic CBOR/COSE encoding and C2SP / RFC 9162 proofs replace them after specialist review. They are not a security claim and not interoperability evidence. Every file repeats the caveat in its `encoding_caveat` field and the runner refuses files without it.

Language-neutral JSON (non-negative integers, strings, arrays, objects, booleans). Scenarios are symbolic: keys are **labels** from which a deterministic SYNTHETIC key is derived (`SHA-256("kryptn-synthetic-seed/" + label)` as an Ed25519 seed); capabilities are field values; no wire bytes or signatures appear. A second implementation must derive the same synthetic keys and implement the same signed-message layouts to run them, which is exactly the part that will change.

Runner: `crates/kryptn-core/tests/conformance.rs` (`cargo test -p kryptn-core --test conformance -- --nocapture`).

Files: `attenuation`, `expiry_freshness`, `replay`, `budget_scope`, `approval_binding`, `executor_authority` (kind `resource`), `checkpoint_cosigning` (kind `checkpoint`), `recovery` (kind `recovery`), `integer_boundaries` (portable integer fields, below).

`polarity`: `positive` = no step expects a refusal; `negative` = at least one step expects a refusal (or an `Omitted` verdict). The runner enforces consistency. `expect` is `ok`, a refusal variant name (`Reject` enum, without payload), or for promises `Included`/`Undetermined`/`Omitted`.

Resource vector: `config` (optional: `max_depth`, `max_anchor_staleness`, `quorum_domains`, `approval_required_ops`), `chain` (list of capabilities built WITHOUT issuer-side checks so non-conforming chains are expressible; `parent` is the previous element unless `"none"`, `"fake"` or an index), `steps` (sequential against ONE resource: `now`, `use_chain`, `requester`, `intent`, `approvals`, `approvals_for` (intent field overrides the witnesses sign), `request_signed_for` (overrides the requester signs), `anchor` (`epoch`, `time`, `revoked` indexes, `generations`, `signed_by`), `spent_after`, `expect`). Defaults: audience `resource-A` (the witnesses/anchor/root keys are labels `w0 w1 w2` (domains d1 d2 d1), `anchor`, `root`), policy version 1, `pay` requires approval, K=2 domains, staleness 100, depth 4.

Not covered by vectors (covered by Rust tests): u64 overflow of the budget (JSON numbers above 2^53 are not portable), concurrency, decoder fuzzing.

## Portable integer fields

All u64 fields accept canonical unsigned decimal strings (`"0"` or a nonzero digit followed by digits), with an exact range of 0..18446744073709551615. JSON number tokens are allowed only up to 9007199254740991; larger values MUST be strings. Consumers must parse these strings with an exact u64/BigInt facility and reject overflow, signs, leading zeroes and fractional syntax. `integer_boundaries.json` pins 2^53-1, 2^53, 2^53+1, exact u64-max spend and overflow refusal. Strings survive a JSON binary64 parser unchanged; no wire-format or interoperable CBOR claim is implied.
