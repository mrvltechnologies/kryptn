# Changelog

All notable changes are listed here. Versions follow [Semantic Versioning](https://semver.org); pre-1.0 alphas may change any interface.

## 0.1.0-alpha.1 — 2026-12-11

First public experimental developer preview. **Not production-ready, not audited, classical cryptography only.**

### Included
- Resource-side verification of attenuated capability chains, intent-bound multi-domain approvals, replay protection, atomic budgets and signed freshness/revocation anchors (Ed25519, SHA-256 via `aws-lc-rs`).
- Persistent and fenced verifiers: single-host journal, explicit generation activation, reconciliation, durable recovery decisions, governed root installation and recovery-policy rollover.
- `kryptn-sdk` builders, a quick-start example, asserted CLI demonstrations and language-neutral conformance vectors.
- Read-only `available()` / `has_reservation()` queries and `FencedVerifier::observe_anchor` for pushing a newer anchor.

### Known limitations
See [docs/LIMITATIONS.md](docs/LIMITATIONS.md): temporary wire encoding, no external latestness, local (not global) revocation, single-host persistence with bounded journal capacity, no request expiry, synthetic keys in demonstrations.

### Distribution
Source on GitHub under Apache-2.0. Not yet published to crates.io.
