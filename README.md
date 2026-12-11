# KRYPTN Core

**Authority that can be enforced.**

`0.1.0-alpha.1` · Apache-2.0 · by MRVL Technologies Ltd

**Experimental developer preview. Not production-ready. Not independently audited. Do not protect real assets, money or personal data with it.**

KRYPTN Core is a Rust library for **resource-side authority enforcement**. The resource (the service that performs an operation) decides whether to act. It checks:

- **Delegated capabilities**: a root issues a capability, holders can only *narrow* it (operations, resource prefix, budget, expiry), and widening is refused.
- **Intent-bound approvals**: a request names one exact operation, resource and amount, and approvers sign that exact intent.
- **Multi-party quorum**: approvals from a required number of independent approver domains.
- **Replay protection**: a signed request executes at most once at a single resource instance whose replay state is intact. An in-memory verifier forgets on restart, and two instances sharing an audience each accept it once; use the persistent or fenced verifier.
- **Atomic budgets**: spend is reserved and accounted against every capability in the chain.
- **Freshness and revocation**: a signed anchor carries epochs and revocations, and older anchors are refused once a newer one is seen.
- **Local persistence and recovery**: journaled state, explicit generation activation, delayed and vetoable recovery decisions, governed root installation.

It runs entirely locally: no service account, network endpoint or subscription is required.

## Quick start

Requirements:
- [rustup](https://rustup.rs). The pinned toolchain in `rust-toolchain.toml` installs automatically on first build.
- A C/C++ compiler (and on some platforms CMake), for the `aws-lc-rs` cryptographic provider:
  - macOS: `xcode-select --install` and `brew install cmake`;
  - Debian/Ubuntu: `sudo apt install build-essential cmake`;
  - Fedora: `sudo dnf install gcc gcc-c++ cmake`;
  - Windows: Visual Studio Build Tools (C++ workload) and CMake. Windows is experimental: persistent and fenced verifiers currently refuse to open there (see [LIMITATIONS](docs/LIMITATIONS.md)).

CI runs the full onboarding check on Ubuntu (x86_64) and macOS (arm64) (`.github/workflows/rust.yml`); Windows is experimental and currently fails the persistence tests. Run `tools/verify_onboarding.sh` to check your own machine.

```sh
cargo test --workspace --locked                               # full test suite
cargo run --locked -p kryptn-sdk --example quickstart         # minimal integration (below)
cargo run --locked -p kryptn-cli -- conformance run           # language-neutral conformance vectors
```

## Minimal integration

[`crates/kryptn-sdk/examples/quickstart.rs`](crates/kryptn-sdk/examples/quickstart.rs) builds a resource that requires two approver domains for `pay`. It then delegates 100 → 25 units to an agent and shows four outcomes:
- an approved request is authorised;
- a replay is refused;
- an over-budget request is refused;
- a single approval is refused.

```rust
let resource = ResourceBuilder::new("payments-example", &root.public(), &anchor_key.public())
    .require_approval_for(&["pay"])
    .witness(&approver_a.public(), "domain-a")
    .witness(&approver_b.public(), "domain-b")
    .quorum_domains(2)
    .build();
let pay = RequestBuilder::to("payments-example").op("pay").resource("acct/7/invoice-1")
    .amount(10).nonce(1).approved_by(&approver_a).approved_by(&approver_b).sign(&agent);
assert!(resource.authorize(&pay, &chain, 50, &anchor).is_ok());                        // authorised
assert_eq!(resource.authorize(&pay, &chain, 51, &anchor).err(), Some(Reject::Replay)); // replay refused
```

The crates are not yet on crates.io. Depend on the tagged Git release:

```toml
[dependencies]
kryptn-sdk = { git = "https://github.com/mrvltechnologies/kryptn", tag = "v0.1.0-alpha.1" }
```

Key concepts, in the order the example uses them:
- **Keypair**: an Ed25519 key (the example derives synthetic keys from labels; never do that for real keys).
- **Capability / Chain**: signed delegation from a trust root, narrowed at each step.
- **Anchor**: a signed, periodically refreshed statement of the current epoch, revocations and actor generations; the resource refuses stale or older anchors.
- **Request**: an intent (audience, operation, resource, amount, nonce) signed by the requester, with approvals signed over the same intent.
- **Verifier**: the resource-side enforcement point. `authorize` returns a `Receipt` or a `Reject` reason.

## Crates

| Crate | Purpose |
|---|---|
| `kryptn-core` | The verifier: model, canonical encoding, resource enforcement, persistence, recovery |
| `kryptn-sdk` | Builders and re-exports for applications |
| `kryptn-cli` | Demonstrations and the conformance runner |

API documentation: `cargo doc --workspace --no-deps --locked --open`.

## Demonstrations

`kryptn-cli` subcommands:
- `sdk-demo`, `sandbox run`, `fenced-demo`, `reconcile-demo`;
- `recovery-durable-demo`, `root-install-demo`, `policy-rollover-demo`;
- inspection and dry runs: `checkpoint-demo`, `journal inspect`, `genesis --dry-run` (generic root-ceremony preview), `recover --dry-run`, `release verify-demo`;

Each of these demonstrations uses synthetic keys and **asserts** its expected outcomes; a failure exits non-zero. `tools/verify_onboarding.sh` runs them all. The legacy `demo` command only prints its results.

## What this is not

Read [docs/LIMITATIONS.md](docs/LIMITATIONS.md) before evaluating. In short:
- **Classical cryptography only** (Ed25519, SHA-256). No post-quantum claim.
- The wire encoding is **temporary** and will change.
- **Independent signatures, not threshold cryptography.**
- Demonstrations hold every synthetic key in one process. That is not independent custody.
- Revocation is not global or instant: a verifier keeps accepting until it receives a newer anchor or its current anchor ages past the configured bound.
- A hash-chained state reference proves internal consistency, **not latestness**. It cannot detect a complete rollback to an earlier consistent state.
- Authentication is not proof that a claim is true.

## Project status

| Item | Status |
|---|---|
| Licence | [Apache-2.0](LICENSE); see also [NOTICE](NOTICE) |
| Architecture | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| Changes | [CHANGELOG.md](CHANGELOG.md) |
| Security reporting | See [SECURITY.md](SECURITY.md) |
| Contributions | See [CONTRIBUTING.md](CONTRIBUTING.md) |
| Allowed claims | [CLAIMS.md](CLAIMS.md) |

## Local package verification

With Python 3.11+ and all locked dependency archives cached, run `python3 tools/verify_packages.py --report ../NEW_REPORT.json --artifacts ../NEW_DIRECTORY`. Use `--cache ADDITIONAL_CARGO_CACHE` when archives for other lockfile targets are stored separately. Report and artifact paths must be new and outside the source tree. The helper packages all three crates, checks normalised registry versions and runs `cargo check` on each unpacked artifact against an isolated offline directory-source surrogate. It does not run cargo publish or prove crates.io acceptance.

## Licence

Licensed under the [Apache License, Version 2.0](LICENSE). Unless you explicitly state otherwise, any contribution you intentionally submit for inclusion is licensed as above, without additional terms or conditions.

## Trademarks

"KRYPTN" and "MRVL", and their logos, identify MRVL Technologies Ltd and its projects. The Apache License does not grant permission to use these names or logos except as required to describe the origin of the software. Forks should use a different name.
