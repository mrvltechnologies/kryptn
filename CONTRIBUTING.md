# Contributing

Thank you for your interest. Issues and pull requests are welcome. This is an experimental alpha maintained by a small team, so review may take time and there is no guaranteed response time.

Contributions are accepted under the [Apache-2.0](LICENSE) licence. Please:

- **Scope.** Keep each change narrow, with one concrete behaviour.
- **No new cryptography.** Do not add cryptographic primitives or novel protocols. Algorithm additions must come with a standard reference and tests.
- **Verifier changes** need negative tests: show what is refused, not only what is accepted. Never remove a guard to make a test pass.
- **Dependencies** need a pinned version, a licence check and a stated reason.
- **Claims** must stay within [CLAIMS.md](CLAIMS.md) and [docs/LIMITATIONS.md](docs/LIMITATIONS.md).
- **Before opening a pull request**, run:
  ```sh
  cargo test --workspace --locked
  cargo run --locked -p kryptn-cli -- conformance run
  cargo run --locked -p kryptn-sdk --example quickstart
  git diff --check
  ```
- **Sign-off.** Sign off every commit under the [Developer Certificate of Origin](https://developercertificate.org) (`git commit -s`).

Security issues go through [SECURITY.md](SECURITY.md), not public issues.
