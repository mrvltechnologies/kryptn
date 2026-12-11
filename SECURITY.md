# Security policy

KRYPTN Core is an **experimental developer preview** (0.1.0-alpha). It is not supported for production use and has not been independently audited.

## Reporting a vulnerability

Please report suspected vulnerabilities **privately** through GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue, discussion or pull request for a suspected vulnerability.

Please include:
- the affected commit or version;
- a minimal reproduction using synthetic keys only (never real keys, credentials or personal data);
- the expected and observed acceptance or refusal;
- relevant test or command output.

## What to expect

This is an alpha maintained by a small team. **There is no guaranteed response time.**

- Reports are read by the maintainers, and we will reply through the private advisory.
- We coordinate a fix and disclosure with you, and credit you in the advisory unless you prefer otherwise.
- Fixes ship in a new alpha release. No back-ports are made to earlier alphas.

## Scope

In scope:
- the `kryptn-core`, `kryptn-sdk` and `kryptn-cli` crates;
- the conformance vectors.

These are already documented limitations in [docs/LIMITATIONS.md](docs/LIMITATIONS.md) and are not vulnerabilities on their own:
- revocation staleness up to the anchor bound;
- the absence of external latestness or complete-rollback detection;
- single-host persistence assumptions;
- simulated custody in demonstrations;
- deterministic synthetic seeds.

A report showing that the software is **weaker than** those documented limitations *is* in scope.
