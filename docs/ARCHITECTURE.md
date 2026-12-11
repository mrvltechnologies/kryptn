# Architecture overview

KRYPTN Core enforces delegated authority **at the resource**: the service that would perform an operation verifies everything itself, with no call to an external authorisation server. This page describes the public crates as they are; see [LIMITATIONS.md](LIMITATIONS.md) for what they do not do.

## Crates

```
kryptn-cli ──► kryptn-sdk ──► kryptn-core ──► aws-lc-rs (Ed25519, SHA-256)
```

- **`kryptn-core`**: data model, canonical encoding, verification pipeline, persistence and recovery. `#![forbid(unsafe_code)]`.
- **`kryptn-sdk`**: builders (`CapabilityBuilder`, `AnchorBuilder`, `RequestBuilder`, `ResourceBuilder`) and the `Verifier` / `FencedVerifier` wrappers. Start here.
- **`kryptn-cli`**: asserted demonstrations and the conformance-vector runner.

## Objects

| Object | Signed by | Purpose |
|---|---|---|
| Capability | the trust root, then each delegating holder | Grants operations, a resource prefix, a budget and an expiry to a subject key. Each link may only narrow its parent. |
| Intent | — | Audience, operation, resource, amount, policy version and nonce. Its digest is the replay key. |
| Request | the requester (the leaf capability's subject) | Carries one intent plus approvals over that same intent. |
| Approval | an approver registered in a domain | Binds an approver to the exact intent. |
| Anchor | the anchor key | Epoch, time, revoked capability digests and actor key generations. Freshness and revocation. |
| Restore reference | the anchor key | Binds an external reference to an exact persisted state digest. |

All signed objects use a domain-separated, length-prefixed canonical encoding that is decoded strictly. The encoding is **temporary** and will be replaced by a standard format.

## Verification pipeline (`Resource::authorize`)

1. **Anchor**: signature; epoch must not be older than the highest seen (the high-water mark advances even if the request is later refused); time within the staleness bound.
2. **Chain**: rooted at the configured trust root; each link signed by its parent's subject and attenuated (operations ⊆, prefix within by path segment, budget ≤, expiry ≤); depth bound; executor capabilities never carry authority operations; no revoked link; actor generation current.
3. **Intent**: audience and policy version match; operation and resource within the leaf; requester signature valid.
4. **Approvals**: if the operation requires them, valid approvals from at least the configured number of distinct domains.
5. **Commit (atomic)**: replay reservation and spend against every capability in the chain are checked and recorded under one lock, and durably written before a receipt is returned in persistent modes.

Any failure returns a specific `Reject` and records nothing except the anchor high-water mark.

## Persistence and recovery

- **In-memory** `Verifier`: replay and budget state lost on restart.
- **Persistent**: a single-host append journal of full state snapshots, with a capacity bound and a reserved margin for restrictive epoch updates. Write failures poison the instance (fail closed).
- **Fenced** `FencedVerifier`: an authority directory whose control journal fences generations. Checkpoints export a new generation that becomes active only by explicit activation; interrupted states are reconciled explicitly; reopening requires a signed restore reference matching the exact state.
- **Recovery and root replacement**: M-of-N custodian decisions with a delay and veto window, durable decision records, governed root installation and recovery-policy rollover. Spend, replay records and epochs carry over.

## Other modules

- `log`: append-only evidence log with cosigned checkpoints (hash-chain stand-in for standard Merkle proofs).
- `release`: experimental verification of signed update statements.
- `generations`: monotone key-generation registry.

## Trust assumptions

The trust root, anchor key and approver keys are held by parties you trust for those roles; KRYPTN does not provide key custody. Local disk is trusted except where a signed restore reference is checked, and that check proves consistency with the reference, not that the reference is the latest.
