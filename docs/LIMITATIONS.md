# Known limitations and experimental status

KRYPTN Core is an experimental developer preview. These limitations are part of its documented behaviour. Where possible, tests demonstrate them.

## Cryptography and encoding
- Ed25519 signatures and SHA-256 come from `aws-lc-rs`. There is no post-quantum algorithm and no post-quantum security claim.
- The canonical binary encoding is temporary and will change. Do not persist data you expect a future version to read.
- No hardware-backed key support yet. Hardware secure elements commonly offer P-256, not Ed25519. Algorithm agility is planned.

## Delegation and scope
- **Any capability holder can delegate further**, attenuated, up to the resource's `max_depth`. That includes executors, which may only issue further executor capabilities without authority operations. Chain delegation does not check whether the holder has a `delegate` operation; that name only matters as an operation an executor may not hold. There is no "non-delegable" flag yet, so use `max_depth` to bound chains.
- **Resource scope is matched on whole `/` segments.** `acct/7` covers `acct/7` and `acct/7/x`, but not `acct/70`. Resources containing `.` or `..` segments are refused. Identifiers are otherwise opaque strings: KRYPTN does not normalise them (case, percent-encoding, duplicate slashes). Use one canonical spelling in your application.
- **An empty prefix (the builder default) covers every resource.** Always set `prefix` for real scopes.
- **Approval quorum.** `quorum_domains(0)` is refused when a request needs approvals. A quorum above the number of distinct registered domains can never be met (fail closed), and this is not checked when the resource is configured.

## Replay, nonces and anchors
- The SDK's automatic nonce is a per-process counter starting at 1. Across restarts or processes, supply your own nonces, or identical intents are refused as replays (fail closed).
- **Anchor issuers must increase the epoch whenever the revocation list or actor generations change.** Two different anchors with the same epoch are both accepted.
- Capability resources enforce `max_anchor_staleness`: an unchanged anchor is refused once it ages beyond that bound, even if no newer epoch was observed. Before that deadline a cached anchor may omit a recent revocation. To close that window at a verifier you control, push the newer anchor with `FencedVerifier::observe_anchor` (or `Verifier::core().observe_anchor`); verifiers that never receive it keep accepting until the staleness bound.

- **Requests and approvals carry no expiry, and the requester signature does not bind the capability chain.** An intercepted signed request can be presented late (while some valid anchor is fresh), or charged through a different chain the same key holds. Replay protection still limits it to one execution per intact resource instance. Use short capability lifetimes and revocation when that matters.

## Authority and custody
- Multi-party approval uses **independent signatures** checked by the verifier. It is not threshold cryptography.
- In demonstrations, one process holds every synthetic key. Independent custody is an operational property this software cannot establish.
- Authentication shows who signed, not that what they signed is true.

## Persistence and capacity
- A fenced authorisation durably commits its replay reservation and spend before it returns. If your application's own follow-up step then fails, the reservation stays (no refund, no retry). `has_reservation` is read-only evidence of that state; an error means the outcome is unknown.
- **Persistent verifiers have a small lifetime capacity.** Each authorisation appends a full state snapshot to a fixed-size (16 MiB) journal, so growth is quadratic. The historical workload estimate was roughly 800 authorisations before `JournalFull`; the actual threshold depends on the workload and retained state, and is not a capacity guarantee or a new measurement. In-memory verifiers have no such journal limit. Checkpointing to a new generation resets the resource journal, but replay reservations never expire. Operations stop with `JournalFull` while a margin of a few state records (`EPOCH_RESERVE_RECORDS`, currently 8) stays reserved so that newer, restrictive anchor epochs can still be persisted, whether they arrive through `observe_anchor` or inside a request (the epoch is written and the operation refused). Once the margin itself is used up, a further newer epoch cannot be written; the fenced head is then blocked (fail-closed, and no API clears it). Disk exhaustion caused outside the verifier is not covered by the margin, and the fenced `control.journal` (below) has no margin of its own. Monitor capacity and checkpoint before exhaustion. A more compact persistence format is planned. Do not use persistent mode for sustained workloads.
- Local advisory file locks protect a single authority directory on one trusted host. Copying a directory creates an independent second authority.
- **Windows: persistent and fenced verifiers do not work yet.** Creating a journal syncs its parent directory, which is not implemented for Windows, so creation fails closed with `StorageUnavailable`. The in-memory verifier builds on Windows but is not covered by CI. Linux and macOS are the supported platforms for this preview.
- **The fenced control journal has a lifetime cap and does not rotate.** Each state-changing operation on a fenced verifier appends a small head record (about 150 bytes) to a 16 MiB `control.journal` that checkpoints do not reset. A fenced directory therefore supports on the order of 100,000 state changes across all generations (estimated from record size, not measured). When it is full, operations fail closed and reopening can require reconciliation that also needs control-journal space. Plan to migrate to a new directory well before that point.
- Restore references are hash-chain checks. They detect tampering and truncation relative to a reference you hold. They do **not** prove that the reference is the latest one, and they cannot detect a complete rollback to an earlier, internally consistent state. External latestness (witnessed or transparency checkpoints) is not provided.
- Power-loss and multi-host consistency have not been validated.
- Recovery decisions are delayed and vetoable, and a completed decision does not erase consumed authority.

## Assurance
- The tests and conformance vectors are developer evidence. KRYPTN has not had an independent security audit or formal cryptographic assurance.
- Before this preview, independent-context engineering reviews (by AI agents run separately from the authoring session, not human security review) found defects. Several were fixed (zero quorum, approval shadowing, segment-unaware scope). Bounded runtime regressions exercise capacity refusal without state change, a smaller event that still fits, and fail-closed write failure. Later reviews found that one newer epoch at capacity could block a fenced head permanently, first through `observe_anchor` and then through a request carrying the anchor; a reserved epoch margin now prevents that for both paths up to the margin's bound, with regression tests for each. The separate persistent-resource growth limitation remains. The rest are documented on this page.
- Describe the software only in the terms used in [CLAIMS.md](../CLAIMS.md).
