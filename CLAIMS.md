# What we claim, and how to describe KRYPTN

KRYPTN Core is experimental. Only these statements are made about it, and each holds only under the stated conditions:

- **Delegation only narrows.** A capability chain is accepted only if each link's operations, resource scope (whole path segments), budget and expiry are within its parent's. The narrowing checks run when a capability is issued and again at the resource. *Tested; not independently assured.*
- **Approvals are bound to one intent.** An approval counts only for the exact audience, operation, resource, policy version, amount and nonce it signed. Each witness counts once, and the quorum is over distinct registry-assigned domains. *Tested.*
- **At most once per audience and intent**, at a single resource instance whose replay state is intact. *Tested.*
- **Anchor age and epoch enforcement**, assuming trustworthy caller-supplied current time and a coherent issuer. Future-dated anchors and anchors older than the configured age bound are refused. Once a higher epoch is recorded, older epochs are refused immediately. A still-fresh cached anchor can omit a recent revocation; when updates stop, that cached anchor eventually becomes too old and is refused. Distinct signed anchors at one epoch remain accepted, so the issuer must advance the epoch when revocations or generations change and avoid conflicting same-epoch statements. *Tested locally under these assumptions.*
- **Historical reservation query.** A healthy fenced verifier reports whether an exact intent (audience, operation, resource, amount, policy version and nonce) holds a replay reservation. A storage error means an unknown outcome, not proof of absence. A `true` is not a fresh grant and not evidence that any downstream effect occurred. Automatic repair and exactly-once external effects are not provided.
- **Tamper evidence of persisted state relative to a reference you hold.** It does not prove latestness.

Do not describe KRYPTN as secure, unbreakable, quantum-proof or post-quantum, production-ready, audited or independently verified, providing instant or global revocation, or threshold cryptography. Do not use "proven" without naming the model and its assumptions.

See [docs/LIMITATIONS.md](docs/LIMITATIONS.md).
