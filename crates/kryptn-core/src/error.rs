use std::fmt;

/// Every refusal is explicit and typed; the verifier fails closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reject {
    BadSignature(&'static str),
    UntrustedRoot,
    BrokenChain(&'static str),
    NotAttenuated(&'static str),
    DepthExceeded,
    Expired,
    Revoked,
    StaleGeneration,
    StaleAnchor,
    AnchorRollback,
    WrongAudience,
    WrongPolicyVersion,
    OutOfScope,
    AuthorityOpForbiddenToExecutor,
    ApprovalQuorumNotMet,
    Replay,
    BudgetExceeded,
    UnsoundPolicy(&'static str),
    NotAnExtension,
    CheckpointNotAccepted(&'static str),
    RollbackDetected,
    RecoveryNotReady,
    RecoveryVetoed,
    RecoveryInsufficientCustodians,
    StorageUnavailable,
    JournalFull,
    RetiredGeneration,
    Malformed(&'static str),
}

impl fmt::Display for Reject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self)
    }
}
impl std::error::Error for Reject {}
