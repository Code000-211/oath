use thiserror::Error;

/// Structured errors for read-only Git repository inspection and diffing.
#[derive(Debug, Error)]
pub enum GitError {
    #[error("invalid repository path: {0}")]
    InvalidRepoPath(String),

    #[error("open repository failed: {0}")]
    OpenFailed(String),

    #[error("unsupported repository configuration: {0}")]
    UnsupportedRepository(String),

    #[error("invalid revision argument: {0}")]
    InvalidRevision(String),

    #[error("invalid object ID: {0}")]
    InvalidOid(String),

    #[error("failed to resolve revision {rev:?}: {detail}")]
    ResolveFailed { rev: String, detail: String },

    #[error("object {0} is missing from object database")]
    MissingObject(String),

    #[error("object {oid} has unexpected kind {actual} (expected {expected})")]
    UnexpectedObjectKind {
        oid: String,
        expected: &'static str,
        actual: String,
    },

    #[error("duplicate tree entry path: {0}")]
    DuplicatePath(String),

    #[error("path violation: {0}")]
    PathViolation(String),

    #[error("submodule rejected: {0}")]
    SubmoduleRejected(String),

    #[error("policy violation: {0}")]
    PolicyViolation(String),

    #[error("invalid ref name: {0}")]
    InvalidRefName(String),

    #[error("conditional ref update stale for {ref_name}: {detail}")]
    RefStale { ref_name: String, detail: String },

    #[error("git command failed: {0}")]
    CommandFailed(String),

    #[error("budget exceeded for {resource}: observed {observed} > limit {limit}")]
    BudgetExceeded {
        resource: &'static str,
        limit: u64,
        observed: u64,
    },

    #[error("diff backend failed: {0}")]
    DiffFailed(String),

    #[error("native diff unsupported for this tree pair: {0}")]
    UnsupportedNativeDiff(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
