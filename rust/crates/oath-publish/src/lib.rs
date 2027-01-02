//! Oath publish crate: write-once admission binding store, forge publishers,
//! attempt checkpoints, Mode C swarmwriter, and speculation.

pub mod attempt;
pub mod binding;
pub mod forge;
pub mod publisher;
pub mod speculation;
pub mod swarmwriter;

pub use binding::{
    binding_key_string, evaluation_journal_path, load_binding_store_snapshot, BindingRecord,
    BindingStore, ConsumedWaiverRecord, WaiverReservation, BINDING_STORE_SCHEMA_VERSION,
    INITIAL_EVALUATION_JOURNAL_TAIL_CHUNK_BYTES, MAX_BINDING_STORE_FILE_BYTES,
    MAX_EVALUATION_JOURNAL_TAIL_CHUNK_BYTES,
};
pub use forge::{
    AtomicPushPublisher, AtomicPushRequest, ForgejoClient, GitHubClient, MergeResult,
    RepoCapabilityReport, TransitionAssignmentOptions, UpdateRefsRequest, UpdateRefsResult,
};
pub use publisher::{
    GitPlumbing, PublishResult, Publisher, QualificationResult, ReconcileOutcome, ReconcileState,
    SessionGitPlumbing,
};
