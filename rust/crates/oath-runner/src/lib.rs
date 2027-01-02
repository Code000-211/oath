//! Oath runner crate: multi-language test adapters, independent supervisor, scheduler,
//! signed result cache, multi-group execution, and provenance.

pub mod adapter;
pub mod cache;
pub mod env;
pub mod execution;
pub mod oracle;
pub mod provenance;
pub mod result_cache;
pub mod scheduler;
pub mod supervisor;

pub use adapter::cargotest::{
    Adapter as CargoTestAdapter, CargoTestParseOptions, CargoTestParseResult,
};
pub use adapter::gotest::{
    Adapter as GoTestAdapterImpl, GoTestAdapter, GoTestParseOptions, GoTestParseResult,
};
pub use adapter::is_case_platform_exempt;
pub use cache::{should_force_count_one, validate_cache_config, CachePartitionRegistry};
pub use env::{build_minimal_env, env_entries_to_pairs, is_blocked_env_var};
pub use oracle::qualify_oracle;
pub use scheduler::{
    acquire_run_execution_lock, load_scheduler_snapshot, local_host_id,
    try_probe_run_execution_stopped, AttemptState, ExecutionAttempt, ExecutionLedger,
    FailureMigrationCheck, GroupKey, GroupRecord, GroupScheduler, PersistentFailureRecord,
    ProbeLockGuard, RunExecutionLockGuard,
};
pub use supervisor::Supervisor;
