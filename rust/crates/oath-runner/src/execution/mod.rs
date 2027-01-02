//! Phase 4 multi-group partial retry orchestration (R34) and conservative
//! selective-reuse planning (R35, R05, R11, R17).

pub mod multi_group;
pub mod selective_reuse;

pub use multi_group::{
    AttemptRecord, GroupExecOutcome, IndependentGroup, MultiGroupConfig, MultiGroupExecutor,
    MultiGroupReport,
};
pub use selective_reuse::{
    DependencyGraph, GroupReuseDecision, IndependentPair, ReuseGroup, SelectiveReuseDecider,
    SelectiveReuseInput, SelectiveReusePlan,
};
