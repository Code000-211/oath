//! Typed `oath.spec-change.v1` contract graph validation, exact affected closure
//! (R05, R11, R17, R35), strict signed spec-commit lineage (R12), and deterministic
//! SMT-LIB 2.7 roundtrip query synthesis (R16).

pub mod closure;
pub mod graph;
pub mod lineage;
pub mod roundtrip;

pub use closure::{compute_affected_closure, AffectedClosure};
pub use graph::{
    compute_edge_digest, compute_graph_digest, compute_node_digest, parse_contract_graph,
    validate_graph, ContractGraph, DependencyEdge, DomainFact, InterfaceCase, MappingEntry,
    MutualDependencyGroup, Node, NodeType, UIAssertion, SCHEMA_VERSION_SPEC_CHANGE,
};
pub use lineage::{verify_strict_lineage, SpecLineageLink, StrictConfig};
pub use roundtrip::{
    generate_roundtrip_queries, RoundtripInput, RoundtripQueries, StatementMapping,
    ROUNDTRIP_GENERATOR_VERSION,
};
