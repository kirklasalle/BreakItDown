//! Stage S7 Graph-Guided Specialist & Local-Model Orchestration (`L5`).
//!
//! Replaces monolithic ~400-tool prompts with a focused, context-budgeted, Two-Room Clean-Room
//! pipeline: `Analyst -> SpecArchitect -> (Builder <-> DifferentialVerifier)*`.

pub mod governor;
pub mod pipeline;
pub mod roles;
pub mod slicer;
pub mod tools;

pub use governor::{RefinementGovernor, failure_signature, hash_app_tree};
pub use pipeline::{PipelineRunRequest, SpecialistRouting, run_specialist_pipeline};
pub use roles::{build_role_system_prompt, priority_tools, role_allows_tool};
pub use slicer::{RoleScopedHost, build_graph_context_slice, infer_target_domains, slice_for_role, tier_for_budget};
