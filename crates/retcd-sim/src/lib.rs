//! Deterministic Simulation Testing (DST) and Porcupine-style linearizability
//! checker for `retcd`.

pub mod linearizability;
pub mod simulator;

pub use linearizability::{
    check_linearizable, HistoryEvent, LinearizabilityViolation, OpKind, OpResult,
};
pub use simulator::{run_simulation, SimConfig, SimReport};
