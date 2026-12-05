//! Browser-based audits: lab performance, dynamic CSP and accessibility (axe-core).

pub mod a11y;
pub mod common;
pub mod csp;
pub mod health;
pub mod perf;
pub mod run;
pub mod sampling;

pub use run::{DynamicConfig, run};
