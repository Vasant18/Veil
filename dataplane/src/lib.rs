//! VEIL Shield's data plane: an inline firewall for agent traffic to model
//! APIs. Requests are read and redacted before they leave, answers are
//! watched as they stream back, and every call leaves one audit line.

pub mod answer;
pub mod audit;
pub mod config;
pub mod detect;
pub mod holdback;
pub mod inspect;
pub mod limits;
pub mod pins;
pub mod proxy;
pub mod rewrite;
pub mod rules;
