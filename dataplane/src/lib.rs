//! VEIL Shield's data plane: an inline firewall for agent traffic to model
//! APIs and MCP servers. Requests are read and redacted before they leave,
//! answers are watched as they stream back, tool calls meet rules and tool
//! descriptions their pins, and every call leaves one audit line.

pub mod answer;
pub mod audit;
pub mod classify;
pub mod config;
pub mod control;
pub mod detect;
pub mod holdback;
pub mod inspect;
pub mod limits;
pub mod mcp;
pub mod mcp_http;
pub mod mcp_wrap;
pub mod pins;
pub mod proxy;
pub mod rewrite;
pub mod rules;
pub mod shield;
pub mod visible;

#[cfg(test)]
mod fuzz;
