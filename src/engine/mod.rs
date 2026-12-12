pub mod ai_prompt;
pub mod exit_code;
pub mod issue;
pub mod reporter;
mod reporter_html;
pub mod runner;
pub mod scan_diff;

pub use issue::{Issue, RepairBenefit, RepairPace, RepairPhase, RiskScore, Severity};
