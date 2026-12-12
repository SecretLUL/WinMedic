//! View-model builders for the Slint views.
//!
//! Each module projects [`crate::app::App`] into its disjoint Slint state
//! struct so Phase 2 workers can polish each view independently.

pub mod easy;
pub mod findings;
pub mod home;
pub mod settings;
