//! Browser backend for the link recheck: Chromium over CDP through rustenium.

pub mod chromium;
pub mod classify;
pub mod detect;

pub use chromium::{ChromiumOptions, ChromiumRechecker};
