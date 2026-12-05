//! Browser backend: Chromium over CDP through rustenium.
//!
//! - `chromium`: the link recheck (main document only).
//! - `driver`: full page captures for performance, CSP and accessibility.

pub mod chromium;
pub mod classify;
pub mod detect;
pub mod driver;
pub mod page_js;

pub use chromium::{ChromiumOptions, ChromiumRechecker};
pub use driver::{CaptureKind, CaptureRequest, ChromiumDriver, PageCapture, Profile, Resource};
pub use page_js::ProbeConfig;
