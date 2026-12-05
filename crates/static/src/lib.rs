//! Static modules: audits of the served HTML that need no browser.
//!
//! Both analyzers plug into the link crawl (`auditor_net::analyze`), so they
//! see the same pages, and the same rules, as the link audit.

pub mod a11y;
pub mod aria;
pub mod common;
pub mod inventory;

use auditor_html::dom::parse;
use auditor_model::Finding;
use auditor_net::analyze::{PageAnalyzer, PageInfo};

pub use inventory::InventoryAnalyzer;

/// Static accessibility rules over every page.
#[derive(Default)]
pub struct A11yAnalyzer;

impl PageAnalyzer for A11yAnalyzer {
    fn name(&self) -> &str {
        "a11y-static"
    }

    fn analyze(&self, page: &PageInfo<'_>) -> Vec<Finding> {
        a11y::check(&parse(page.body), page.url.as_str())
    }
}
