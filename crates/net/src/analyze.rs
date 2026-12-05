//! Hook for modules that analyze the pages the crawl already fetches.

use auditor_html::Extraction;
use auditor_model::Finding;
use serde_json::Value;
use url::Url;

/// A fetched HTML page, as given to analyzers.
pub struct PageInfo<'a> {
    /// The URL that was requested.
    pub url: &'a Url,
    /// The URL after redirects; relative references resolve against it.
    pub final_url: &'a Url,
    pub status: Option<u16>,
    /// Response headers of the final response, names lowercased.
    pub headers: &'a [(String, String)],
    pub body: &'a str,
    pub extraction: &'a Extraction,
}

/// Pages arrive in no fixed order, so `analyze` and `finish` must not depend on it.
pub trait PageAnalyzer: Send + Sync {
    /// Key of the module's data in the report.
    fn name(&self) -> &str;

    /// Findings about one page.
    fn analyze(&self, page: &PageInfo<'_>) -> Vec<Finding>;

    /// Findings across all pages and the module's report data.
    fn finish(&self) -> (Vec<Finding>, Option<Value>) {
        (Vec::new(), None)
    }
}
