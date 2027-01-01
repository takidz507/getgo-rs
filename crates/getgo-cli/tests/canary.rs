//! Canary حي (شبكة) — ignored افتراضيًا: cargo test -- --ignored
use getgo_extractors::{ExtractorContext, ExtractorRegistry};
use getgo_net::HttpClient;
use getgo_rules::Rules;
#[test]
#[ignore]
fn live_canary_all_sites() {
    let rules = Rules::embedded().unwrap();
    let ctx = ExtractorContext::new(HttpClient::default(), rules);
    let registry = ExtractorRegistry::new();
    for (site, url) in &ctx.rules.resilience.canary_urls {
        let info = registry.extract(url, &ctx).unwrap_or_else(|e| panic!("{site} canary: {e}"));
        assert!(!info.streams.is_empty(), "{site} no streams");
    }
}
