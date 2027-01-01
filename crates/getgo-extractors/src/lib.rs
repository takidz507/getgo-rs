//! getgo-extractors: Extractor trait + registry + Pinterest + YouTube.
//! صفر yt-dlp، صفر Python. روابط عامة فقط، بلا كوكيز حساب، بلا تجاوز login/CAPTCHA/DRM.
pub mod generic;
pub mod js_runtime;
pub mod resilience;
pub mod pinterest;
pub mod social;
pub mod youtube;

use getgo_core::{ExtractError, MediaInfo};
use getgo_net::HttpClient;
use getgo_rules::Rules;
use std::sync::Arc;

pub struct ExtractorContext {
    pub http: HttpClient,
    pub rules: Rules,
    pub limiter: Arc<resilience::RateLimiter>,
    pub health: resilience::StrategyHealth,
    /// واجهة اختيارية مستقبلية لكوكيز يمدّها المستدعي في الذاكرة فقط.
    /// المحرك ما يخزّنها، ما يطبعها، وما يولّدش SAPISID/auth headers.
    /// CLI الحالي يخليها None دايمًا (روابط عامة بلا حساب).
    pub auth_cookies: Option<String>,
    /// ارتفاع مرغوب: extractor يقدر يجرب استراتيجيات إضافية ويدمج streams حتى يوصلو.
    pub desired_height: Option<u32>,
}

impl ExtractorContext {
    pub fn new(http: HttpClient, rules: Rules) -> Self {
        let limiter = Arc::new(resilience::RateLimiter::new(rules.resilience.min_interval_ms_per_site));
        Self { http, rules, limiter, health: resilience::StrategyHealth::with_file(resilience::StrategyHealth::default_path()), auth_cookies: None, desired_height: Some(1080) }
    }
}

pub trait Extractor: Send + Sync {
    fn name(&self) -> &'static str;
    fn can_handle(&self, url: &str) -> bool;
    fn extract(&self, url: &str, ctx: &ExtractorContext) -> Result<MediaInfo, ExtractError>;
}

pub struct ExtractorRegistry {
    extractors: Vec<Box<dyn Extractor>>,
}

impl Default for ExtractorRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ExtractorRegistry {
    pub fn new() -> Self {
        ExtractorRegistry {
            extractors: vec![
                Box::new(pinterest::PinterestExtractor),
                Box::new(youtube::YouTubeExtractor),
                Box::new(social::TikTokExtractor),
                Box::new(social::FacebookExtractor),
                Box::new(social::InstagramExtractor),
                // Generic آخر واحد: المواقع الخاصة ما تطيحش فيه.
                Box::new(generic::GenericExtractor),
            ],
        }
    }
    pub fn resolve(&self, url: &str) -> Option<&dyn Extractor> {
        self.extractors.iter().find(|e| e.can_handle(url)).map(|e| e.as_ref())
    }
    pub fn extract(&self, url: &str, ctx: &ExtractorContext) -> Result<MediaInfo, ExtractError> {
        let ex = self
            .resolve(url)
            .ok_or_else(|| ExtractError::UnsupportedUrl(url.to_string()))?;
        ex.extract(url, ctx)
    }
}

/// host من URL بلا مكتبة url
pub fn host_of(url: &str) -> Option<String> {
    let rest = url.split("://").nth(1)?;
    let host = rest.split(|c| c == '/' || c == '?' || c == '#').next()?;
    let host = host.rsplit('@').next()?;
    let host = host.split(':').next()?;
    Some(host.to_ascii_lowercase())
}

pub fn host_matches(url: &str, hosts: &[String]) -> bool {
    match host_of(url) {
        Some(h) => hosts.iter().any(|allowed| {
            h == *allowed || h.ends_with(&format!(".{}", allowed.trim_start_matches("www.")))
        }),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn host_parse() {
        assert_eq!(host_of("https://www.pinterest.com/pin/123/").unwrap(), "www.pinterest.com");
        assert_eq!(host_of("https://pin.it/abc").unwrap(), "pin.it");
        assert!(host_matches("https://uk.pinterest.com/pin/1", &["pinterest.com".into()]));
    }
    #[test]
    fn registry_resolves() {
        let r = ExtractorRegistry::new();
        assert_eq!(r.resolve("https://pin.it/xyz").unwrap().name(), "pinterest");
        assert_eq!(r.resolve("https://youtu.be/abc").unwrap().name(), "youtube");
        assert_eq!(r.resolve("https://vm.tiktok.com/abc").unwrap().name(), "tiktok");
        assert_eq!(r.resolve("https://www.tiktok.com/@u/video/1").unwrap().name(), "tiktok");
        assert_eq!(r.resolve("https://fb.watch/abc").unwrap().name(), "facebook");
        assert_eq!(r.resolve("https://www.instagram.com/reel/ABC/").unwrap().name(), "instagram");
        assert_eq!(r.resolve("https://example.com/x").unwrap().name(), "generic");
        assert_eq!(r.resolve("http://example.com:80/x").unwrap().name(), "generic");
        assert!(r.resolve("http://127.0.0.1/x").is_none());
        assert!(r.resolve("file:///etc/passwd").is_none());
    }
}
