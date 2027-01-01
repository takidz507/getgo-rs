//! getgo-rules: تحميل والتحقق من rules.v1.json (ثوابت قابلة للتحديث بلا recompile).
//! OTA موقّع Ed25519: تحقق فعلي من التوقيع + cache ذري + rollback لنسخة سابقة.
//! المفتاح العام للإنتاج ما هوش مدمج بعد (لا مفاتيح إنتاج في هذي النسخة)؛
//! apply_signed_rules يستقبل المفتاح من المستدعي، والاختبارات تستعمل مفاتيح محلية.
use serde::Deserialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

pub const EMBEDDED_RULES: &str = include_str!("../../../rules/rules.v1.json");
pub const SUPPORTED_SCHEMA: u32 = 1;
pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Deserialize)]
pub struct Rules {
    pub schema_version: u32,
    pub rules_revision: String,
    pub min_engine_version: String,
    pub sites: Sites,
    #[serde(default)]
    pub resilience: ResilienceRules,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ResilienceRules {
    #[serde(default = "d_timeout")] pub timeout_secs: u64,
    #[serde(default = "d_attempts")] pub max_attempts_per_strategy: u32,
    #[serde(default = "d_base")] pub base_backoff_ms: u64,
    #[serde(default = "d_maxb")] pub max_backoff_ms: u64,
    #[serde(default = "d_interval")] pub min_interval_ms_per_site: u64,
    #[serde(default = "d_bot")] pub max_botcheck_strategies: u32,
    #[serde(default)] pub canary_urls: HashMap<String, String>,
    #[serde(default = "d_bot_cd")] pub botcheck_cooldown_secs: u64,
    #[serde(default = "d_rl_cd")] pub ratelimit_cooldown_secs: u64,
}
fn d_timeout()->u64{30} fn d_attempts()->u32{3} fn d_base()->u64{400}
fn d_maxb()->u64{8000} fn d_interval()->u64{350} fn d_bot()->u32{2} fn d_bot_cd()->u64{900} fn d_rl_cd()->u64{300}
impl Default for ResilienceRules {
    fn default()->Self{ Self{timeout_secs:d_timeout(),max_attempts_per_strategy:d_attempts(),
        base_backoff_ms:d_base(),max_backoff_ms:d_maxb(),min_interval_ms_per_site:d_interval(),
        max_botcheck_strategies:d_bot(),canary_urls:HashMap::new(),botcheck_cooldown_secs:d_bot_cd(),ratelimit_cooldown_secs:d_rl_cd()} }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Sites {
    pub pinterest: PinterestRules,
    pub youtube: YouTubeRules,
    #[serde(default)]
    pub tiktok: SocialRules,
    #[serde(default)]
    pub facebook: SocialRules,
    #[serde(default)]
    pub instagram: SocialRules,
}

/// قواعد موقع اجتماعي عام (TikTok/Facebook/Instagram): hosts + strategies + headers.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct SocialRules {
    #[serde(default = "d_true")]
    pub enabled: bool,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub strategies: Vec<String>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
}
fn d_true() -> bool { true }

#[derive(Debug, Clone, Deserialize)]
pub struct PinterestRules {
    pub enabled: bool,
    pub hosts: Vec<String>,
    pub html_json_script_id: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub strategies: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct YouTubeRules {
    pub enabled: bool,
    pub hosts: Vec<String>,
    pub innertube_endpoint: String,
    pub client_priority: Vec<String>,
    pub clients: HashMap<String, InnerTubeClient>,
    #[serde(default)]
    pub strategies: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct InnerTubeClient {
    pub client_name: String,
    /// الرقم اللي يروح في X-YouTube-Client-Name (WEB=1, IOS=5, TVHTML5=7, ANDROID_VR=28).
    #[serde(default)]
    pub client_name_id: Option<u32>,
    pub client_version: String,
    pub user_agent: String,
    #[serde(default)]
    pub requires_js_nsig: bool,
    #[serde(default)]
    pub requires_po_token: bool,
}

#[derive(Debug)]
pub enum RulesError {
    Io(String),
    Parse(String),
    UnsupportedSchema(u32),
    Invalid(String),
}
impl std::fmt::Display for RulesError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RulesError::Io(e) => write!(f, "rules io: {e}"),
            RulesError::Parse(e) => write!(f, "rules parse: {e}"),
            RulesError::UnsupportedSchema(v) => write!(f, "unsupported rules schema_version {v}"),
            RulesError::Invalid(e) => write!(f, "invalid rules: {e}"),
        }
    }
}
impl std::error::Error for RulesError {}

impl Rules {
    pub fn embedded() -> Result<Rules, RulesError> {
        Self::from_str(EMBEDDED_RULES)
    }
    pub fn from_file(path: &Path) -> Result<Rules, RulesError> {
        let text = std::fs::read_to_string(path).map_err(|e| RulesError::Io(e.to_string()))?;
        Self::from_str(&text)
    }
    pub fn from_str(text: &str) -> Result<Rules, RulesError> {
        let rules: Rules =
            serde_json::from_str(text).map_err(|e| RulesError::Parse(e.to_string()))?;
        rules.validate()?;
        Ok(rules)
    }
    pub fn validate(&self) -> Result<(), RulesError> {
        if self.schema_version != SUPPORTED_SCHEMA {
            return Err(RulesError::UnsupportedSchema(self.schema_version));
        }
        if self.sites.pinterest.hosts.is_empty() {
            return Err(RulesError::Invalid("pinterest.hosts empty".into()));
        }
        if self.sites.youtube.client_priority.is_empty() {
            return Err(RulesError::Invalid("youtube.client_priority empty".into()));
        }
        for name in &self.sites.youtube.client_priority {
            let Some(client) = self.sites.youtube.clients.get(name) else {
                return Err(RulesError::Invalid(format!(
                    "youtube client {name} in priority but missing from clients"
                )));
            };
            if client.client_name_id == Some(0) {
                return Err(RulesError::Invalid(format!(
                    "youtube client {name} client_name_id must be > 0"
                )));
            }
        }
        if !version_at_least(ENGINE_VERSION, &self.min_engine_version) {
            return Err(RulesError::Invalid(format!(
                "rules require engine >= {} but engine is {ENGINE_VERSION}", self.min_engine_version)));
        }
        let r = &self.resilience;
        if r.timeout_secs == 0 || r.timeout_secs > 300 || r.max_attempts_per_strategy == 0
            || r.max_attempts_per_strategy > 5 || r.max_backoff_ms > 60_000 {
            return Err(RulesError::Invalid("resilience bounds out of range".into()));
        }
        for (name, site) in [("tiktok", &self.sites.tiktok), ("facebook", &self.sites.facebook),
                             ("instagram", &self.sites.instagram)] {
            if site.enabled && site.hosts.is_empty() {
                return Err(RulesError::Invalid(format!("{name}.hosts empty")));
            }
            if site.strategies.len() > 8 {
                return Err(RulesError::Invalid(format!("{name}.strategies too many")));
            }
        }
        if !self.sites.youtube.innertube_endpoint.starts_with("https://") {
            return Err(RulesError::Invalid("innertube_endpoint must be https".into()));
        }
        Ok(())
    }
}

pub fn version_at_least(current: &str, minimum: &str) -> bool {
    let parse = |v: &str| -> Vec<u64> { v.split('.').map(|x| x.trim().parse().unwrap_or(0)).collect() };
    let (a, b) = (parse(current), parse(minimum));
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (*a.get(i).unwrap_or(&0), *b.get(i).unwrap_or(&0));
        if x != y { return x > y; }
    }
    true
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RulesSource { ExplicitFile, Cache, Embedded }
#[derive(Debug)]
pub struct LoadedRules { pub rules: Rules, pub source: RulesSource }

/// ترتيب التحميل: ملف صريح -> cache صالح -> مدمج. cache الفاسد يُتجاهل بصراحة في source.
pub fn load_rules(explicit: Option<&Path>, cache: Option<&Path>) -> Result<LoadedRules, RulesError> {
    if let Some(p) = explicit {
        return Ok(LoadedRules { rules: Rules::from_file(p)?, source: RulesSource::ExplicitFile });
    }
    if let Some(p) = cache {
        if let Ok(rules) = Rules::from_file(p) {
            return Ok(LoadedRules { rules, source: RulesSource::Cache });
        }
    }
    Ok(LoadedRules { rules: Rules::embedded()?, source: RulesSource::Embedded })
}

pub fn default_cache_path() -> PathBuf {
    if let Ok(x) = std::env::var("GETGO_RULES_CACHE") { return PathBuf::from(x); }
    let base = std::env::var("XDG_CACHE_HOME").map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into())).join(".cache"));
    base.join("getgo-rs").join("rules.v1.json")
}

pub fn store_rules_cache(text: &str, cache: &Path) -> Result<(), RulesError> {
    Rules::from_str(text)?; // ما نخزنوش قواعد فاسدة/غير متوافقة
    if let Some(parent) = cache.parent() {
        std::fs::create_dir_all(parent).map_err(|e| RulesError::Io(e.to_string()))?;
    }
    let mut tmp_os = cache.as_os_str().to_os_string(); tmp_os.push(".tmp");
    let tmp = PathBuf::from(tmp_os);
    std::fs::write(&tmp, text).map_err(|e| RulesError::Io(e.to_string()))?;
    std::fs::rename(&tmp, cache).map_err(|e| RulesError::Io(e.to_string()))
}

/// فك hex (مفتاح/توقيع) بلا مكتبة إضافية.
pub fn hex_decode(s: &str) -> Result<Vec<u8>, RulesError> {
    let s = s.trim();
    if s.len() % 2 != 0 { return Err(RulesError::Invalid("hex odd length".into())); }
    (0..s.len()).step_by(2).map(|i| {
        u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| RulesError::Invalid("bad hex".into()))
    }).collect()
}
pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// تحقق Ed25519 فعلي: توقيع (64 بايت hex) على نص rules بالضبط، بمفتاح عام (32 بايت hex).
pub fn verify_rules_signature(text: &str, signature_hex: &str, public_key_hex: &str)
    -> Result<(), RulesError>
{
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let key_bytes: [u8; 32] = hex_decode(public_key_hex)?.try_into()
        .map_err(|_| RulesError::Invalid("public key must be 32 bytes".into()))?;
    let sig_bytes: [u8; 64] = hex_decode(signature_hex)?.try_into()
        .map_err(|_| RulesError::Invalid("signature must be 64 bytes".into()))?;
    let key = VerifyingKey::from_bytes(&key_bytes)
        .map_err(|e| RulesError::Invalid(format!("bad public key: {e}")))?;
    let sig = Signature::from_bytes(&sig_bytes);
    key.verify(text.as_bytes(), &sig)
        .map_err(|_| RulesError::Invalid("Ed25519 signature verification failed".into()))
}

fn backup_path(cache: &Path) -> PathBuf {
    let mut s = cache.as_os_str().to_os_string(); s.push(".bak"); PathBuf::from(s)
}

/// تطبيق تحديث OTA موقّع: تحقق توقيع -> تحقق rules -> نسخ cache الحالي لـ .bak
/// -> تخزين ذري. أي فشل قبل التخزين يخلي cache الحالي كما هو.
pub fn apply_signed_rules(text: &str, signature_hex: &str, public_key_hex: &str, cache: &Path)
    -> Result<Rules, RulesError>
{
    verify_rules_signature(text, signature_hex, public_key_hex)?;
    let rules = Rules::from_str(text)?;
    if cache.exists() {
        std::fs::copy(cache, backup_path(cache)).map_err(|e| RulesError::Io(e.to_string()))?;
    }
    store_rules_cache(text, cache)?;
    Ok(rules)
}

/// استرجاع آخر cache سابق (.bak) إذا وُجد وصالح.
pub fn rollback_rules(cache: &Path) -> Result<Rules, RulesError> {
    let bak = backup_path(cache);
    let text = std::fs::read_to_string(&bak)
        .map_err(|e| RulesError::Io(format!("no rollback backup: {e}")))?;
    let rules = Rules::from_str(&text)?;
    store_rules_cache(&text, cache)?;
    Ok(rules)
}

/// واجهة جلب OTA: التنفيذ الشبكي يجي من المستدعي (URL/نشر مؤجلان)؛
/// التحقق والتطبيق هنا فعليان عبر apply_signed_rules.
pub trait RulesUpdater {
    fn fetch_signed_rules(&self) -> Result<(String, String), RulesError>; // (text, signature_hex)
}
pub struct OtaNotConfigured;
impl RulesUpdater for OtaNotConfigured {
    fn fetch_signed_rules(&self) -> Result<(String, String), RulesError> {
        Err(RulesError::Invalid("OTA source not configured (no production key/url yet)".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn embedded_rules_parse_and_validate() {
        let r = Rules::embedded().unwrap();
        assert_eq!(r.schema_version, 1);
        assert!(r.sites.pinterest.hosts.contains(&"pin.it".to_string()));
        assert_eq!(r.sites.youtube.client_priority[0], "ANDROID");
    }
    #[test]
    fn min_engine_and_cache_roundtrip() {
        assert!(version_at_least("0.1.0", "0.1.0"));
        assert!(!version_at_least("0.1.0", "0.2.0"));
        let bad = EMBEDDED_RULES.replace("\"min_engine_version\": \"0.1.0\"", "\"min_engine_version\": \"99.0.0\"");
        assert!(Rules::from_str(&bad).is_err());
        let dir = std::env::temp_dir().join(format!("getgo-rules-{}-{:?}", std::process::id(), std::thread::current().id()));
        let cache = dir.join("rules.v1.json");
        store_rules_cache(EMBEDDED_RULES, &cache).unwrap();
        let loaded = load_rules(None, Some(&cache)).unwrap();
        assert_eq!(loaded.source, RulesSource::Cache);
        std::fs::write(&cache, "{broken").unwrap();
        assert_eq!(load_rules(None, Some(&cache)).unwrap().source, RulesSource::Embedded);
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn signed_ota_apply_and_rollback() {
        use ed25519_dalek::{Signer, SigningKey};
        // مفتاح اختبار محلي فقط — ماشي مفتاح إنتاج
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let pub_hex = hex_encode(signing.verifying_key().as_bytes());
        let dir = std::env::temp_dir().join(format!("getgo-ota-{}-{:?}", std::process::id(), std::thread::current().id()));
        let cache = dir.join("rules.v1.json");
        store_rules_cache(EMBEDDED_RULES, &cache).unwrap();
        let updated = EMBEDDED_RULES.replace("2027.01.01-3", "2027.01.02-1")
            .replace("2027.01.01-4", "2027.01.02-1");
        let sig_hex = hex_encode(&signing.sign(updated.as_bytes()).to_bytes());
        // توقيع غلط يترفض والcache ما يتبدلش
        let bad_sig = hex_encode(&signing.sign(b"other").to_bytes());
        assert!(apply_signed_rules(&updated, &bad_sig, &pub_hex, &cache).is_err());
        assert_eq!(load_rules(None, Some(&cache)).unwrap().rules.rules_revision,
            Rules::embedded().unwrap().rules_revision);
        // توقيع صحيح يتطبق
        let applied = apply_signed_rules(&updated, &sig_hex, &pub_hex, &cache).unwrap();
        assert_eq!(applied.rules_revision, "2027.01.02-1");
        assert_eq!(load_rules(None, Some(&cache)).unwrap().rules.rules_revision, "2027.01.02-1");
        // rollback يرجع السابق
        let rolled = rollback_rules(&cache).unwrap();
        assert_eq!(rolled.rules_revision, Rules::embedded().unwrap().rules_revision);
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn social_sites_in_embedded_rules() {
        let r = Rules::embedded().unwrap();
        assert!(r.sites.tiktok.hosts.iter().any(|h| h.contains("tiktok")));
        assert!(r.sites.facebook.hosts.iter().any(|h| h.contains("facebook")));
        assert!(r.sites.instagram.hosts.iter().any(|h| h.contains("instagram")));
        for site in ["tiktok", "facebook", "instagram"] {
            assert!(r.resilience.canary_urls.contains_key(site), "canary {site}");
        }
    }
    #[test]
    fn bad_schema_rejected() {
        let bad = EMBEDDED_RULES.replace("\"schema_version\": 1", "\"schema_version\": 99");
        assert!(matches!(Rules::from_str(&bad), Err(RulesError::UnsupportedSchema(99))));
    }
}
