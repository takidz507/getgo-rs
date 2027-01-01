//! Anti-Block Resilience المشروع: استراتيجيات مرتبة، retry/backoff+jitter،
//! rate-limit لكل موقع، ووقف مبكر عند BotCheck. بلا CAPTCHA solving،
//! بلا proxy rotation، بلا fingerprint spoofing، بلا حسابات وهمية.
use getgo_core::{ErrorKind, ExtractError};
use getgo_rules::ResilienceRules;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct AttemptRecord {
    pub strategy: String,
    pub attempt: u32,
    pub outcome: String, // ok | kind name
}

#[derive(Debug, Default)]
pub struct RunReport {
    pub attempts: Vec<AttemptRecord>,
}

pub struct RateLimiter {
    min_interval: Duration,
    last: Mutex<HashMap<String, Instant>>,
}
impl RateLimiter {
    pub fn new(min_interval_ms: u64) -> Self {
        Self { min_interval: Duration::from_millis(min_interval_ms), last: Mutex::new(HashMap::new()) }
    }
    /// ينتظر حتى يمر min_interval من آخر طلب لنفس الموقع (احترام، ماشي التفاف).
    pub fn wait(&self, site: &str) {
        if self.min_interval.is_zero() { return; }
        let sleep = {
            let mut map = self.last.lock().unwrap();
            let now = Instant::now();
            let wait = map.get(site)
                .and_then(|t| self.min_interval.checked_sub(now.duration_since(*t)))
                .unwrap_or(Duration::ZERO);
            map.insert(site.to_string(), now + wait);
            wait
        };
        if !sleep.is_zero() { std::thread::sleep(sleep); }
    }
}

/// backoff أسي مع jitter بسيط (0..=25%)؛ Retry-After يتقدم إذا وُجد، بسقف max.
pub fn backoff_delay(policy: &ResilienceRules, attempt: u32, retry_after_secs: Option<u64>) -> Duration {
    if let Some(s) = retry_after_secs {
        return Duration::from_millis((s.saturating_mul(1000)).min(policy.max_backoff_ms.max(1000)));
    }
    let exp = policy.base_backoff_ms.saturating_mul(1u64 << attempt.saturating_sub(1).min(6));
    let capped = exp.min(policy.max_backoff_ms);
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.subsec_nanos() as u64).unwrap_or(0);
    let jitter = if capped > 0 { nanos % (capped / 4 + 1) } else { 0 };
    Duration::from_millis(capped + jitter)
}

/// يشغّل استراتيجيات بالترتيب من rules. يعاود نفس الاستراتيجية فقط لأخطاء
/// Network/RateLimited؛ BotCheck ينتقل للاستراتيجية الموالية بسقف صغير ثم يوقف،
/// باش ما نضربوش الموقع بطلبات كثيرة وهو أصلًا داير فحص آلي.
pub fn run_strategies<T, F>(
    site: &'static str,
    strategies: &[String],
    policy: &ResilienceRules,
    limiter: &RateLimiter,
    health: Option<&StrategyHealth>,
    retry_rule_outdated: bool,
    mut run_one: F,
) -> Result<(T, RunReport), (ExtractError, RunReport)>
where
    F: FnMut(&str) -> Result<T, ExtractError>,
{
    let mut report = RunReport::default();
    let mut errors: Vec<ExtractError> = Vec::new();
    let mut botcheck_count = 0u32;
    for strategy in strategies {
        if let Some(h) = health {
            if let Some(left) = h.is_open(site, strategy) {
                report.attempts.push(AttemptRecord { strategy: strategy.clone(), attempt: 0,
                    outcome: format!("skipped_circuit_open:{left}s") });
                errors.push(ExtractError::BotCheck { site,
                    detail: format!("strategy {strategy} circuit open, cooldown {left}s left") });
                continue;
            }
        }
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            limiter.wait(site);
            match run_one(strategy) {
                Ok(v) => {
                    report.attempts.push(AttemptRecord { strategy: strategy.clone(), attempt, outcome: "ok".into() });
                    if let Some(h) = health { h.record_success(site, strategy); }
                    return Ok((v, report));
                }
                Err(e) => {
                    report.attempts.push(AttemptRecord {
                        strategy: strategy.clone(), attempt,
                        outcome: format!("{:?}", e.kind()),
                    });
                    let kind = e.kind();
                    if kind == ErrorKind::PreviewOnly {
                        // نتيجة نهائية مخصصة: بلا retry، بلا استراتيجيات أخرى،
                        // وبلا تسجيل فشل في circuit breaker (الموقع ما حظرناش).
                        return Err((e, report));
                    }
                    if let Some(h) = health { h.record_failure(site, strategy, &e, policy); }
                    if kind == ErrorKind::BotCheck {
                        botcheck_count += 1;
                        errors.push(e);
                        if botcheck_count >= policy.max_botcheck_strategies.max(1) {
                            return Err((combine(site, errors), report));
                        }
                        break; // استراتيجية موالية، بلا retry لنفسها
                    }
                    if (e.retryable_same_strategy() || (retry_rule_outdated && kind == ErrorKind::RuleOutdated)) && attempt < policy.max_attempts_per_strategy.max(1) {
                        let delay = backoff_delay(policy, attempt, e.retry_after_secs());
                        errors.push(e);
                        if !delay.is_zero() { std::thread::sleep(delay); }
                        continue;
                    }
                    errors.push(e);
                    break;
                }
            }
        }
    }
    Err((combine(site, errors), report))
}

fn combine(site: &'static str, errors: Vec<ExtractError>) -> ExtractError {
    if errors.is_empty() {
        return ExtractError::RuleOutdated { site, detail: "no strategy configured".into() };
    }
    if errors.len() == 1 { return errors.into_iter().next().unwrap(); }
    // PreviewOnly ما يضيعش في الدمج أبدًا (دفاع إضافي؛ run_strategies يوقفه قبل).
    if let Some(e) = errors.iter().find(|e| e.kind() == ErrorKind::PreviewOnly) {
        return ExtractError::PreviewOnly(e.preview().unwrap().clone());
    }
    // detail الداخلي فقط (بلا prefix "auth required for X:") ومع حذف المكرر،
    // باش الرسالة ما تتكررش كيما "auth required: auth required: ... | auth required: ..."
    let mut seen = std::collections::HashSet::new();
    let detail = errors.iter()
        .map(|e| match e {
            ExtractError::BotCheck { detail, .. }
            | ExtractError::AuthRequired { detail, .. }
            | ExtractError::RuleOutdated { detail, .. }
            | ExtractError::RateLimited { detail, .. } => detail.clone(),
            other => other.to_string(),
        })
        .filter(|d| seen.insert(d.clone()))
        .collect::<Vec<_>>().join(" | ");
    // أولوية التشخيص: BotCheck ثم RateLimited ثم AuthRequired ثم آخر خطأ
    if errors.iter().any(|e| e.kind() == ErrorKind::BotCheck) {
        ExtractError::BotCheck { site, detail }
    } else if let Some(e) = errors.iter().find(|e| e.kind() == ErrorKind::RateLimited) {
        ExtractError::RateLimited { site, detail, retry_after_secs: e.retry_after_secs() }
    } else if errors.iter().any(|e| e.kind() == ErrorKind::AuthRequired) {
        ExtractError::AuthRequired { site, detail }
    } else {
        match errors.into_iter().last().unwrap() {
            ExtractError::RuleOutdated { site, .. } => ExtractError::RuleOutdated { site, detail },
            ExtractError::NotFound(_) => ExtractError::NotFound(detail),
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    fn policy() -> ResilienceRules {
        ResilienceRules { timeout_secs: 5, max_attempts_per_strategy: 3, base_backoff_ms: 1,
            max_backoff_ms: 5, min_interval_ms_per_site: 0, max_botcheck_strategies: 2,
            canary_urls: HashMap::new(), botcheck_cooldown_secs: 900, ratelimit_cooldown_secs: 300 }
    }
    #[test]
    fn network_retries_then_next_strategy() {
        let calls = Cell::new(0);
        let strategies = vec!["a".to_string(), "b".to_string()];
        let (v, report) = run_strategies("youtube", &strategies, &policy(), &RateLimiter::new(0), None, false, |s| {
            calls.set(calls.get() + 1);
            if s == "a" { Err(ExtractError::Network("boom".into())) } else { Ok(42) }
        }).unwrap();
        assert_eq!(v, 42);
        assert_eq!(calls.get(), 4); // a ثلاث مرات + b مرة
        assert_eq!(report.attempts.len(), 4);
    }
    #[test]
    fn botcheck_stops_early_without_retry() {
        let calls = Cell::new(0);
        let strategies = vec!["a".into(), "b".into(), "c".into(), "d".into()];
        let (err, _) = run_strategies::<(), _>("youtube", &strategies, &policy(), &RateLimiter::new(0), None, false, |_| {
            calls.set(calls.get() + 1);
            Err(ExtractError::BotCheck { site: "youtube", detail: "not a bot".into() })
        }).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BotCheck);
        assert_eq!(calls.get(), 2); // سقف max_botcheck_strategies، بلا ضرب زائد
    }
    #[test]
    fn combine_dedupes_and_does_not_repeat_prefix() {
        let strategies = vec!["a".to_string(), "b".to_string()];
        let (err, _) = run_strategies::<(), _>("tiktok", &strategies, &policy(),
            &RateLimiter::new(0), None, false, |_| {
                Err(ExtractError::AuthRequired { site: "tiktok",
                    detail: "login-wall, no public media".into() })
            }).unwrap_err();
        assert_eq!(err.to_string(),
            "auth required for tiktok: login-wall, no public media");
    }
    #[test]
    fn preview_only_stops_without_retry() {
        let calls = Cell::new(0);
        let strategies = vec!["page_json".into(), "oembed".into(), "never".into()];
        let (err, report) = run_strategies::<(), _>("instagram", &strategies, &policy(),
            &RateLimiter::new(0), None, true, |s| {
                calls.set(calls.get() + 1);
                if s == "oembed" {
                    Err(ExtractError::PreviewOnly(getgo_core::PreviewInfo {
                        id: "ABC".into(), site: "instagram".into(), title: "t".into(),
                        author: None, thumbnail: None,
                        page_url: "https://www.instagram.com/reel/ABC/".into(),
                        reason: "public, no media".into(),
                    }))
                } else {
                    Err(ExtractError::AuthRequired { site: "instagram",
                        detail: "login-wall shell".into() })
                }
            }).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PreviewOnly);
        assert_eq!(calls.get(), 2); // page_json مرة + oembed مرة؛ بلا retry وبلا never
        assert_eq!(report.attempts.len(), 2);
    }
    #[test]
    fn backoff_caps_and_retry_after() {
        let p = policy();
        assert!(backoff_delay(&p, 10, None) <= Duration::from_millis(7));
        assert_eq!(backoff_delay(&p, 1, Some(60)), Duration::from_millis(1000));
    }
    #[test]
    fn circuit_breaker_skips_botchecked_strategy() {
        let health = StrategyHealth::in_memory();
        let p = policy();
        health.record_failure("youtube", "ANDROID_VR",
            &ExtractError::BotCheck { site: "youtube", detail: "bot".into() }, &p);
        assert!(health.is_open("youtube", "ANDROID_VR").unwrap() > 800);
        let calls = Cell::new(0);
        let strategies = vec!["ANDROID_VR".to_string(), "IOS".to_string()];
        let (v, report) = run_strategies("youtube", &strategies, &p, &RateLimiter::new(0), Some(&health), false, |s| {
            calls.set(calls.get() + 1);
            assert_eq!(s, "IOS"); Ok(7)
        }).unwrap();
        assert_eq!(v, 7); assert_eq!(calls.get(), 1);
        assert!(report.attempts[0].outcome.starts_with("skipped_circuit_open"));
    }
    #[test]
    fn site_cooldown_escalates_and_opens() {
        let health = StrategyHealth::in_memory();
        health.record_site_cooldown("youtube", 900);
        let left = health.is_open("youtube", "__site__").unwrap();
        assert!(left > 800 && left <= 900);
        health.record_site_cooldown("youtube", 900);
        assert!(health.is_open("youtube", "__site__").unwrap() > 900);
    }
    #[test]
    fn rate_limiter_spaces_requests() {
        let rl = RateLimiter::new(30);
        let t = Instant::now();
        rl.wait("pinterest"); rl.wait("pinterest");
        assert!(t.elapsed() >= Duration::from_millis(25));
    }
}

/// StrategyHealth / Circuit Breaker: بعد BotCheck/RateLimited نفتح الدائرة
/// لمدة cooldown ونskip الاستراتيجية (مثلا ANDROID_VR) بدل ضربها كل مرة.
/// الحالة تتحفظ JSON اختياريًا باش تعيش بين تشغيلات CLI.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, Default)]
pub struct HealthEntry {
    pub failures: u32,
    pub successes: u32,
    pub open_until_unix: u64,
    pub last_kind: String,
}
#[derive(Debug, Default)]
pub struct StrategyHealth {
    entries: Mutex<HashMap<String, HealthEntry>>,
    path: Option<std::path::PathBuf>,
}
fn now_unix() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) }
impl StrategyHealth {
    pub fn in_memory() -> Self { Self::default() }
    pub fn with_file(path: std::path::PathBuf) -> Self {
        let entries = std::fs::read_to_string(&path).ok()
            .and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
        Self { entries: Mutex::new(entries), path: Some(path) }
    }
    pub fn default_path() -> std::path::PathBuf {
        if let Ok(x) = std::env::var("GETGO_HEALTH_FILE") { return x.into(); }
        getgo_rules::default_cache_path().with_file_name("strategy-health.json")
    }
    fn save(&self, map: &HashMap<String, HealthEntry>) {
        if let Some(path) = &self.path {
            if let Some(parent) = path.parent() { let _ = std::fs::create_dir_all(parent); }
            if let Ok(text) = serde_json::to_string_pretty(map) { let _ = std::fs::write(path, text); }
        }
    }
    pub fn is_open(&self, site: &str, strategy: &str) -> Option<u64> {
        if std::env::var_os("GETGO_RESET_HEALTH").is_some() { return None; }
        let map = self.entries.lock().unwrap();
        map.get(&format!("{site}:{strategy}"))
            .and_then(|e| e.open_until_unix.checked_sub(now_unix()))
            .filter(|left| *left > 0)
    }
    pub fn record_success(&self, site: &str, strategy: &str) {
        let mut map = self.entries.lock().unwrap();
        let e = map.entry(format!("{site}:{strategy}")).or_default();
        e.successes += 1; e.failures = 0; e.open_until_unix = 0; e.last_kind = "ok".into();
        self.save(&map);
    }
    pub fn record_failure(&self, site: &str, strategy: &str, err: &ExtractError, policy: &ResilienceRules) {
        let cooldown = match err.kind() {
            ErrorKind::BotCheck => Some(policy.botcheck_cooldown_secs),
            ErrorKind::RateLimited => Some(err.retry_after_secs().unwrap_or(policy.ratelimit_cooldown_secs)),
            _ => None,
        };
        let mut map = self.entries.lock().unwrap();
        let e = map.entry(format!("{site}:{strategy}")).or_default();
        e.failures += 1; e.last_kind = format!("{:?}", err.kind());
        if let Some(cd) = cooldown { e.open_until_unix = now_unix() + cd; }
        self.save(&map);
    }
    /// دائرة على مستوى الموقع (IP محجوب): cooldown متصاعد 1x,2x,4x بسقف ساعة.
    pub fn record_site_cooldown(&self, site: &str, base_secs: u64) {
        let mut map = self.entries.lock().unwrap();
        let e = map.entry(format!("{site}:__site__")).or_default();
        e.failures += 1; e.last_kind = "BotCheckSite".into();
        let mult = 1u64 << e.failures.saturating_sub(1).min(2);
        e.open_until_unix = now_unix() + base_secs.saturating_mul(mult).min(3600);
        self.save(&map);
    }
    pub fn snapshot_json(&self) -> serde_json::Value {
        serde_json::to_value(&*self.entries.lock().unwrap()).unwrap_or_default()
    }
}
