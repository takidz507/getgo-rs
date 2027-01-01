//! YouTube extractor: InnerTube /youtubei/v1/player بعملاء من rules بالترتيب.
//! إصلاحات Neon (2027-01-01):
//! - رسائل خطأ قصيرة نظيفة؛ بيانات جلسة الزائر داخلية وما تظهرش في أي رسالة.
//! - visitorData يُجلب قبل player من صفحة watch (ytcfg) أو visitor_id cookie إذا رجع،
//!   بلا حساب، ويتمرر X-Goog-Visitor-Id وcontext.client.visitorData.
//! - headers مطابقة للbody: X-YouTube-Client-Name رقم، version، Origin/Referer لWEB/TVHTML5.
//! - signatureTimestamp (sts) يُستخرج من base.js لWEB/TVHTML5 إذا أمكن.
//! حدود صريحة: formats بـ signatureCipher تتخطى مع warning (rquickjs مؤجل)؛
//! bot-check/IP يعلن BotCheck بصراحة، ما كاين تجاوز CAPTCHA/login/DRM ولا كوكيز شخصية.
use crate::{host_matches, Extractor, ExtractorContext};
use getgo_core::{ExtractError, MediaInfo, MediaStream, StreamKind};
use serde_json::{json, Value};
use std::collections::HashMap;

pub struct YouTubeExtractor;

/// جلسة زائر عامة (بلا حساب) مجلوبة من صفحة watch.
#[derive(Debug, Default, Clone)]
pub struct VisitorSession {
    pub visitor_data: Option<String>,
    pub visitor_source: Option<&'static str>,
    pub signature_timestamp: Option<u64>,
    pub player_js_url: Option<String>,
    pub bootstrap_note: Option<String>,
}

impl Extractor for YouTubeExtractor {
    fn name(&self) -> &'static str {
        "youtube"
    }
    fn can_handle(&self, url: &str) -> bool {
        host_matches(url, &["youtube.com".into(), "youtu.be".into()])
    }
    fn extract(&self, url: &str, ctx: &ExtractorContext) -> Result<MediaInfo, ExtractError> {
        let video_id = video_id_from_url(url)
            .ok_or_else(|| ExtractError::UnsupportedUrl(url.to_string()))?;
        let yt = &ctx.rules.sites.youtube;
        // دائرة موقع: إذا IP محجوب BotCheck، ما نضربوش YouTube أصلًا حتى يخلص cooldown
        if let Some(left) = ctx.health.is_open("youtube", "__site__") {
            return Err(ExtractError::BotCheck { site: "youtube",
                detail: format!("bot check on this network; cooling down {left}s before retrying YouTube") });
        }
        let mut session = cached_visitor_session(ctx, &video_id);
        if std::env::var_os("GETGO_DEBUG").is_some() {
            eprintln!(
                "[youtube] visitor_data_present={} source={} sts={:?} note={}",
                session.visitor_data.is_some(),
                session.visitor_source.unwrap_or("<none>"),
                session.signature_timestamp,
                session.bootstrap_note.as_deref().unwrap_or("-")
            );
        }
        let strategies = if yt.strategies.is_empty() { yt.client_priority.clone() } else { yt.strategies.clone() };
        // بحث عن الجودة: ما نوقفوش عند أول نجاح إذا الارتفاع أقل من المرغوب؛
        // نجربو العملاء المواليين (مع circuit breaker/backoff) وندمجو streams.
        let desired = ctx.desired_height.unwrap_or(1080);
        let mut merged: Option<MediaInfo> = None;
        let mut attempts_log: Vec<String> = Vec::new();
        let mut client_errors: Vec<(String, ExtractError)> = Vec::new();
        let mut botchecks = 0u32;
        let mut successes = 0u32;
        let mut notfounds = 0u32;
        for client_key in &strategies {
            if merged.as_ref().map(|m| m.max_height() >= desired).unwrap_or(false) { break; }
            // تقليل الطلبات: نجاح ANDROID عادة هو الأعلى؛ ما نكملوش بحث جودة بعده.
            // نجاح عميل آخر: محاولة إضافية واحدة برك، ماشي كل العملاء.
            if successes >= 2 { break; }
            if successes == 1 && client_key == "ANDROID_VR" { break; }
            if matches!(client_key.as_str(), "WEB" | "TVHTML5") && session.signature_timestamp.is_none() {
                ensure_signature_timestamp(ctx, &mut session);
            }
            if botchecks >= ctx.rules.resilience.max_botcheck_strategies.max(1) && merged.is_none() { break; }
            if notfounds >= 2 && merged.is_none() { break; } // عميلان اتفقا unavailable: بلا ضرب زائد
            let one = vec![client_key.clone()];
            let result = crate::resilience::run_strategies(
                "youtube", &one, &ctx.rules.resilience, &ctx.limiter, Some(&ctx.health), false,
                |key| {
                    let client = yt.clients.get(key).ok_or_else(|| ExtractError::RuleOutdated {
                        site: "youtube", detail: format!("client {key} missing from rules") })?;
                    let r = try_innertube(ctx, &video_id, key, client, &session);
                    if std::env::var_os("GETGO_DEBUG").is_some() {
                        if let Err(e) = &r { eprintln!("[youtube] client {key} failed: {e}"); }
                    }
                    r
                },
            );
            match result {
                Ok((info, report)) => {
                    successes += 1;
                    let from_android = client_key == "ANDROID";
                    attempts_log.extend(report.attempts.iter().map(|a| format!("{}#{}:{}:{}p", a.strategy, a.attempt, a.outcome, info.max_height())));
                    match &mut merged {
                        None => merged = Some(info),
                        Some(m) => { m.streams.extend(info.streams); m.warnings.extend(info.warnings); m.dedupe_streams(); }
                    }
                    if from_android { break; }
                }
                Err((e, report)) => {
                    attempts_log.extend(report.attempts.iter().map(|a| format!("{}#{}:{}", a.strategy, a.attempt, a.outcome)));
                    let skipped = report.attempts.iter().any(|a| a.outcome.starts_with("skipped_circuit_open"));
                    if e.kind() == getgo_core::ErrorKind::BotCheck && !skipped { botchecks += 1; }
                    if e.kind() == getgo_core::ErrorKind::NotFound { notfounds += 1; }
                    client_errors.push((client_key.clone(), e));
                }
            }
        }
        match merged {
            Some(mut info) => {
                info.dedupe_streams();
                let _ = &attempts_log;
                if info.max_height() < desired {
                    info.warnings.push(format!("max quality {}p < desired {desired}p in this environment; see attempts", info.max_height()));
                }
                Ok(info)
            }
            None => {
                if botchecks >= 2 { ctx.health.record_site_cooldown("youtube", ctx.rules.resilience.botcheck_cooldown_secs); }
                Err(verify_with_oembed(ctx, &video_id, combine_client_errors(client_errors)))
            }
        }
    }
}

/// رسالة أخيرة قصيرة ونظيفة: عميل: سبب، بلا أي بيانات جلسة داخلية.
fn combine_client_errors(errors: Vec<(String, ExtractError)>) -> ExtractError {
    if errors.is_empty() {
        return ExtractError::RuleOutdated { site: "youtube", detail: "no InnerTube client succeeded".into() };
    }
    let detail = errors.iter().map(|(client, e)| {
        let short = match e.kind() {
            getgo_core::ErrorKind::BotCheck => "bot check (sign-in confirmation required on this network)".to_string(),
            getgo_core::ErrorKind::AuthRequired => "sign-in required".to_string(),
            getgo_core::ErrorKind::NotFound => "video unavailable or private".to_string(),
            getgo_core::ErrorKind::RateLimited => "rate limited".to_string(),
            _ => {
                let d = match e {
                    ExtractError::RuleOutdated { detail, .. } => detail.clone(),
                    other => other.to_string(),
                };
                d.chars().take(120).collect()
            }
        };
        format!("{client}: {short}")
    }).collect::<Vec<_>>().join("; ");
    if errors.iter().all(|(_, e)| e.kind() == getgo_core::ErrorKind::NotFound) {
        return ExtractError::NotFound(detail);
    }
    if errors.iter().any(|(_, e)| e.kind() == getgo_core::ErrorKind::BotCheck) {
        ExtractError::BotCheck { site: "youtube", detail }
    } else if errors.iter().any(|(_, e)| e.kind() == getgo_core::ErrorKind::AuthRequired) {
        ExtractError::AuthRequired { site: "youtube", detail }
    } else {
        ExtractError::RuleOutdated { site: "youtube", detail }
    }
}


/// استمرارية جلسة الزائر داخل العملية (30 دقيقة): نفس visitorData بدل جلسة جديدة كل طلب،
/// وبلا تخزين على القرص وبلا ظهور في أي رسالة.
fn cached_visitor_session(ctx: &ExtractorContext, video_id: &str) -> VisitorSession {
    use std::sync::Mutex;
    use std::time::{Duration, Instant};
    static CACHE: Mutex<Option<(Instant, VisitorSession)>> = Mutex::new(None);
    {
        let guard = CACHE.lock().unwrap();
        if let Some((at, session)) = &*guard {
            if at.elapsed() < Duration::from_secs(1800) && session.visitor_data.is_some() {
                return session.clone();
            }
        }
    }
    let session = fetch_visitor_session(ctx, video_id);
    if session.visitor_data.is_some() {
        *CACHE.lock().unwrap() = Some((Instant::now(), session.clone()));
    }
    session
}

/// sts يُجلب كسولًا فقط إذا وصلنا فعلًا لWEB/TVHTML5 (يوفر طلب base.js في أغلب الحالات).
fn ensure_signature_timestamp(_ctx: &ExtractorContext, session: &mut VisitorSession) {
    if session.signature_timestamp.is_some() { return; }
    if let Some(js_url) = &session.player_js_url {
        let http = getgo_net::HttpClient::new(getgo_net::DEFAULT_UA);
        if let Ok(js) = http.get_text(js_url, &HashMap::new()) {
            if js.status == 200 { session.signature_timestamp = parse_signature_timestamp(&js.body); }
        }
    }
}

/// تحقق oEmbed عند الفشل: يفرق بين فيديو unavailable/private وبين BotCheck تاع IP.
pub fn oembed_verdict(status: u16) -> Option<bool> {
    match status { 200 => Some(true), 400 | 401 | 403 | 404 => Some(false), _ => None }
}
fn verify_with_oembed(ctx: &ExtractorContext, video_id: &str, err: ExtractError) -> ExtractError {
    if err.kind() == getgo_core::ErrorKind::NotFound { return err; }
    let url = format!("https://www.youtube.com/oembed?url=https://www.youtube.com/watch?v={video_id}&format=json");
    let Ok(resp) = ctx.http.get_text(&url, &HashMap::new()) else { return err };
    match oembed_verdict(resp.status) {
        Some(false) => ExtractError::NotFound("video unavailable or private (oEmbed)".into()),
        Some(true) if err.kind() == getgo_core::ErrorKind::BotCheck => ExtractError::BotCheck {
            site: "youtube",
            detail: "video is public (oEmbed OK) but YouTube bot-checks this network/IP; try later or from the app on a residential connection".into() },
        _ => err,
    }
}

/// جلب visitorData من صفحة watch؛ sts كسول لاحقًا. من صفحة watch العامة بلا حساب. الفشل ماشي قاتل:
/// نكمل بلا visitorData ونوثق السبب في bootstrap_note.
pub fn fetch_visitor_session(ctx: &ExtractorContext, video_id: &str) -> VisitorSession {
    let mut session = VisitorSession::default();
    let web = ctx.rules.sites.youtube.clients.get("WEB");
    let ua = web.map(|c| c.user_agent.clone()).unwrap_or_else(|| getgo_net::DEFAULT_UA.to_string());
    let watch_url = format!("https://www.youtube.com/watch?v={video_id}&hl=en&gl=US");
    let mut headers = HashMap::new();
    headers.insert("Accept-Language".to_string(), "en-US,en;q=0.9".to_string());
    headers.insert("Referer".to_string(), "https://www.youtube.com/".to_string());
    let http = getgo_net::HttpClient::new(&ua);
    let resp = match http.get_text(&watch_url, &headers) {
        Ok(r) => r,
        Err(e) => {
            session.bootstrap_note = Some(format!("watch bootstrap network error: {e}"));
            return session;
        }
    };
    if resp.status != 200 {
        session.bootstrap_note = Some(format!("watch bootstrap HTTP {}", resp.status));
    }
    if let Some(v) = parse_visitor_data(&resp.body) {
        session.visitor_data = Some(v);
        session.visitor_source = Some("watch-ytcfg");
    } else if let Some(cookie) = resp.headers.get("set-cookie") {
        if let Some(v) = parse_visitor_id_cookie(cookie) {
            session.visitor_data = Some(v);
            session.visitor_source = Some("visitor_id-cookie");
        }
    }
    if session.visitor_data.is_none() && session.bootstrap_note.is_none() {
        session.bootstrap_note = Some("visitorData not found in watch page".into());
    }
    session.player_js_url = parse_player_js_url(&resp.body);
    session
}

/// استخراج visitorData من ytcfg/INNERTUBE_CONTEXT في HTML.
pub fn parse_visitor_data(html: &str) -> Option<String> {
    for marker in ["\"visitorData\":\"", "\"VISITOR_DATA\":\"", "'visitorData':'"] {
        if let Some(pos) = html.find(marker) {
            let rest = &html[pos + marker.len()..];
            let end = rest.find(|c| c == '"' || c == '\'')?;
            let v = &rest[..end];
            if v.len() >= 10 && v.chars().all(|c| c.is_ascii_alphanumeric() || "-_=%".contains(c)) {
                return Some(v.to_string());
            }
        }
    }
    None
}

pub fn parse_visitor_id_cookie(set_cookie: &str) -> Option<String> {
    for part in set_cookie.split(|c| c == ';' || c == '\n') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix("visitor_id=") {
            let v = v.trim();
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

pub fn parse_player_js_url(html: &str) -> Option<String> {
    for marker in ["\"jsUrl\":\"", "\"PLAYER_JS_URL\":\""] {
        if let Some(pos) = html.find(marker) {
            let rest = &html[pos + marker.len()..];
            if let Some(end) = rest.find('"') {
                let u = rest[..end].replace("\\/", "/");
                if u.contains("base.js") {
                    return Some(if u.starts_with("http") { u } else { format!("https://www.youtube.com{u}") });
                }
            }
        }
    }
    // fallback: أي /s/player/.../base.js في الصفحة
    if let Some(pos) = html.find("/s/player/") {
        let rest = &html[pos..];
        if let Some(end) = rest.find("base.js") {
            return Some(format!("https://www.youtube.com{}", &rest[..end + 7]));
        }
    }
    None
}

pub fn parse_signature_timestamp(js: &str) -> Option<u64> {
    for marker in ["signatureTimestamp:", "signatureTimestamp=", "\"signatureTimestamp\":", "sts:"] {
        let mut search_from = 0;
        while let Some(rel) = js[search_from..].find(marker) {
            let start = search_from + rel + marker.len();
            let digits: String = js[start..].chars().skip_while(|c| c.is_whitespace()).take_while(|c| c.is_ascii_digit()).collect();
            if digits.len() >= 4 {
                if let Ok(n) = digits.parse::<u64>() {
                    return Some(n);
                }
            }
            search_from = start;
        }
    }
    None
}

fn client_name_id(client_key: &str, client: &getgo_rules::InnerTubeClient) -> u32 {
    client.client_name_id.unwrap_or(match client_key {
        "WEB" => 1,
        "MWEB" => 2,
        "ANDROID" => 3,
        "IOS" => 5,
        "TVHTML5" => 7,
        "ANDROID_VR" => 28,
        _ => 1,
    })
}

/// بناء body+headers متطابقين لطلب InnerTube واحد (قابل للاختبار بلا شبكة).
pub fn build_innertube_request(
    video_id: &str,
    client_key: &str,
    client: &getgo_rules::InnerTubeClient,
    session: &VisitorSession,
    auth_cookies: Option<&str>,
) -> (Value, HashMap<String, String>) {
    let mut client_ctx = json!({
        "clientName": client.client_name,
        "clientVersion": client.client_version,
        "hl": "en", "gl": "US"
    });
    if let Some(v) = &session.visitor_data {
        client_ctx["visitorData"] = json!(v);
    }
    let mut playback = json!({ "html5Preference": "HTML5_PREF_WANTS" });
    if matches!(client_key, "WEB" | "TVHTML5") {
        if let Some(sts) = session.signature_timestamp {
            playback["signatureTimestamp"] = json!(sts);
        }
    }
    let body = json!({
        "videoId": video_id,
        "context": { "client": client_ctx },
        "playbackContext": { "contentPlaybackContext": playback },
        "racyCheckOk": true,
        "contentCheckOk": true
    });
    let mut headers = HashMap::new();
    headers.insert("User-Agent".to_string(), client.user_agent.clone());
    headers.insert("X-YouTube-Client-Name".to_string(), client_name_id(client_key, client).to_string());
    headers.insert("X-YouTube-Client-Version".to_string(), client.client_version.clone());
    headers.insert("X-Goog-Api-Format-Version".to_string(), "2".to_string());
    if let Some(v) = &session.visitor_data {
        headers.insert("X-Goog-Visitor-Id".to_string(), v.clone());
    }
    if matches!(client_key, "WEB" | "TVHTML5") {
        headers.insert("Origin".to_string(), "https://www.youtube.com".to_string());
        headers.insert(
            "Referer".to_string(),
            format!("https://www.youtube.com/watch?v={video_id}"),
        );
    }
    // واجهة اختيارية فقط: المستدعي يمد كوكيز في الذاكرة؛ ما نخزنوها وما نطبعوها،
    // وما نولدوش SAPISID. CLI الحالي ما يمد حتى كوكيز.
    if let Some(cookies) = auth_cookies {
        if !cookies.is_empty() {
            headers.insert("Cookie".to_string(), cookies.to_string());
        }
    }
    (body, headers)
}

fn try_innertube(
    ctx: &ExtractorContext,
    video_id: &str,
    client_key: &str,
    client: &getgo_rules::InnerTubeClient,
    session: &VisitorSession,
) -> Result<MediaInfo, ExtractError> {
    let (body, headers) = build_innertube_request(
        video_id, client_key, client, session, ctx.auth_cookies.as_deref(),
    );
    let http = getgo_net::HttpClient::with_timeout(&client.user_agent, ctx.rules.resilience.timeout_secs);
    let resp = http
        .post_json(&ctx.rules.sites.youtube.innertube_endpoint, &body.to_string(), &headers)
        .map_err(|e| ExtractError::Network(format!("client {client_key}: {e}")))?;
    let data: Value = serde_json::from_str(&resp.body).map_err(|e| {
        ExtractError::Parse(format!(
            "client {client_key} InnerTube HTTP {} JSON: {e}; body[:200]={}",
            resp.status,
            resp.body.chars().take(200).collect::<String>()
        ))
    })?;
    if resp.status == 429 {
        return Err(ExtractError::RateLimited { site: "youtube",
            detail: format!("client {client_key} HTTP 429"),
            retry_after_secs: getgo_net::retry_after_secs(&resp.headers) });
    }
    if resp.status != 200 {
        let diag = playability_diag(&data);
        return Err(classify_playability(client_key, &diag, Some(resp.status)));
    }
    let mut info = parse_innertube_player(&data, video_id, client_key)?;
    // روابط googlevideo مرتبطة بعميل الاستخراج: التحميل لازم بنفس User-Agent وإلا 403
    for st in &mut info.streams { st.headers.insert("User-Agent".into(), client.user_agent.clone()); }
    expand_hls_manifest(ctx, &mut info);
    Ok(info)
}

/// إذا كاين hlsManifestUrl، اجلب master playlist وحلّل variants
/// (RESOLUTION/BANDWIDTH/CODECS) لاستخراج جودات أعلى إن وجدت، خاصة من IOS.
pub fn parse_hls_variants(manifest: &str, base_url: &str) -> Vec<MediaStream> {
    let mut out = Vec::new();
    let mut pending: Option<(Option<u32>, Option<u32>, Option<u32>, Option<String>)> = None;
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with("#EXT-X-STREAM-INF") {
            let attr = |key: &str| -> Option<String> {
                line.split(&format!("{key}=")).nth(1)
                    .map(|v| v.trim_start_matches('"').split(|c| c == ',' || c == '"').next().unwrap_or("").to_string())
            };
            let (w, h) = attr("RESOLUTION")
                .and_then(|r| { let mut it = r.split('x'); Some((it.next()?.parse().ok()?, it.next()?.parse().ok()?)) })
                .map(|(w, h)| (Some(w), Some(h))).unwrap_or((None, None));
            let bw = attr("BANDWIDTH").and_then(|v| v.parse::<u64>().ok()).map(|v| (v / 1000) as u32);
            pending = Some((w, h, bw, attr("CODECS")));
        } else if !line.is_empty() && !line.starts_with('#') {
            if let Some((w, h, bw, codecs)) = pending.take() {
                let url = getgo_net::resolve_url(base_url, line);
                out.push(MediaStream {
                    stream_id: format!("hls-{}p", h.unwrap_or(0)), kind: StreamKind::Hls, url,
                    container: Some("m3u8".into()),
                    vcodec: codecs.as_deref().and_then(|c| c.split(',').next()).map(|c| c.to_string()),
                    acodec: codecs.as_deref().and_then(|c| c.split(',').nth(1)).map(|c| c.trim().to_string()),
                    width: w, height: h, bitrate_kbps: bw, filesize: None, headers: HashMap::new(),
                });
            }
        }
    }
    out.sort_by_key(|s| std::cmp::Reverse(s.height.unwrap_or(0)));
    out
}

fn expand_hls_manifest(ctx: &ExtractorContext, info: &mut MediaInfo) {
    let Some(master) = info.streams.iter().find(|s| s.stream_id == "hls").map(|s| s.url.clone()) else { return };
    match ctx.http.get_text(&master, &HashMap::new()) {
        Ok(resp) if resp.status == 200 => {
            let variants = parse_hls_variants(&resp.body, &resp.final_url);
            if variants.is_empty() {
                info.warnings.push("hlsManifestUrl present but no variants parsed".into());
            } else {
                let heights: Vec<String> = variants.iter().map(|v| format!("{}p", v.height.unwrap_or(0))).collect();
                info.warnings.push(format!("hlsManifestUrl variants: {}", heights.join(",")));
                info.streams.retain(|s| s.stream_id != "hls");
                info.streams.extend(variants);
            }
        }
        Ok(resp) => info.warnings.push(format!("hlsManifestUrl fetch HTTP {}", resp.status)),
        Err(e) => info.warnings.push(format!("hlsManifestUrl fetch failed: {e}")),
    }
}

/// تشخيص playability كامل من رد InnerTube.
#[derive(Debug, Default)]
pub struct PlayabilityDiag {
    pub status: String,
    pub reason: String,
    pub error_screen: Option<String>,
    pub visitor_data: Option<String>,
}

impl PlayabilityDiag {
    pub fn describe(&self, client_key: &str) -> String {
        let reason: String = self.reason.chars().take(120).collect();
        format!(
            "client {client_key} status={} reason={reason:?}",
            if self.status.is_empty() { "<missing>" } else { &self.status },
        )
    }
}

pub fn playability_diag(data: &Value) -> PlayabilityDiag {
    let ps = data.get("playabilityStatus");
    let status = ps.and_then(|p| p.get("status")).and_then(|s| s.as_str()).unwrap_or("").to_string();
    let reason = ps
        .and_then(|p| p.get("reason"))
        .and_then(|r| r.as_str())
        .unwrap_or("")
        .to_string();
    let error_screen = ps.and_then(|p| p.get("errorScreen")).map(|es| summarize_error_screen(es));
    let visitor_data = data
        .get("responseContext")
        .and_then(|r| r.get("visitorData"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    PlayabilityDiag { status, reason, error_screen, visitor_data }
}

fn summarize_error_screen(es: &Value) -> String {
    let mut texts: Vec<String> = Vec::new();
    collect_texts(es, &mut texts, 0);
    texts.dedup();
    let renderer = es
        .as_object()
        .and_then(|o| o.keys().next().cloned())
        .unwrap_or_else(|| "unknown".into());
    if texts.is_empty() {
        renderer
    } else {
        format!("{renderer}: {}", texts.join(" / "))
    }
}

fn collect_texts(v: &Value, out: &mut Vec<String>, depth: usize) {
    if depth > 8 || out.len() >= 6 {
        return;
    }
    match v {
        Value::Object(map) => {
            for (k, val) in map {
                if k == "simpleText" || k == "text" {
                    if let Some(t) = val.as_str() {
                        let t = t.trim();
                        if !t.is_empty() && !out.iter().any(|x| x == t) {
                            out.push(t.chars().take(200).collect());
                        }
                    }
                } else {
                    collect_texts(val, out, depth + 1);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_texts(item, out, depth + 1);
            }
        }
        _ => {}
    }
}

/// تصنيف الخطأ حسب reason: BotCheck / AuthRequired / NotFound / RuleOutdated.
pub fn classify_playability(client_key: &str, diag: &PlayabilityDiag, http_status: Option<u16>) -> ExtractError {
    let detail = match http_status {
        Some(code) => format!("HTTP {code}; {}", diag.describe(client_key)),
        None => diag.describe(client_key),
    };
    let hay = format!("{} {} {}", diag.status, diag.reason, diag.error_screen.as_deref().unwrap_or("")).to_lowercase();
    let bot = hay.contains("not a bot")
        || hay.contains("confirm you're not")
        || hay.contains("confirm you’re not")
        || hay.contains("unusual traffic")
        || hay.contains("captcha")
        || hay.contains("bot-check")
        || hay.contains("bot check");
    if bot {
        return ExtractError::BotCheck { site: "youtube", detail };
    }
    let auth = diag.status == "LOGIN_REQUIRED"
        || hay.contains("sign in")
        || hay.contains("log in")
        || hay.contains("login required")
        || hay.contains("confirm your age")
        || hay.contains("age-restricted")
        || hay.contains("members-only")
        || hay.contains("join this channel");
    if auth {
        return ExtractError::AuthRequired { site: "youtube", detail };
    }
    if hay.contains("private video") || hay.contains("video unavailable") || hay.contains("video is unavailable") || hay.contains("this video is unavailable") || hay.contains("does not exist") || hay.contains("removed") {
        return ExtractError::NotFound(detail);
    }
    ExtractError::RuleOutdated { site: "youtube", detail }
}

pub fn video_id_from_url(url: &str) -> Option<String> {
    let valid = |s: &str| {
        s.len() == 11 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    };
    if let Some(pos) = url.find("youtu.be/") {
        let id: String = url[pos + 9..].chars().take_while(|c| *c != '?' && *c != '&' && *c != '/').collect();
        if valid(&id) { return Some(id); }
    }
    for marker in ["/shorts/", "/embed/", "/live/", "/v/"] {
        if let Some(pos) = url.find(marker) {
            let id: String = url[pos + marker.len()..]
                .chars()
                .take_while(|c| *c != '?' && *c != '&' && *c != '/')
                .collect();
            if valid(&id) { return Some(id); }
        }
    }
    if let Some(pos) = url.find("v=") {
        let id: String = url[pos + 2..].chars().take_while(|c| *c != '&' && *c != '#').collect();
        if valid(&id) { return Some(id); }
    }
    None
}

fn parse_format(f: &Value, kind: StreamKind, warnings: &mut Vec<String>) -> Option<MediaStream> {
    let itag = f.get("itag").and_then(|v| v.as_u64()).unwrap_or(0);
    let url = match f.get("url").and_then(|u| u.as_str()) {
        Some(u) => u.to_string(),
        None => {
            if let Some(c) = f.get("signatureCipher").and_then(|v| v.as_str()).or_else(|| f.get("cipher").and_then(|v| v.as_str())) {
                let parts = parse_signature_cipher(c);
                warnings.push(format!(
                    "itag {itag} skipped: signatureCipher (sp={} has_s={} has_url={}) needs JS decipher (rquickjs later; ANDROID client gives direct URLs)",
                    parts.0.as_deref().unwrap_or("sig"), parts.1, parts.2
                ));
            }
            return None;
        }
    };
    let mime = f.get("mimeType").and_then(|m| m.as_str()).unwrap_or("");
    let container = mime.split(';').next().and_then(|m| m.split('/').nth(1)).map(|s| s.to_string());
    let codecs: Vec<String> = mime
        .split("codecs=\"").nth(1)
        .and_then(|s| s.split('"').next())
        .map(|s| s.split(',').map(|c| c.trim().to_string()).collect())
        .unwrap_or_default();
    Some(MediaStream {
        stream_id: itag.to_string(),
        kind,
        url,
        container,
        vcodec: if mime.starts_with("audio/") { None } else { codecs.first().cloned() },
        acodec: if mime.starts_with("audio/") { codecs.first().cloned() } else { codecs.get(1).cloned() },
        width: f.get("width").and_then(|v| v.as_u64()).map(|v| v as u32),
        height: f.get("height").and_then(|v| v.as_u64()).map(|v| v as u32),
        bitrate_kbps: f.get("bitrate").and_then(|v| v.as_u64()).map(|v| (v / 1000) as u32),
        filesize: f.get("contentLength").and_then(|v| v.as_str()).and_then(|s| s.parse().ok()),
        headers: HashMap::new(),
    })
}

/// تفكيك signatureCipher لتشخيص فقط: (sp, has_s, has_url). فك التشفير نفسه يحتاج JS.
pub fn parse_signature_cipher(cipher: &str) -> (Option<String>, bool, bool) {
    let mut sp = None; let mut has_s = false; let mut has_url = false;
    for part in cipher.split('&') {
        if let Some((k, v)) = part.split_once('=') {
            match k { "sp" => sp = Some(v.to_string()), "s" => has_s = !v.is_empty(), "url" => has_url = !v.is_empty(), _ => {} }
        }
    }
    (sp, has_s, has_url)
}

pub fn parse_innertube_player(data: &Value, video_id: &str, client_key: &str) -> Result<MediaInfo, ExtractError> {
    let diag = playability_diag(data);
    if diag.status != "OK" {
        return Err(classify_playability(client_key, &diag, None));
    }
    let details = data.get("videoDetails");
    let title = details
        .and_then(|d| d.get("title"))
        .and_then(|t| t.as_str())
        .unwrap_or(video_id)
        .to_string();
    let duration_secs = details
        .and_then(|d| d.get("lengthSeconds"))
        .and_then(|l| l.as_str())
        .and_then(|s| s.parse::<f64>().ok());
    let thumbnail = details
        .and_then(|d| d.get("thumbnail"))
        .and_then(|t| t.get("thumbnails"))
        .and_then(|t| t.as_array())
        .and_then(|a| a.last())
        .and_then(|t| t.get("url"))
        .and_then(|u| u.as_str())
        .map(|s| s.to_string());

    let mut warnings = vec![format!("extracted via InnerTube client {client_key}")];
    let mut streams = Vec::new();
    if let Some(sd) = data.get("streamingData") {
        if let Some(formats) = sd.get("formats").and_then(|f| f.as_array()) {
            for f in formats {
                if let Some(s) = parse_format(f, StreamKind::Muxed, &mut warnings) {
                    streams.push(s);
                }
            }
        }
        if let Some(adaptive) = sd.get("adaptiveFormats").and_then(|f| f.as_array()) {
            for f in adaptive {
                let mime = f.get("mimeType").and_then(|m| m.as_str()).unwrap_or("");
                let kind = if mime.starts_with("audio/") { StreamKind::AudioOnly } else { StreamKind::VideoOnly };
                if let Some(s) = parse_format(f, kind, &mut warnings) {
                    streams.push(s);
                }
            }
        }
        if let Some(hls) = sd.get("hlsManifestUrl").and_then(|u| u.as_str()) {
            streams.push(MediaStream {
                stream_id: "hls".into(), kind: StreamKind::Hls, url: hls.to_string(),
                container: Some("m3u8".into()), vcodec: None, acodec: None,
                width: None, height: None, bitrate_kbps: None, filesize: None,
                headers: HashMap::new(),
            });
        }
    }
    if streams.is_empty() {
        return Err(ExtractError::RuleOutdated {
            site: "youtube",
            detail: format!("{}; no usable formats. {}", diag.describe(client_key), warnings.join("; ")),
        });
    }
    Ok(MediaInfo {
        id: video_id.to_string(), site: "youtube".into(), title,
        duration_secs, thumbnail, streams, warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn video_id_forms() {
        assert_eq!(video_id_from_url("https://www.youtube.com/watch?v=jNQXAC9IVRw&t=5").unwrap(), "jNQXAC9IVRw");
        assert_eq!(video_id_from_url("https://youtu.be/jNQXAC9IVRw?si=x").unwrap(), "jNQXAC9IVRw");
        assert_eq!(video_id_from_url("https://www.youtube.com/shorts/jNQXAC9IVRw").unwrap(), "jNQXAC9IVRw");
        assert!(video_id_from_url("https://www.youtube.com/feed").is_none());
    }
    #[test]
    fn parse_player_fixture() {
        let data: Value = serde_json::json!({
            "playabilityStatus": {"status": "OK"},
            "videoDetails": {"title": "Me at the zoo", "lengthSeconds": "19",
                "thumbnail": {"thumbnails": [{"url": "https://i.ytimg.com/t.jpg"}]}},
            "streamingData": {
                "formats": [{"itag": 18, "url": "https://rr.googlevideo.com/v18",
                    "mimeType": "video/mp4; codecs=\"avc1.42001E, mp4a.40.2\"",
                    "width": 640, "height": 360, "bitrate": 500000, "contentLength": "12345"}],
                "adaptiveFormats": [
                    {"itag": 137, "url": "https://rr.googlevideo.com/v137",
                     "mimeType": "video/mp4; codecs=\"avc1.640028\"", "width": 1920, "height": 1080},
                    {"itag": 140, "signatureCipher": "s=abc&sp=sig&url=https://x",
                     "mimeType": "audio/mp4; codecs=\"mp4a.40.2\""}
                ]
            }
        });
        let info = parse_innertube_player(&data, "jNQXAC9IVRw", "ANDROID_VR").unwrap();
        assert_eq!(info.title, "Me at the zoo");
        assert_eq!(info.streams.len(), 2);
        assert!(info.warnings.iter().any(|w| w.contains("signatureCipher")));
        assert_eq!(info.best_downloadable().unwrap().stream_id, "18");
    }
    #[test]
    fn hls_variants_parsed_with_heights() {
        let m = "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=800000,RESOLUTION=640x360,CODECS=\"avc1.4d401e,mp4a.40.2\"\nlow/index.m3u8\n#EXT-X-STREAM-INF:BANDWIDTH=4500000,RESOLUTION=1920x1080,CODECS=\"avc1.640028,mp4a.40.2\"\nhi/index.m3u8\n";
        let v = parse_hls_variants(m, "https://rr.googlevideo.com/master.m3u8");
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].height, Some(1080));
        assert_eq!(v[0].stream_id, "hls-1080p");
        assert_eq!(v[1].height, Some(360));
    }
    #[test]
    fn bot_check_classified_with_full_diag() {
        let data: Value = serde_json::json!({
            "responseContext": {"visitorData": "Cgt0ZXN0dmlzaXRvcg"},
            "playabilityStatus": {
                "status": "LOGIN_REQUIRED",
                "reason": "Sign in to confirm you're not a bot",
                "errorScreen": {"playerErrorMessageRenderer": {
                    "reason": {"simpleText": "Sign in to confirm you're not a bot"},
                    "subreason": {"runs": [{"text": "This helps protect our community."}]}
                }}
            }
        });
        let err = parse_innertube_player(&data, "jNQXAC9IVRw", "WEB").unwrap_err();
        match &err {
            ExtractError::BotCheck { detail, .. } => {
                assert!(detail.contains("LOGIN_REQUIRED"), "{detail}");
                assert!(detail.contains("not a bot"), "{detail}");
                assert!(!detail.contains("Cgt0ZXN0dmlzaXRvcg"), "{detail}");
                assert!(!detail.contains("visitorData"), "{detail}");
            }
            other => panic!("expected BotCheck, got {other}"),
        }
    }
    #[test]
    fn auth_and_rule_classified() {
        let auth: Value = serde_json::json!({"playabilityStatus": {"status": "LOGIN_REQUIRED", "reason": "Sign in to view this video"}});
        assert!(matches!(parse_innertube_player(&auth, "jNQXAC9IVRw", "WEB").unwrap_err(), ExtractError::AuthRequired { .. }));
        let unavail: Value = serde_json::json!({"playabilityStatus": {"status": "ERROR", "reason": "This video is unavailable"}});
        assert!(matches!(parse_innertube_player(&unavail, "KSg0prnUdul", "ANDROID").unwrap_err(), ExtractError::NotFound(_)));
        let rule: Value = serde_json::json!({"playabilityStatus": {"status": "UNPLAYABLE", "reason": "Playback on other websites has been disabled"}});
        assert!(matches!(parse_innertube_player(&rule, "jNQXAC9IVRw", "WEB").unwrap_err(), ExtractError::RuleOutdated { .. }));
    }
    #[test]
    fn visitor_and_sts_parsers() {
        let html = r#"ytcfg.set({"INNERTUBE_CONTEXT":{"client":{"visitorData":"Cgt2aXNpdG9yZGF0YQ%3D%3D"}},"jsUrl":"/s/player/abc/player_ias.vflset/en_US/base.js"});"#;
        assert_eq!(parse_visitor_data(html).unwrap(), "Cgt2aXNpdG9yZGF0YQ%3D%3D");
        assert_eq!(parse_player_js_url(html).unwrap(), "https://www.youtube.com/s/player/abc/player_ias.vflset/en_US/base.js");
        assert_eq!(parse_signature_timestamp("var x={signatureTimestamp:19876};"), Some(19876));
        assert_eq!(parse_visitor_id_cookie("visitor_id=Cgtjb29raWU; Path=/; Domain=.youtube.com"), Some("Cgtjb29raWU".into()));
    }
    #[test]
    fn oembed_verdicts() {
        assert_eq!(oembed_verdict(200), Some(true));
        assert_eq!(oembed_verdict(400), Some(false));
        assert_eq!(oembed_verdict(500), None);
    }
    #[test]
    fn request_headers_body_match() {
        let rules = getgo_rules::Rules::embedded().unwrap();
        let client = rules.sites.youtube.clients.get("WEB").unwrap();
        let session = VisitorSession {
            visitor_data: Some("Cgt2aXNpdG9y".into()),
            visitor_source: Some("watch-ytcfg"),
            signature_timestamp: Some(19876),
            player_js_url: None,
            bootstrap_note: None,
        };
        let (body, headers) = build_innertube_request("jNQXAC9IVRw", "WEB", client, &session, None);
        assert_eq!(headers.get("X-YouTube-Client-Name").unwrap(), "1");
        assert_eq!(headers.get("X-YouTube-Client-Version").unwrap(), &client.client_version);
        assert_eq!(headers.get("X-Goog-Visitor-Id").unwrap(), "Cgt2aXNpdG9y");
        assert_eq!(headers.get("Origin").unwrap(), "https://www.youtube.com");
        assert!(headers.get("Referer").unwrap().contains("jNQXAC9IVRw"));
        assert!(!headers.contains_key("Cookie"));
        assert_eq!(body["context"]["client"]["visitorData"], "Cgt2aXNpdG9y");
        assert_eq!(body["playbackContext"]["contentPlaybackContext"]["signatureTimestamp"], 19876);
        // ANDROID_VR id + no Origin
        let vr = rules.sites.youtube.clients.get("ANDROID_VR").unwrap();
        let (_b, h) = build_innertube_request("jNQXAC9IVRw", "ANDROID_VR", vr, &session, None);
        assert_eq!(h.get("X-YouTube-Client-Name").unwrap(), "28");
        assert!(!h.contains_key("Origin"));
    }
}
