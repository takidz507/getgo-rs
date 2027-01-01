//! TikTok / Facebook / Instagram extractors — روابط عامة فقط، بلا كوكيز حساب،
//! بلا توقيع ملتوي (لا X-Bogus)، بلا تجاوز login/CAPTCHA.
//! المصادر: JSON مضمّن في الصفحة العامة (__UNIVERSAL_DATA_FOR_REHYDRATION__ /
//! SIGI_STATE لTikTok، Relay/GraphQL JSON لFacebook، video_url لInstagram)
//! + og:video + صفحة embed العامة لInstagram/Facebook كاستراتيجية ثانية.
//! إذا منع الموقع: نصنّف BotCheck/AuthRequired/RateLimited بصراحة وما نتجاوزوش.
use crate::{host_matches, Extractor, ExtractorContext};
use getgo_core::{ExtractError, MediaInfo, MediaStream, PreviewInfo, StreamKind};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

pub struct TikTokExtractor;
pub struct FacebookExtractor;
pub struct InstagramExtractor;

macro_rules! social_extractor {
    ($ty:ty, $name:literal, $hosts:expr, $field:ident) => {
        impl Extractor for $ty {
            fn name(&self) -> &'static str { $name }
            fn can_handle(&self, url: &str) -> bool { host_matches(url, &$hosts) }
            fn extract(&self, url: &str, ctx: &ExtractorContext) -> Result<MediaInfo, ExtractError> {
                let rules = &ctx.rules.sites.$field;
                let strategies = if rules.strategies.is_empty() {
                    vec!["page_json".to_string()]
                } else { rules.strategies.clone() };
                let (mut info, report) = crate::resilience::run_strategies(
                    $name, &strategies, &ctx.rules.resilience, &ctx.limiter, Some(&ctx.health), true,
                    |strategy| extract_strategy($name, strategy, url, ctx),
                ).map_err(|(e, _)| e)?;
                info.warnings.push(format!("strategies tried: {:?}",
                    report.attempts.iter().map(|a| format!("{}#{}:{}", a.strategy, a.attempt, a.outcome)).collect::<Vec<_>>()));
                Ok(info)
            }
        }
    };
}
social_extractor!(TikTokExtractor, "tiktok",
    vec!["tiktok.com".into(), "vm.tiktok.com".into(), "vt.tiktok.com".into()],
    tiktok);
social_extractor!(FacebookExtractor, "facebook",
    vec!["facebook.com".into(), "fb.watch".into(), "m.facebook.com".into()],
    facebook);
social_extractor!(InstagramExtractor, "instagram",
    vec!["instagram.com".into()],
    instagram);

fn site_rules<'a>(site: &str, ctx: &'a ExtractorContext) -> &'a getgo_rules::SocialRules {
    match site {
        "tiktok" => &ctx.rules.sites.tiktok,
        "facebook" => &ctx.rules.sites.facebook,
        _ => &ctx.rules.sites.instagram,
    }
}

fn extract_strategy(site: &'static str, strategy: &str, url: &str, ctx: &ExtractorContext)
    -> Result<MediaInfo, ExtractError>
{
    if site == "tiktok" && strategy == "canonical" {
        return tiktok_canonical_strategy(url, ctx);
    }
    if site == "tiktok" && strategy == "embed" {
        return tiktok_embed_strategy(url, ctx);
    }
    if site == "instagram" && strategy == "oembed" {
        return instagram_oembed_strategy(url, ctx);
    }
    let fetch_url = match (site, strategy) {
        ("instagram", "canonical") => instagram_canonical_url(url)
            .ok_or_else(|| ExtractError::RuleOutdated { site, detail: "cannot build canonical URL".into() })?,
        ("instagram", "embed") => instagram_embed_url(url)
            .ok_or_else(|| ExtractError::RuleOutdated { site, detail: "cannot build embed URL".into() })?,
        ("instagram", "embed_captioned") => instagram_embed_url(url)
            .map(|u| format!("{u}captioned/"))
            .ok_or_else(|| ExtractError::RuleOutdated { site, detail: "cannot build embed URL".into() })?,
        ("facebook", "embed") => format!(
            "https://www.facebook.com/plugins/video.php?href={}", urlencoding(url)),
        _ => url.to_string(),
    };
    let headers = &site_rules(site, ctx).headers;
    let resp = ctx.http.get_text(&fetch_url, headers)
        .map_err(|e| ExtractError::Network(e.to_string()))?;
    if resp.status == 429 {
        return Err(ExtractError::RateLimited { site, detail: "HTTP 429".into(),
            retry_after_secs: getgo_net::retry_after_secs(&resp.headers) });
    }
    if resp.status == 404 {
        return Err(ExtractError::NotFound(url.to_string()));
    }
    if resp.status != 200 {
        return Err(classify_blocked(site, resp.status, &resp.body));
    }
    let parsed = match site {
        "tiktok" => parse_tiktok_page(&resp.body, &resp.final_url),
        "facebook" => parse_facebook_page(&resp.body, &resp.final_url),
        _ => parse_instagram_page(&resp.body, &resp.final_url),
    };
    match parsed {
        Some(mut info) if !info.streams.is_empty() => {
            // استمرارية جلسة مجهولة: كوكيز Set-Cookie تاع الصفحة العامة (مثلا ttwid)
            // تمرر لتحميل CDN كما يفعل المتصفح؛ ماشي كوكيز حساب ولا تجاوز.
            if let Some(set_cookie) = resp.headers.get("set-cookie") {
                let pairs: Vec<String> = set_cookie.lines()
                    .filter_map(|line| line.split(';').next())
                    .map(|kv| kv.trim().to_string())
                    .filter(|kv| kv.contains('='))
                    .collect();
                if !pairs.is_empty() {
                    let cookie = pairs.join("; ");
                    for stream in &mut info.streams {
                        stream.headers.insert("Cookie".to_string(), cookie.clone());
                    }
                }
            }
            Ok(info)
        }
        _ => Err(classify_no_media(site, &resp.body)),
    }
}

/// canonical TikTok: حلّ رابط قصير (vt/vm) لcanonical /@user/video/<id>
/// بلا params تتبع، ثم اجلب الصفحة العامة من جديد. بلا كوكيز حساب.
fn tiktok_canonical_strategy(url: &str, ctx: &ExtractorContext) -> Result<MediaInfo, ExtractError> {
    let headers = &site_rules("tiktok", ctx).headers;
    // جلب أول يتبع redirect ويعطينا final_url canonical
    let first = ctx.http.get_text(url, headers)
        .map_err(|e| ExtractError::Network(e.to_string()))?;
    if let Some(info) = parse_tiktok_page(&first.body, &first.final_url) {
        if !info.streams.is_empty() { return Ok(info); }
    }
    let canonical = tiktok_canonical_url(&first.final_url)
        .or_else(|| tiktok_canonical_url(url))
        .ok_or_else(|| ExtractError::RuleOutdated {
            site: "tiktok", detail: "cannot resolve canonical video URL from short link".into() })?;
    if canonical == first.final_url {
        return Err(classify_no_media("tiktok", &first.body));
    }
    extract_strategy("tiktok", "page_json", &canonical, ctx)
}

pub fn tiktok_canonical_url(url: &str) -> Option<String> {
    let id = tiktok_id_from_url(url)?;
    // /@user/video/<id>
    if let Some(at) = url.find("/@") {
        let user: String = url[at + 2..].chars()
            .take_while(|c| *c != '/' && *c != '?' && *c != '#').collect();
        if !user.is_empty() {
            return Some(format!("https://www.tiktok.com/@{user}/video/{id}"));
        }
    }
    Some(format!("https://www.tiktok.com/@/video/{id}"))
}

/// embed/oEmbed TikTok المشروع: oEmbed يثبت أن الفيديو عام ويعطي player،
/// وصفحة embed/player العامة قد تحمل media. بلا X-Bogus وبلا كوكيز حساب.
fn tiktok_embed_strategy(url: &str, ctx: &ExtractorContext) -> Result<MediaInfo, ExtractError> {
    let headers = &site_rules("tiktok", ctx).headers;
    let mut id = tiktok_id_from_url(url);
    if id.is_none() {
        // رابط قصير: حلّ redirect أولًا
        let first = ctx.http.get_text(url, headers)
            .map_err(|e| ExtractError::Network(e.to_string()))?;
        id = tiktok_id_from_url(&first.final_url);
        if let Some(info) = parse_tiktok_page(&first.body, &first.final_url) {
            if !info.streams.is_empty() { return Ok(info); }
        }
    }
    let id = id.ok_or_else(|| ExtractError::RuleOutdated {
        site: "tiktok", detail: "cannot resolve TikTok video id for embed".into() })?;
    // oEmbed عام
    let canonical = tiktok_canonical_url(url)
        .unwrap_or_else(|| format!("https://www.tiktok.com/@/video/{id}"));
    let oembed_url = format!("https://www.tiktok.com/oembed?url={}", urlencoding(&canonical));
    let mut oembed_title = String::new();
    if let Ok(resp) = ctx.http.get_text(&oembed_url, headers) {
        if resp.status == 200 {
            if let Ok(json) = serde_json::from_str::<Value>(&resp.body) {
                oembed_title = json.get("title").and_then(|v| v.as_str()).unwrap_or("").to_string();
            }
        }
    }
    for embed_url in [
        format!("https://www.tiktok.com/embed/v2/{id}"),
        format!("https://www.tiktok.com/player/v1/{id}?embed_from=oembed"),
    ] {
        if let Ok(resp) = ctx.http.get_text(&embed_url, headers) {
            if resp.status == 200 {
                if let Some(mut info) = parse_tiktok_page(&resp.body, &resp.final_url) {
                    if !info.streams.is_empty() {
                        if info.title == "TikTok video" && !oembed_title.is_empty() {
                            info.title = oembed_title.clone();
                        }
                        return Ok(info);
                    }
                }
            }
        }
    }
    // نفس detail تاع classify_no_media باش combine يحذف المكرر
    Err(ExtractError::AuthRequired { site: "tiktok", detail:
        "TikTok returned the video metadata but withheld the media URL \
         (long/app-only or login-required video); no public stream without an account".into() })
}

fn urlencoding(s: &str) -> String {
    s.bytes().map(|b| match b {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
        _ => format!("%{b:02X}"),
    }).collect()
}

/// canonical Instagram: /p/<code>/ نظيف بلا params تتبع/لغة (hl/igsh...).
pub fn instagram_canonical_url(url: &str) -> Option<String> {
    let code = instagram_code_from_url(url)?;
    Some(format!("https://www.instagram.com/p/{code}/"))
}

/// oEmbed العام الرسمي: يثبت أن المنشور عام ويعطي العنوان/المؤلف/الصورة،
/// بصح ما يعطيش رابط وسائط. إذا وصلنا هنا فالصفحة/embed رجعو shell
/// تسجيل دخول بلا media؛ نعلنو الحد بصراحة بدل "private/unavailable" المضلل.
fn instagram_oembed_strategy(url: &str, ctx: &ExtractorContext) -> Result<MediaInfo, ExtractError> {
    let code = instagram_code_from_url(url)
        .ok_or_else(|| ExtractError::RuleOutdated { site: "instagram", detail: "cannot resolve shortcode for oEmbed".into() })?;
    let permalink = format!("https://www.instagram.com/reel/{code}/");
    let oembed_url = format!("https://www.instagram.com/api/v1/oembed/?url={}", urlencoding(&permalink));
    let headers = &site_rules("instagram", ctx).headers;
    let resp = ctx.http.get_text(&oembed_url, headers)
        .map_err(|e| ExtractError::Network(e.to_string()))?;
    if resp.status == 429 {
        return Err(ExtractError::RateLimited { site: "instagram", detail: "oEmbed HTTP 429".into(),
            retry_after_secs: getgo_net::retry_after_secs(&resp.headers) });
    }
    if resp.status == 404 || resp.status == 401 || resp.status == 403 {
        return Err(ExtractError::AuthRequired { site: "instagram", detail:
            "Instagram oEmbed refused this post (private/unavailable or login required); no public media".into() });
    }
    if resp.status != 200 {
        return Err(classify_blocked("instagram", resp.status, &resp.body));
    }
    let json: Value = serde_json::from_str(&resp.body).map_err(|_| ExtractError::RuleOutdated {
        site: "instagram", detail: "oEmbed returned non-JSON".into() })?;
    // بعض ردود oEmbed قد تحمل رابط وسائط مباشر مستقبلًا؛ نستعملوه إن وُجد.
    for key in ["video_url", "playback_url"] {
        if let Some(u) = json.get(key).and_then(|v| v.as_str()) {
            if u.starts_with("http") {
                return Ok(MediaInfo {
                    id: code.clone(), site: "instagram".into(),
                    title: json.get("title").and_then(|v| v.as_str()).unwrap_or("Instagram video").to_string(),
                    duration_secs: None,
                    thumbnail: json.get("thumbnail_url").and_then(|v| v.as_str()).map(|s| s.to_string()),
                    streams: vec![stream("oembed".into(), u.to_string(), None, None, None,
                        Some("avc1".into()), "https://www.instagram.com/")],
                    warnings: vec![],
                });
            }
        }
    }
    // PreviewOnly (تصميم Neon): منشور عام مؤكد بلا رابط وسائط = نتيجة نهائية
    // مخصصة ببطاقة معاينة وزر فتح، ماشي خطأ وماشي سبب لإعادة المحاولات.
    let author = json.get("author_name").and_then(|v| v.as_str())
        .map(|s| s.trim().trim_start_matches('@').to_string())
        .filter(|s| !s.is_empty());
    let title: String = json.get("title").and_then(|v| v.as_str()).unwrap_or("")
        .chars()
        .filter(|c| !c.is_control()
            && !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}'))
        .take(200).collect();
    Err(ExtractError::PreviewOnly(PreviewInfo {
        id: code.clone(),
        site: "instagram".into(),
        title: if title.trim().is_empty() { "Instagram post".into() } else { title.trim().to_string() },
        author,
        thumbnail: json.get("thumbnail_url").and_then(|v| v.as_str()).map(|s| s.to_string()),
        page_url: permalink,
        reason: "Instagram confirms this is a public post but provides no media URL \
                 without an account/session; open it on Instagram instead".into(),
    }))
}

fn instagram_embed_url(url: &str) -> Option<String> {
    // /reel/<code>/ أو /p/<code>/ أو /tv/<code>/
    for marker in ["/reel/", "/reels/", "/p/", "/tv/"] {
        if let Some(idx) = url.find(marker) {
            let code: String = url[idx + marker.len()..].chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').collect();
            if !code.is_empty() {
                return Some(format!("https://www.instagram.com/reel/{code}/embed/"));
            }
        }
    }
    None
}

/// تصنيف صريح لما الموقع يمنع/يطلب حساب — بلا أي محاولة تجاوز.
pub fn classify_blocked(site: &'static str, status: u16, body: &str) -> ExtractError {
    let lower = body.to_ascii_lowercase();
    if lower.contains("captcha") || lower.contains("verify you are human")
        || lower.contains("unusual activity") || lower.contains("checkpoint") {
        return ExtractError::BotCheck { site, detail: format!("HTTP {status} + captcha/checkpoint markers") };
    }
    if status == 401 || status == 403 || lower.contains("log in") || lower.contains("login") {
        return ExtractError::AuthRequired { site, detail: format!("HTTP {status}, login required for public access") };
    }
    ExtractError::Network(format!("{site} HTTP {status}"))
}

pub fn classify_no_media(site: &'static str, body: &str) -> ExtractError {
    // TikTok: metadata موجودة (itemStruct) بصح playAddr فارغ = الموقع حجب
    // رابط الوسائط (فيديو طويل/app-only ولا يطلب حساب)، ماشي login-wall عام.
    if site == "tiktok" && body.contains("itemStruct")
        && (body.contains("\"playAddr\":\"\"") || body.contains("\"playAddr\": \"\"")) {
        return ExtractError::AuthRequired { site, detail:
            "TikTok returned the video metadata but withheld the media URL \
             (long/app-only or login-required video); no public stream without an account".into() };
    }
    let lower = body.to_ascii_lowercase();
    if lower.contains("verify you are human")
        || lower.contains("please complete the security check")
        || lower.contains("confirm you're not a robot") {
        return ExtractError::BotCheck { site, detail: "security-check page, no public media JSON".into() };
    }
    if lower.contains("log in") || lower.contains("login")
        || lower.contains("\"is_private\":true") || lower.contains("this account is private")
        || lower.contains("content isn't available") || lower.contains("content is not available") {
        return ExtractError::AuthRequired { site, detail: "login-wall shell, no public media in page".into() };
    }
    ExtractError::RuleOutdated { site, detail: "no known media JSON/og:video in page (structure may have changed)".into() }
}

// ---------- helpers مشتركة ----------
pub fn html_unescape(s: &str) -> String {
    s.replace("&amp;", "&").replace("&quot;", "\"").replace("&#39;", "'")
        .replace("&lt;", "<").replace("&gt;", ">").replace("\\/", "/")
}
pub fn meta_content(html: &str, property: &str) -> Option<String> {
    for tag_start in html.match_indices("<meta").map(|(i, _)| i) {
        let end = html[tag_start..].find('>').map(|e| tag_start + e).unwrap_or(html.len());
        let tag = &html[tag_start..end];
        if tag.contains(property) {
            for quote in ['"', '\''] {
                if let Some(c) = tag.split(&format!("content={quote}")).nth(1) {
                    return Some(html_unescape(c.split(quote).next().unwrap_or("")));
                }
            }
        }
    }
    None
}
/// كل قيم "key":"..." في HTML/JSON مضمّن، مفكوكة JSON escapes.
pub fn json_string_values(html: &str, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    let needle = format!("\"{key}\":\"");
    let mut rest = html;
    while let Some(idx) = rest.find(&needle) {
        let after = &rest[idx + needle.len() - 1..]; // يبدا من quote الافتتاحية
        // امسح string JSON مع escapes
        let mut end = None;
        let bytes = after.as_bytes();
        let mut i = 1usize;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => i += 2,
                b'"' => { end = Some(i + 1); break; }
                _ => i += 1,
            }
        }
        if let Some(end) = end {
            if let Ok(v) = serde_json::from_str::<String>(&after[..end]) {
                if !v.is_empty() { out.push(html_unescape(&v)); }
            }
            rest = &after[end..];
        } else { break; }
    }
    out
}
fn script_json_by_id(html: &str, id: &str) -> Option<Value> {
    let marker = format!("id=\"{id}\"");
    let idx = html.find(&marker)?;
    let after = &html[idx..];
    let start = after.find('>')? + 1;
    let end = after[start..].find("</script>")? + start;
    serde_json::from_str(after[start..end].trim()).ok()
}
fn stream(id: String, url: String, w: Option<u32>, h: Option<u32>, kbps: Option<u32>,
          vcodec: Option<String>, referer: &str) -> MediaStream {
    let mut headers = HashMap::new();
    headers.insert("Referer".to_string(), referer.to_string());
    MediaStream {
        stream_id: id, kind: StreamKind::Muxed, url,
        container: Some("mp4".into()), vcodec, acodec: Some("mp4a".into()),
        width: w, height: h, bitrate_kbps: kbps, filesize: None, headers,
    }
}
fn dedupe(streams: &mut Vec<MediaStream>) {
    let mut seen = HashSet::new();
    streams.retain(|s| seen.insert(s.url.clone()));
}

// ---------- TikTok ----------
pub fn parse_tiktok_page(html: &str, final_url: &str) -> Option<MediaInfo> {
    let mut streams = Vec::new();
    let mut title = meta_content(html, "og:title").unwrap_or_default();
    let mut id = tiktok_id_from_url(final_url).unwrap_or_default();
    let mut duration = None;
    let mut thumbnail = meta_content(html, "og:image");
    // 1) __UNIVERSAL_DATA_FOR_REHYDRATION__ -> itemStruct
    // 2) SIGI_STATE -> ItemModule
    for script_id in ["__UNIVERSAL_DATA_FOR_REHYDRATION__", "SIGI_STATE"] {
        if let Some(json) = script_json_by_id(html, script_id) {
            if let Some(item) = find_tiktok_item(&json) {
                if id.is_empty() { id = item.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string(); }
                if title.is_empty() {
                    title = item.get("desc").and_then(|v| v.as_str()).unwrap_or("").to_string();
                }
                if let Some(video) = item.get("video") {
                    duration = video.get("duration").and_then(|v| v.as_f64());
                    if thumbnail.is_none() {
                        thumbnail = video.get("cover").and_then(|v| v.as_str()).map(|s| s.to_string());
                    }
                    let w = video.get("width").and_then(|v| v.as_u64()).map(|v| v as u32);
                    let h = video.get("height").and_then(|v| v.as_u64()).map(|v| v as u32);
                    if let Some(list) = video.get("bitrateInfo").and_then(|v| v.as_array()) {
                        for (i, b) in list.iter().enumerate() {
                            let pa = b.get("PlayAddr");
                            let url = pa.and_then(|p| p.get("UrlList")).and_then(|u| u.as_array())
                                .and_then(|a| a.first()).and_then(|u| u.as_str());
                            if let Some(url) = url {
                                streams.push(stream(
                                    format!("bitrate-{i}"), url.to_string(),
                                    pa.and_then(|p| p.get("Width")).and_then(|v| v.as_u64()).map(|v| v as u32).or(w),
                                    pa.and_then(|p| p.get("Height")).and_then(|v| v.as_u64()).map(|v| v as u32).or(h),
                                    b.get("Bitrate").and_then(|v| v.as_u64()).map(|v| (v / 1000) as u32),
                                    b.get("CodecType").and_then(|v| v.as_str()).map(|s| s.to_string()),
                                    "https://www.tiktok.com/"));
                            }
                        }
                    }
                    for (label, key) in [("play", "playAddr"), ("download", "downloadAddr")] {
                        if let Some(url) = video.get(key).and_then(|v| v.as_str()) {
                            if url.starts_with("http") {
                                streams.push(stream(label.into(), url.to_string(), w, h, None,
                                    video.get("codecType").and_then(|v| v.as_str()).map(|s| s.to_string()),
                                    "https://www.tiktok.com/"));
                            }
                        }
                    }
                }
            }
            if !streams.is_empty() { break; }
        }
    }
    // 3) مسح عام لأي playAddr/downloadAddr غير فارغ في JSON مضمّن آخر
    if streams.is_empty() {
        for key in ["playAddr", "downloadAddr"] {
            for url in json_string_values(html, key) {
                if url.starts_with("http") {
                    streams.push(stream(key.into(), url, None, None, None, None,
                        "https://www.tiktok.com/"));
                }
            }
        }
    }
    // 4) og:video
    if streams.is_empty() {
        if let Some(url) = meta_content(html, "og:video") {
            if url.starts_with("http") {
                streams.push(stream("og".into(), url, None, None, None, None, "https://www.tiktok.com/"));
            }
        }
    }
    dedupe(&mut streams);
    if streams.is_empty() { return None; }
    Some(MediaInfo {
        id: if id.is_empty() { "tiktok".into() } else { id },
        site: "tiktok".into(),
        title: if title.is_empty() { "TikTok video".into() } else { title },
        duration_secs: duration, thumbnail, streams, warnings: vec![],
    })
}
fn find_tiktok_item(v: &Value) -> Option<Value> {
    match v {
        Value::Object(map) => {
            if let Some(item) = map.get("itemStruct") {
                if item.get("video").is_some() { return Some(item.clone()); }
            }
            if let Some(module) = map.get("ItemModule").and_then(|m| m.as_object()) {
                for item in module.values() {
                    if item.get("video").is_some() { return Some(item.clone()); }
                }
            }
            for child in map.values() {
                if let Some(found) = find_tiktok_item(child) { return Some(found); }
            }
            None
        }
        Value::Array(arr) => arr.iter().find_map(find_tiktok_item),
        _ => None,
    }
}
pub fn tiktok_id_from_url(url: &str) -> Option<String> {
    let idx = url.find("/video/")?;
    let id: String = url[idx + 7..].chars().take_while(|c| c.is_ascii_digit()).collect();
    if id.is_empty() { None } else { Some(id) }
}

// ---------- Facebook ----------
pub fn parse_facebook_page(html: &str, final_url: &str) -> Option<MediaInfo> {
    let mut streams = Vec::new();
    // Relay/GraphQL JSON keys (HD أولًا)
    for (label, key, h) in [
        ("hd", "browser_native_hd_url", Some(720)),
        ("hd", "playable_url_quality_hd", Some(720)),
        ("sd", "browser_native_sd_url", Some(360)),
        ("sd", "playable_url", Some(360)),
    ] {
        for url in json_string_values(html, key) {
            if url.starts_with("http") {
                streams.push(stream(label.into(), url, None, h, None,
                    Some("avc1".into()), "https://www.facebook.com/"));
            }
        }
    }
    if streams.is_empty() {
        if let Some(url) = meta_content(html, "og:video") {
            if url.starts_with("http") {
                streams.push(stream("og".into(), url, None, None, None, None, "https://www.facebook.com/"));
            }
        }
    }
    dedupe(&mut streams);
    if streams.is_empty() { return None; }
    Some(MediaInfo {
        id: facebook_id_from_url(final_url).unwrap_or_else(|| "facebook".into()),
        site: "facebook".into(),
        title: meta_content(html, "og:title").unwrap_or_else(|| "Facebook video".into()),
        duration_secs: None,
        thumbnail: meta_content(html, "og:image"),
        streams, warnings: vec![],
    })
}
pub fn facebook_id_from_url(url: &str) -> Option<String> {
    for marker in ["/videos/", "/watch/?v=", "/reel/", "v="] {
        if let Some(idx) = url.find(marker) {
            let id: String = url[idx + marker.len()..].chars()
                .take_while(|c| c.is_ascii_alphanumeric()).collect();
            if id.len() >= 5 { return Some(id); }
        }
    }
    None
}

// ---------- Instagram ----------
pub fn parse_instagram_page(html: &str, final_url: &str) -> Option<MediaInfo> {
    let mut streams = Vec::new();
    // video_versions: [{url,width,height,...}] في JSON مضمّن بعض variants الصفحة
    for (i, (url, w, h)) in instagram_video_versions(html).into_iter().enumerate() {
        streams.push(stream(format!("version-{i}"), url, w, h, None,
            Some("avc1".into()), "https://www.instagram.com/"));
    }
    for key in ["video_url", "playback_url"] {
        for url in json_string_values(html, key) {
            if url.starts_with("http") && (url.contains(".mp4") || url.contains("cdninstagram") || url.contains("fbcdn")) {
                streams.push(stream(key.into(), url, None, None, None,
                    Some("avc1".into()), "https://www.instagram.com/"));
            }
        }
    }
    if streams.is_empty() {
        if let Some(url) = meta_content(html, "og:video:secure_url")
            .or_else(|| meta_content(html, "og:video")) {
            if url.starts_with("http") {
                let w = meta_content(html, "og:video:width").and_then(|v| v.parse().ok());
                let h = meta_content(html, "og:video:height").and_then(|v| v.parse().ok());
                streams.push(stream("og".into(), url, w, h, None, None, "https://www.instagram.com/"));
            }
        }
    }
    dedupe(&mut streams);
    if streams.is_empty() { return None; }
    Some(MediaInfo {
        id: instagram_code_from_url(final_url).unwrap_or_else(|| "instagram".into()),
        site: "instagram".into(),
        title: meta_content(html, "og:title").unwrap_or_else(|| "Instagram video".into()),
        duration_secs: None,
        thumbnail: meta_content(html, "og:image"),
        streams, warnings: vec![],
    })
}
/// عناصر "video_versions":[{...,"url":...,"width":N,"height":N}] من JSON مضمّن.
pub fn instagram_video_versions(html: &str) -> Vec<(String, Option<u32>, Option<u32>)> {
    let mut out = Vec::new();
    let mut rest = html;
    while let Some(idx) = rest.find("\"video_versions\"") {
        let after = &rest[idx..];
        // حدّ المصفوفة تقريبيًا عند أول ] بعد الفتح (عناصر مسطحة بلا مصفوفات داخلية)
        let chunk_end = after.find(']').map(|e| e + 1).unwrap_or(after.len().min(20000));
        let chunk = &after[..chunk_end.min(after.len())];
        // كل عنصر يبدا بـ { وينتهي بـ }
        for obj in chunk.split('{').skip(1) {
            let obj = obj.split('}').next().unwrap_or("");
            let wrapped = format!("{{{obj}}}");
            let url = json_string_values(&wrapped, "url").into_iter().next();
            if let Some(url) = url {
                if url.starts_with("http") {
                    let num = |key: &str| -> Option<u32> {
                        let needle = format!("\"{key}\":");
                        let i = obj.find(&needle)? + needle.len();
                        obj[i..].trim_start().chars().take_while(|c| c.is_ascii_digit())
                            .collect::<String>().parse().ok()
                    };
                    out.push((url, num("width"), num("height")));
                }
            }
        }
        if chunk_end >= after.len() { break; }
        rest = &after[chunk_end..];
        if out.len() >= 12 { break; }
    }
    out
}

pub fn instagram_code_from_url(url: &str) -> Option<String> {
    for marker in ["/reel/", "/reels/", "/p/", "/tv/"] {
        if let Some(idx) = url.find(marker) {
            let code: String = url[idx + marker.len()..].chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').collect();
            if !code.is_empty() { return Some(code); }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tiktok_universal_data_fixture() {
        let html = r#"<html><head><meta property="og:title" content="t"></head><body>
        <script id="__UNIVERSAL_DATA_FOR_REHYDRATION__" type="application/json">
        {"__DEFAULT_SCOPE__":{"webapp.video-detail":{"itemInfo":{"itemStruct":{
          "id":"123","desc":"hello","video":{"width":576,"height":1024,"duration":12,
          "cover":"https://cdn.example/c.jpg","playAddr":"https://cdn.example/play.mp4",
          "downloadAddr":"https://cdn.example/dl.mp4","codecType":"h264",
          "bitrateInfo":[{"Bitrate":1000000,"CodecType":"h265_hvc1",
            "PlayAddr":{"Width":1080,"Height":1920,"UrlList":["https://cdn.example/hd.mp4"]}}]}}}}}}
        </script></body></html>"#;
        let info = parse_tiktok_page(html, "https://www.tiktok.com/@u/video/123").unwrap();
        assert_eq!(info.id, "123");
        assert_eq!(info.max_height(), 1920);
        assert_eq!(info.streams.len(), 3);
        assert_eq!(info.duration_secs, Some(12.0));
    }
    #[test]
    fn tiktok_sigi_and_og_fallback() {
        let html = r#"<script id="SIGI_STATE">{"ItemModule":{"9":{"id":"9","desc":"d",
          "video":{"playAddr":"https://cdn.example/a.mp4","width":720,"height":1280}}}}</script>"#;
        assert_eq!(parse_tiktok_page(html, "https://vm.tiktok.com/x").unwrap().streams.len(), 1);
        let og = r#"<meta property="og:video" content="https://cdn.example/og.mp4">"#;
        assert_eq!(parse_tiktok_page(og, "https://vm.tiktok.com/x").unwrap().streams[0].stream_id, "og");
    }
    #[test]
    fn facebook_relay_keys() {
        let html = r#"{"browser_native_hd_url":"https:\/\/video.example\/hd.mp4?x=1\u0026y=2",
          "browser_native_sd_url":"https:\/\/video.example\/sd.mp4"}
          <meta property="og:title" content="FB &amp; title">"#;
        let info = parse_facebook_page(html, "https://www.facebook.com/watch/?v=123456789").unwrap();
        assert_eq!(info.streams.len(), 2);
        assert_eq!(info.streams[0].height, Some(720));
        assert!(info.streams[0].url.contains("x=1&y=2"));
        assert_eq!(info.title, "FB & title");
    }
    #[test]
    fn instagram_video_url_and_embed() {
        let html = r#"{"video_url":"https:\/\/cdn.example\/v.mp4?sig=1"}"#;
        let info = parse_instagram_page(html, "https://www.instagram.com/reel/ABC123/").unwrap();
        assert_eq!(info.id, "ABC123");
        assert_eq!(instagram_embed_url("https://www.instagram.com/p/XYZ/").unwrap(),
            "https://www.instagram.com/reel/XYZ/embed/");
        assert_eq!(instagram_canonical_url(
            "https://www.instagram.com/reel/Dg2-dxbRtGR/?hl=ar").unwrap(),
            "https://www.instagram.com/p/Dg2-dxbRtGR/");
    }
    #[test]
    fn instagram_video_versions_and_playback() {
        let html = r#"{"video_versions":[{"type":101,"width":720,"height":1280,
          "url":"https:\/\/cdninstagram.example\/v720.mp4?sig=1"},
          {"type":102,"width":480,"height":854,"url":"https://cdninstagram.example/v480.mp4"}],
          "playback_url":"https://video.fbcdn.example/p.mp4"}"#;
        let info = parse_instagram_page(html, "https://www.instagram.com/reel/ABC/").unwrap();
        assert_eq!(info.streams.len(), 3);
        assert_eq!(info.max_height(), 1280);
        assert_eq!(info.streams[0].width, Some(720));
    }
    #[test]
    fn tiktok_canonical_and_withheld_media() {
        assert_eq!(tiktok_canonical_url(
            "https://www.tiktok.com/@231.321/video/7725436018064674056?_r=1&_t=ZS-x").unwrap(),
            "https://www.tiktok.com/@231.321/video/7725436018064674056");
        let withheld = r#"{"itemStruct":{"id":"1","video":{"playAddr":"","duration":3393}}}"#;
        let err = classify_no_media("tiktok", withheld);
        assert_eq!(err.kind(), getgo_core::ErrorKind::AuthRequired);
        assert!(err.to_string().contains("withheld the media URL"));
        assert_eq!(err.to_string().matches("auth required").count(), 1);
    }
    #[test]
    fn classification_honest() {
        assert_eq!(classify_no_media("instagram", "Log in to Instagram").kind(),
            getgo_core::ErrorKind::AuthRequired);
        assert_eq!(classify_no_media("facebook", "please complete the security check").kind(),
            getgo_core::ErrorKind::BotCheck);
        assert_eq!(classify_no_media("tiktok", "<html>new structure</html>").kind(),
            getgo_core::ErrorKind::RuleOutdated);
        assert_eq!(classify_blocked("tiktok", 403, "captcha").kind(), getgo_core::ErrorKind::BotCheck);
    }
}
