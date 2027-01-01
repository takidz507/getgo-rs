//! GenericExtractor آمن للمواقع العامة، بعد extractors الخاصة.
//! يقرأ فقط معايير HTML العامة: video/source، og:video، JSON-LD
//! VideoObject، وروابط وسائط واضحة. كل مرشح يُفحص فعليًا قبل قبوله:
//! http/https قياسي، DNS عام عند الاتصال، 3 redirects، HTML حتى 2MB،
//! timeout 15s، وContent-Type + magic bytes وسائط فقط.
use crate::{host_of, Extractor, ExtractorContext};
use getgo_core::{ExtractError, MediaInfo, MediaStream, StreamKind};
use getgo_net::{resolve_url, validate_generic_url, validate_media_content, HttpClient};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

const HTML_MAX_BYTES: usize = 2 * 1024 * 1024;
const PROBE_BYTES: usize = 8 * 1024;
const MAX_CANDIDATES_TO_PROBE: usize = 12;

pub struct GenericExtractor;

#[derive(Debug, Clone)]
pub struct GenericCandidate {
    pub url: String,
    pub source: &'static str,
    pub priority: u8,
    pub width: Option<u32>,
    pub height: Option<u32>,
}

#[derive(Debug, Default)]
pub struct GenericPage {
    pub title: Option<String>,
    pub thumbnail: Option<String>,
    pub duration_secs: Option<f64>,
    pub candidates: Vec<GenericCandidate>,
}

impl Extractor for GenericExtractor {
    fn name(&self) -> &'static str { "generic" }

    fn can_handle(&self, url: &str) -> bool {
        validate_generic_url(url).is_ok()
    }

    fn extract(&self, url: &str, ctx: &ExtractorContext) -> Result<MediaInfo, ExtractError> {
        validate_generic_url(url)
            .map_err(|e| ExtractError::UnsupportedUrl(e.to_string()))?;
        ctx.limiter.wait("generic");
        let client = HttpClient::generic_with_timeout(&ctx.http.user_agent, 15);
        let mut headers = HashMap::new();
        headers.insert("Accept".to_string(),
            "text/html,application/xhtml+xml,video/*,audio/*,application/vnd.apple.mpegurl;q=0.9,*/*;q=0.1".into());
        headers.insert("Accept-Language".to_string(), "en-US,en;q=0.8,ar;q=0.6".into());
        let resp = client.get_generic_limited(url, &headers, HTML_MAX_BYTES)
            .map_err(|e| ExtractError::Network(e.to_string()))?;
        classify_status(resp.status, &resp.headers, url)?;

        let content_type = resp.headers.get("content-type").map(String::as_str);
        // رابط وسائط مباشر: نفس جلب prefix يثبت CT + magic بلا تحميل كامل.
        if let Ok((kind, container)) = validate_media_content(content_type, &resp.body) {
            let title = title_from_url(&resp.final_url);
            return Ok(MediaInfo {
                id: stable_id(&resp.final_url),
                site: "generic".into(),
                title,
                duration_secs: None,
                thumbnail: None,
                streams: vec![MediaStream {
                    stream_id: format!("generic-1-{container}"),
                    kind,
                    url: resp.final_url.clone(),
                    container: Some(container.into()),
                    vcodec: None,
                    acodec: None,
                    width: None,
                    height: height_hint(&resp.final_url),
                    bitrate_kbps: None,
                    filesize: resp.total_length,
                    headers: HashMap::new(),
                }],
                warnings: vec!["generic direct media validated by content-type and magic bytes".into()],
            });
        }

        let ct = content_type.unwrap_or("").split(';').next().unwrap_or("")
            .trim().to_ascii_lowercase();
        let looks_html = {
            let start = String::from_utf8_lossy(&resp.body[..resp.body.len().min(512)])
                .trim_start().to_ascii_lowercase();
            start.starts_with("<!doctype html") || start.starts_with("<html")
                || start.contains("<head") || start.contains("<body")
        };
        if !(ct.is_empty() && looks_html)
            && !matches!(ct.as_str(), "text/html" | "application/xhtml+xml") {
            return Err(ExtractError::NotFound(format!(
                "no public media found: unsupported generic content-type ({ct})"
            )));
        }
        if resp.truncated {
            return Err(ExtractError::Parse(
                "generic HTML exceeds 2MB safety cap".into(),
            ));
        }

        let html = String::from_utf8_lossy(&resp.body).to_string();
        let page = parse_generic_page(&html, &resp.final_url);
        if page.candidates.is_empty() {
            return Err(ExtractError::NotFound(
                "no public media found on page (video/source, og:video, JSON-LD VideoObject and direct media links checked)".into(),
            ));
        }

        let mut streams = Vec::new();
        let mut seen_final = HashSet::new();
        let mut rejected = 0usize;
        for candidate in page.candidates.iter().take(MAX_CANDIDATES_TO_PROBE) {
            if validate_generic_url(&candidate.url).is_err() || is_youtube_host(&candidate.url) {
                rejected += 1;
                continue;
            }
            if let Some(host) = host_of(&candidate.url) {
                ctx.limiter.wait(&format!("generic:{host}"));
            }
            let mut probe_headers = HashMap::new();
            probe_headers.insert("Referer".to_string(), resp.final_url.clone());
            probe_headers.insert("Accept".to_string(),
                "video/*,audio/*,application/vnd.apple.mpegurl,application/x-mpegurl".into());
            let probe = match client.get_generic_limited(
                &candidate.url, &probe_headers, PROBE_BYTES,
            ) {
                Ok(probe) if matches!(probe.status, 200 | 206) => probe,
                _ => {
                    rejected += 1;
                    continue;
                }
            };
            let Ok((kind, container)) = validate_media_content(
                probe.headers.get("content-type").map(String::as_str), &probe.body,
            ) else {
                rejected += 1;
                continue;
            };
            if !seen_final.insert(probe.final_url.clone()) {
                continue;
            }
            let mut stream_headers = HashMap::new();
            stream_headers.insert("Referer".to_string(), resp.final_url.clone());
            streams.push(MediaStream {
                stream_id: format!("generic-{}-{container}", streams.len() + 1),
                kind,
                url: probe.final_url.clone(),
                container: Some(container.into()),
                vcodec: None,
                acodec: None,
                width: candidate.width,
                height: candidate.height.or_else(|| height_hint(&probe.final_url)),
                bitrate_kbps: None,
                filesize: probe.total_length,
                headers: stream_headers,
            });
        }
        if streams.is_empty() {
            return Err(ExtractError::NotFound(format!(
                "no validated public media found on page ({rejected} candidates rejected by URL/content-type/magic checks)"
            )));
        }
        // الأعلى ارتفاعًا أولًا داخل نفس النوع؛ HLS يبقى قابلًا للتحميل كبديل.
        streams.sort_by_key(|s| std::cmp::Reverse((
            matches!(s.kind, StreamKind::Muxed),
            s.height.unwrap_or(0),
            s.filesize.unwrap_or(0),
        )));
        let mut warnings = vec![
            "generic extractor: public HTML media only; every stream validated by content-type and magic bytes".into(),
        ];
        if rejected > 0 {
            warnings.push(format!("{rejected} generic candidates rejected by safety/media validation"));
        }
        Ok(MediaInfo {
            id: stable_id(&resp.final_url),
            site: "generic".into(),
            title: page.title.unwrap_or_else(|| title_from_url(&resp.final_url)),
            duration_secs: page.duration_secs,
            thumbnail: page.thumbnail,
            streams,
            warnings,
        })
    }
}

fn classify_status(
    status: u16,
    headers: &HashMap<String, String>,
    url: &str,
) -> Result<(), ExtractError> {
    match status {
        200 | 206 => Ok(()),
        429 => Err(ExtractError::RateLimited {
            site: "generic",
            detail: "HTTP 429".into(),
            retry_after_secs: getgo_net::retry_after_secs(headers),
        }),
        401 | 403 => Err(ExtractError::AuthRequired {
            site: "generic",
            detail: format!("HTTP {status}; public page/media is not accessible without authorization"),
        }),
        404 | 410 => Err(ExtractError::NotFound(url.to_string())),
        other => Err(ExtractError::Network(format!("generic HTTP {other}"))),
    }
}

fn is_youtube_host(url: &str) -> bool {
    host_of(url).map(|host| {
        host == "youtube.com" || host.ends_with(".youtube.com")
            || host == "youtu.be" || host.ends_with(".youtu.be")
            || host == "youtube-nocookie.com" || host.ends_with(".youtube-nocookie.com")
    }).unwrap_or(false)
}

fn stable_id(url: &str) -> String {
    // FNV-1a: معرّف مستقر للكاش/الواجهة، ماشي استعمال أمني.
    let mut hash = 0xcbf29ce484222325u64;
    for byte in url.bytes() {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("generic-{hash:016x}")
}

fn title_from_url(url: &str) -> String {
    let path = url.split(['?', '#']).next().unwrap_or(url);
    let last = path.rsplit('/').find(|part| !part.is_empty()).unwrap_or("video");
    let stem = last.rsplit_once('.').map(|(stem, _)| stem).unwrap_or(last);
    let title = percent_decode(stem).replace(['-', '_'], " ");
    let title = title.trim().to_string();
    if title.is_empty() {
        host_of(url).unwrap_or_else(|| "Generic video".into())
    } else {
        title
    }
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(byte) = u8::from_str_radix(hex, 16) {
                    out.push(byte);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn height_hint(url: &str) -> Option<u32> {
    let lower = url.to_ascii_lowercase();
    for height in [2160u32, 1440, 1080, 720, 576, 480, 360, 240, 144] {
        if lower.contains(&format!("{height}p")) || lower.contains(&format!("_{height}.")) {
            return Some(height);
        }
    }
    None
}

fn html_unescape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 1..];
        let Some(end) = after.find(';').filter(|end| *end <= 10) else {
            out.push('&');
            rest = after;
            continue;
        };
        let entity = &after[..end];
        let decoded = match entity {
            "amp" => Some('&'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "nbsp" => Some(' '),
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                u32::from_str_radix(&entity[2..], 16).ok().and_then(char::from_u32)
            }
            _ if entity.starts_with('#') => {
                entity[1..].parse::<u32>().ok().and_then(char::from_u32)
            }
            _ => None,
        };
        if let Some(ch) = decoded {
            out.push(ch);
            rest = &after[end + 1..];
        } else {
            out.push('&');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

fn clean_text(value: &str) -> String {
    html_unescape(value).split_whitespace().collect::<Vec<_>>().join(" ")
}

fn parse_attrs(tag: &str) -> HashMap<String, String> {
    let bytes = tag.as_bytes();
    let mut attrs = HashMap::new();
    let mut i = 0usize;
    // تخطي اسم الوسم
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
        i += 1;
    }
    while i < bytes.len() {
        while i < bytes.len()
            && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/' || bytes[i] == b'>') {
            i += 1;
        }
        if i >= bytes.len() { break; }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && !matches!(bytes[i], b'=' | b'>' | b'/') {
            i += 1;
        }
        if name_start == i { break; }
        let name = tag[name_start..i].to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() { i += 1; }
        let mut value = String::new();
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() { i += 1; }
            if i < bytes.len() && matches!(bytes[i], b'"' | b'\'') {
                let quote = bytes[i];
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != quote { i += 1; }
                value = tag[start..i].to_string();
                if i < bytes.len() { i += 1; }
            } else {
                let start = i;
                while i < bytes.len()
                    && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                value = tag[start..i].to_string();
            }
        }
        attrs.insert(name, html_unescape(&value));
    }
    attrs
}

fn media_extension(url: &str) -> Option<String> {
    let path = url.split(['?', '#']).next().unwrap_or(url);
    let ext = path.rsplit('.').next()?.to_ascii_lowercase();
    if matches!(ext.as_str(),
        "mp4" | "webm" | "m3u8" | "mov" | "m4v" | "mkv" | "m4a" | "mp3"
        | "ogg" | "ogv" | "wav" | "flac" | "aac" | "ts") {
        Some(ext)
    } else {
        None
    }
}

fn add_candidate(
    page: &mut GenericPage,
    seen: &mut HashSet<String>,
    raw_url: &str,
    base_url: &str,
    source: &'static str,
    priority: u8,
    width: Option<u32>,
    height: Option<u32>,
) {
    let raw_url = html_unescape(raw_url.trim())
        .replace("\\/", "/")
        .replace("\\u0026", "&")
        .replace("\\u003d", "=");
    if raw_url.is_empty()
        || raw_url.starts_with("data:")
        || raw_url.starts_with("blob:")
        || raw_url.starts_with("javascript:") {
        return;
    }
    // أي scheme غير http/https (file:, ftp:, intent:...) يترفض قبل resolve،
    // وإلا يقدر يتحول شكليًا لمسار نسبي على origin الصفحة.
    if let Some((scheme, _)) = raw_url.split_once(':') {
        let scheme = scheme.to_ascii_lowercase();
        if scheme.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
            && !matches!(scheme.as_str(), "http" | "https") {
            return;
        }
    }
    let url = resolve_url(base_url, &raw_url);
    if validate_generic_url(&url).is_err() || is_youtube_host(&url) {
        return;
    }
    if seen.insert(url.clone()) {
        page.candidates.push(GenericCandidate { url, source, priority, width, height });
    }
}

fn attr_u32(attrs: &HashMap<String, String>, name: &str) -> Option<u32> {
    attrs.get(name).and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|v| *v > 0 && *v <= 16384)
}

fn json_u32(value: Option<&Value>) -> Option<u32> {
    match value {
        Some(Value::Number(n)) => n.as_u64().and_then(|v| u32::try_from(v).ok()),
        Some(Value::String(s)) => s.trim().parse::<u32>().ok(),
        Some(Value::Object(map)) => json_u32(map.get("value")),
        _ => None,
    }.filter(|v| *v > 0 && *v <= 16384)
}

fn parse_iso8601_duration(value: &str) -> Option<f64> {
    let rest = value.strip_prefix('P')?;
    let (days, rest) = match rest.split_once('D') {
        Some((days, rest)) => (days.parse::<f64>().ok()?, rest),
        None => (0.0, rest),
    };
    let rest = rest.strip_prefix('T').unwrap_or(rest);
    let mut total = days * 86400.0;
    let mut number = String::new();
    for ch in rest.chars() {
        if ch.is_ascii_digit() || ch == '.' {
            number.push(ch);
        } else {
            let amount = number.parse::<f64>().ok()?;
            total += match ch {
                'H' => amount * 3600.0,
                'M' => amount * 60.0,
                'S' => amount,
                _ => return None,
            };
            number.clear();
        }
    }
    if total > 0.0 { Some(total) } else { None }
}

fn collect_json_ld(
    value: &Value,
    page: &mut GenericPage,
    seen: &mut HashSet<String>,
    base_url: &str,
) {
    match value {
        Value::Object(map) => {
            let types: Vec<String> = match map.get("@type") {
                Some(Value::String(s)) => vec![s.to_ascii_lowercase()],
                Some(Value::Array(items)) => items.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_ascii_lowercase())).collect(),
                _ => Vec::new(),
            };
            if types.iter().any(|t| t == "videoobject" || t == "audioobject") {
                if page.title.is_none() {
                    page.title = map.get("name").or_else(|| map.get("headline"))
                        .and_then(|v| v.as_str()).map(clean_text)
                        .filter(|v| !v.is_empty());
                }
                if page.thumbnail.is_none() {
                    page.thumbnail = match map.get("thumbnailUrl") {
                        Some(Value::String(s)) => Some(resolve_url(base_url, s)),
                        Some(Value::Array(items)) => items.first()
                            .and_then(|v| v.as_str()).map(|s| resolve_url(base_url, s)),
                        Some(Value::Object(obj)) => obj.get("url")
                            .and_then(|v| v.as_str()).map(|s| resolve_url(base_url, s)),
                        _ => None,
                    };
                }
                if page.duration_secs.is_none() {
                    page.duration_secs = map.get("duration")
                        .and_then(|v| v.as_str()).and_then(parse_iso8601_duration);
                }
                let width = json_u32(map.get("width"));
                let height = json_u32(map.get("height"));
                match map.get("contentUrl") {
                    Some(Value::String(url)) => add_candidate(
                        page, seen, url, base_url, "json-ld", 20, width, height),
                    Some(Value::Array(items)) => {
                        for item in items {
                            if let Some(url) = item.as_str() {
                                add_candidate(page, seen, url, base_url,
                                    "json-ld", 20, width, height);
                            } else if let Some(url) = item.get("url").and_then(|v| v.as_str()) {
                                add_candidate(page, seen, url, base_url,
                                    "json-ld", 20, width, height);
                            }
                        }
                    }
                    Some(Value::Object(obj)) => {
                        if let Some(url) = obj.get("url").and_then(|v| v.as_str()) {
                            add_candidate(page, seen, url, base_url,
                                "json-ld", 20, width, height);
                        }
                    }
                    _ => {}
                }
            }
            for child in map.values() {
                collect_json_ld(child, page, seen, base_url);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_json_ld(item, page, seen, base_url);
            }
        }
        _ => {}
    }
}

fn scan_direct_media_links(
    html: &str,
    page: &mut GenericPage,
    seen: &mut HashSet<String>,
    base_url: &str,
) {
    let lower = html.to_ascii_lowercase();
    for ext in [".mp4", ".webm", ".m3u8", ".mov", ".m4v", ".mkv",
                ".m4a", ".mp3", ".ogg", ".ogv", ".wav", ".flac", ".aac"] {
        let mut offset = 0usize;
        while let Some(found) = lower[offset..].find(ext) {
            let ext_pos = offset + found;
            let mut start = ext_pos;
            while start > 0 {
                let ch = html.as_bytes()[start - 1];
                if ch.is_ascii_whitespace()
                    || matches!(ch, b'"' | b'\'' | b'<' | b'>' | b'(' | b')'
                        | b'[' | b']' | b'{' | b'}' | b'`') {
                    break;
                }
                start -= 1;
            }
            let mut end = ext_pos + ext.len();
            while end < html.len() {
                let ch = html.as_bytes()[end];
                if ch.is_ascii_whitespace()
                    || matches!(ch, b'"' | b'\'' | b'<' | b'>' | b'(' | b')'
                        | b'[' | b']' | b'{' | b'}' | b'`' | b'\\') {
                    break;
                }
                end += 1;
            }
            let raw = html[start..end].trim_end_matches(['.', ',', ';']);
            if raw.contains("://") || raw.starts_with('/') || raw.starts_with("./")
                || raw.starts_with("../") || raw.contains('/') {
                add_candidate(page, seen, raw, base_url, "direct-link", 70, None, None);
            }
            offset = ext_pos + ext.len();
            if page.candidates.len() >= 64 { return; }
        }
    }
}

pub fn parse_generic_page(html: &str, base_url: &str) -> GenericPage {
    let mut page = GenericPage::default();
    let mut seen = HashSet::new();
    let lower = html.to_ascii_lowercase();
    let bytes = html.as_bytes();
    let mut og_width = None;
    let mut og_height = None;
    let mut social_title_seen = false;
    let mut i = 0usize;

    while i < bytes.len() {
        let Some(tag_rel) = lower[i..].find('<') else { break };
        let tag_start = i + tag_rel;
        if lower[tag_start..].starts_with("<!--") {
            i = lower[tag_start + 4..].find("-->")
                .map(|end| tag_start + 4 + end + 3).unwrap_or(bytes.len());
            continue;
        }
        let mut name_end = tag_start + 1;
        if name_end < bytes.len() && bytes[name_end] == b'/' {
            i = name_end + 1;
            continue;
        }
        while name_end < bytes.len()
            && (bytes[name_end].is_ascii_alphanumeric() || bytes[name_end] == b'-') {
            name_end += 1;
        }
        if name_end == tag_start + 1 {
            i = tag_start + 1;
            continue;
        }
        let tag_name = &lower[tag_start + 1..name_end];
        // نهاية الوسم مع احترام quotes داخل attributes.
        let mut tag_end = name_end;
        let mut quote: Option<u8> = None;
        while tag_end < bytes.len() {
            let ch = bytes[tag_end];
            match quote {
                Some(q) if ch == q => quote = None,
                None if matches!(ch, b'"' | b'\'') => quote = Some(ch),
                None if ch == b'>' => break,
                _ => {}
            }
            tag_end += 1;
        }
        if tag_end >= bytes.len() { break; }
        let attrs = parse_attrs(&html[tag_start + 1..tag_end]);
        i = tag_end + 1;

        match tag_name {
            "title" => {
                if page.title.is_none() {
                    if let Some(close) = lower[i..].find("</title>") {
                        let title = clean_text(&html[i..i + close]);
                        if !title.is_empty() { page.title = Some(title); }
                    }
                }
            }
            "meta" => {
                let key = attrs.get("property").or_else(|| attrs.get("name"))
                    .map(|v| v.to_ascii_lowercase()).unwrap_or_default();
                let Some(content) = attrs.get("content") else { continue };
                match key.as_str() {
                    "og:video" | "og:video:url" | "og:video:secure_url"
                    | "twitter:player:stream" => add_candidate(
                        &mut page, &mut seen, content, base_url, "og:video", 10, None, None),
                    "og:audio" | "og:audio:url" | "og:audio:secure_url" => add_candidate(
                        &mut page, &mut seen, content, base_url, "og:audio", 15, None, None),
                    "og:title" | "twitter:title" => {
                        // عنوان اجتماعي صريح يتقدم على <title> العام.
                        if !social_title_seen {
                            let title = clean_text(content);
                            if !title.is_empty() {
                                page.title = Some(title);
                                social_title_seen = true;
                            }
                        }
                    }
                    "og:image" | "og:image:url" | "og:image:secure_url" | "twitter:image" => {
                        if page.thumbnail.is_none() {
                            page.thumbnail = Some(resolve_url(base_url, content));
                        }
                    }
                    "og:video:width" => og_width = content.trim().parse().ok(),
                    "og:video:height" => og_height = content.trim().parse().ok(),
                    _ => {}
                }
            }
            "video" => {
                if page.thumbnail.is_none() {
                    if let Some(poster) = attrs.get("poster") {
                        page.thumbnail = Some(resolve_url(base_url, poster));
                    }
                }
                if let Some(src) = attrs.get("src") {
                    add_candidate(&mut page, &mut seen, src, base_url, "video", 30,
                        attr_u32(&attrs, "width"), attr_u32(&attrs, "height"));
                }
            }
            "audio" => {
                if let Some(src) = attrs.get("src") {
                    add_candidate(&mut page, &mut seen, src, base_url, "audio", 35,
                        None, None);
                }
            }
            "source" => {
                if let Some(src) = attrs.get("src") {
                    add_candidate(&mut page, &mut seen, src, base_url, "source", 30,
                        attr_u32(&attrs, "width"), attr_u32(&attrs, "height"));
                }
            }
            "script" => {
                let Some(close_rel) = lower[i..].find("</script>") else { break };
                let content = &html[i..i + close_rel];
                let script_type = attrs.get("type").map(|v| v.to_ascii_lowercase())
                    .unwrap_or_default();
                if script_type.contains("ld+json") {
                    if let Ok(json) = serde_json::from_str::<Value>(content.trim()) {
                        collect_json_ld(&json, &mut page, &mut seen, base_url);
                    }
                }
                i += close_rel + "</script>".len();
            }
            _ => {
                for attr in ["href", "src", "data-src", "data-video", "data-url", "data-file"] {
                    if let Some(value) = attrs.get(attr) {
                        if media_extension(value).is_some() {
                            add_candidate(&mut page, &mut seen, value, base_url,
                                "direct-link", 60, None, None);
                        }
                    }
                }
            }
        }
        if page.candidates.len() >= 64 { break; }
    }

    scan_direct_media_links(html, &mut page, &mut seen, base_url);
    for candidate in &mut page.candidates {
        if candidate.source == "og:video" {
            candidate.width = candidate.width.or(og_width);
            candidate.height = candidate.height.or(og_height);
        }
    }
    page.candidates.sort_by_key(|c| (
        c.priority,
        std::cmp::Reverse(c.height.unwrap_or(0)),
    ));
    page
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_generic_sources() {
        let html = r#"
        <html><head><title>Fallback title</title>
        <meta property="og:title" content="درس &amp; فيديو">
        <meta property="og:image" content="/thumb.jpg">
        <meta property="og:video:secure_url" content="/media/og-720p.mp4?x=1&amp;y=2">
        <meta property="og:video:width" content="1280">
        <meta property="og:video:height" content="720">
        <script type="application/ld+json">
        {"@context":"https://schema.org","@type":"VideoObject","name":"JSON title",
         "contentUrl":"../media/json-1080p.webm","duration":"PT1M30S",
         "width":1920,"height":1080,"thumbnailUrl":"/json-thumb.jpg"}
        </script></head><body>
        <video poster="/poster.jpg" width="640" height="360">
          <source src="media/source-360p.mp4" type="video/mp4">
        </video>
        <a href="/media/direct.m3u8">HLS</a>
        <script>const fallback = "https://cdn.example.com/media/raw-480p.mp4";</script>
        </body></html>"#;
        let page = parse_generic_page(html, "https://example.com/watch/page.html");
        assert_eq!(page.title.as_deref(), Some("درس & فيديو"));
        assert_eq!(page.duration_secs, Some(90.0));
        assert_eq!(page.thumbnail.as_deref(), Some("https://example.com/thumb.jpg"));
        let urls: Vec<_> = page.candidates.iter().map(|c| c.url.as_str()).collect();
        assert!(urls.contains(&"https://example.com/media/og-720p.mp4?x=1&y=2"));
        assert!(urls.contains(&"https://example.com/media/json-1080p.webm"));
        assert!(urls.contains(&"https://example.com/watch/media/source-360p.mp4"));
        assert!(urls.contains(&"https://example.com/media/direct.m3u8"));
        assert!(urls.contains(&"https://cdn.example.com/media/raw-480p.mp4"));
        assert_eq!(page.candidates[0].source, "og:video");
        assert_eq!(page.candidates[0].height, Some(720));
    }

    #[test]
    fn rejects_unsafe_candidate_urls() {
        let html = r#"
        <video src="http://127.0.0.1:8080/private.mp4"></video>
        <video src="file:///etc/passwd.mp4"></video>
        <video src="https://user:pass@example.com/secret.mp4"></video>
        <video src="https://www.youtube.com/video.mp4"></video>
        <video src="/ok.mp4"></video>"#;
        let page = parse_generic_page(html, "https://example.com/page");
        assert_eq!(page.candidates.len(), 1);
        assert_eq!(page.candidates[0].url, "https://example.com/ok.mp4");
    }
}
