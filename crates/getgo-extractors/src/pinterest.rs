//! Pinterest extractor: pin.it redirect -> صفحة pin -> __PWS_DATA__ video_list
//! fallback: og:video meta. روابط عامة فقط، بلا كوكيز حساب.
use crate::{host_matches, Extractor, ExtractorContext};
use getgo_core::{ExtractError, MediaInfo, MediaStream, StreamKind};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

pub struct PinterestExtractor;

impl Extractor for PinterestExtractor {
    fn name(&self) -> &'static str {
        "pinterest"
    }
    fn can_handle(&self, url: &str) -> bool {
        host_matches(url, &["pinterest.com".into(), "pin.it".into()])
    }
    fn extract(&self, url: &str, ctx: &ExtractorContext) -> Result<MediaInfo, ExtractError> {
        let strategies = if ctx.rules.sites.pinterest.strategies.is_empty() {
            vec!["page_json".to_string()]
        } else { ctx.rules.sites.pinterest.strategies.clone() };
        // Pinterest يرجّع أحيانًا variant صفحة بلا video_list/og:video لنفس
        // الرابط العام، وvariant آخر فيه carousel_data. لذلك نشغّل كل
        // الاستراتيجيات المشروعة بالترتيب (الأصلية ثم canonical النظيفة ثم
        // إعادة الأصلية)، وrunner يعاود RuleOutdated بـbackoff محدود.
        let (mut info, report) = crate::resilience::run_strategies(
            "pinterest", &strategies, &ctx.rules.resilience, &ctx.limiter, Some(&ctx.health), true,
            |strategy| self.extract_once(url, strategy, ctx),
        ).map_err(|(e, _)| e)?;
        info.warnings.push(format!("strategies tried: {:?}", report.attempts.iter().map(|a| format!("{}#{}:{}", a.strategy, a.attempt, a.outcome)).collect::<Vec<_>>()));
        Ok(info)
    }
}
impl PinterestExtractor {
    fn extract_once(&self, url: &str, strategy: &str, ctx: &ExtractorContext) -> Result<MediaInfo, ExtractError> {
        // canonical_page: إذا عرفنا pin id من الرابط نفسه نطلب الصفحة
        // النظيفة مباشرة؛ وإذا كان pin.it نتبع redirect أولًا ثم نستعمل
        // final_url لاشتقاق canonical عند غياب بيانات الفيديو.
        if strategy == "canonical_page" {
            if let Some(id) = pin_id_from_url(url) {
                return self.fetch_and_parse(&format!("https://www.pinterest.com/pin/{id}/"), ctx);
            }
        }
        let (body, final_url) = self.fetch_page(url, ctx)?;
        match parse_pinterest_page(&body, &final_url, &ctx.rules.sites.pinterest.html_json_script_id) {
            Ok(info) => Ok(info),
            Err(e) if strategy == "canonical_page" => {
                let Some(id) = pin_id_from_url(&final_url) else { return Err(e) };
                let canonical = format!("https://www.pinterest.com/pin/{id}/");
                if canonical == final_url { return Err(e); }
                self.fetch_and_parse(&canonical, ctx)
            }
            Err(e) => Err(e),
        }
    }

    fn fetch_and_parse(&self, url: &str, ctx: &ExtractorContext) -> Result<MediaInfo, ExtractError> {
        let (body, final_url) = self.fetch_page(url, ctx)?;
        parse_pinterest_page(&body, &final_url, &ctx.rules.sites.pinterest.html_json_script_id)
    }

    fn fetch_page(&self, url: &str, ctx: &ExtractorContext) -> Result<(String, String), ExtractError> {
        let headers = &ctx.rules.sites.pinterest.headers;
        // ureq يتبع redirects: pin.it -> pinterest.com/pin/<id>/
        let resp = ctx
            .http
            .get_text(url, headers)
            .map_err(|e| ExtractError::Network(e.to_string()))?;
        if resp.status == 429 {
            return Err(ExtractError::RateLimited { site: "pinterest",
                detail: "HTTP 429".into(), retry_after_secs: getgo_net::retry_after_secs(&resp.headers) });
        }
        if resp.status == 401 || resp.status == 403 {
            return Err(ExtractError::AuthRequired { site: "pinterest", detail: format!("HTTP {}", resp.status) });
        }
        if resp.status == 404 {
            return Err(ExtractError::NotFound(url.to_string()));
        }
        if resp.status != 200 {
            return Err(ExtractError::Network(format!("pinterest HTTP {}", resp.status)));
        }
        Ok((resp.body, resp.final_url))
    }
}

pub fn pin_id_from_url(url: &str) -> Option<String> {
    let idx = url.find("/pin/")?;
    let rest = &url[idx + 5..];
    let id: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if id.is_empty() { None } else { Some(id) }
}

fn meta_content(html: &str, property: &str) -> Option<String> {
    // <meta property="og:video" content="..."> بأي ترتيب
    for tag_start in html.match_indices("<meta").map(|(i, _)| i) {
        let tag = &html[tag_start..html[tag_start..].find('>').map(|e| tag_start + e).unwrap_or(html.len())];
        if tag.contains(property) {
            if let Some(c) = tag.split("content=\"").nth(1) {
                return Some(html_unescape(c.split('"').next().unwrap_or("")));
            }
            if let Some(c) = tag.split("content='").nth(1) {
                return Some(html_unescape(c.split('\'').next().unwrap_or("")));
            }
        }
    }
    None
}

fn html_unescape(s: &str) -> String {
    s.replace("&amp;", "&").replace("&quot;", "\"").replace("&#39;", "'")
        .replace("&lt;", "<").replace("&gt;", ">")
}

/// بحث recursive على أي object اسمو video_list فيه variants بـ url
fn collect_video_lists(v: &Value, out: &mut Vec<Value>) {
    match v {
        Value::Object(map) => {
            if let Some(vl) = map.get("video_list") {
                if vl.is_object() {
                    out.push(vl.clone());
                }
            }
            for child in map.values() {
                collect_video_lists(child, out);
            }
        }
        Value::Array(arr) => {
            for child in arr {
                collect_video_lists(child, out);
            }
        }
        _ => {}
    }
}

/// محتوى كل <script>...</script> في الصفحة
fn script_blocks(html: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = html;
    while let Some(start) = rest.find("<script") {
        let after = &rest[start..];
        let Some(tag_end) = after.find('>') else { break };
        let content = &after[tag_end + 1..];
        let Some(end) = content.find("</script>") else { break };
        out.push(&content[..end]);
        rest = &content[end + 9..];
    }
    out
}

/// صيغ بديلة لاسم video_list في بنيات أحدث
fn collect_named_video_lists(v: &Value, out: &mut Vec<Value>) {
    match v {
        Value::Object(map) => {
            for key in ["v_hlsv4_video_list", "videoListMobile", "videoList"] {
                if let Some(vl) = map.get(key) {
                    if vl.is_object() {
                        out.push(vl.clone());
                    }
                }
            }
            for child in map.values() {
                collect_named_video_lists(child, out);
            }
        }
        Value::Array(arr) => {
            for child in arr {
                collect_named_video_lists(child, out);
            }
        }
        _ => {}
    }
}

fn streams_from_video_list(vl: &Value, list_index: usize, seen: &mut HashSet<String>) -> Vec<MediaStream> {
    let mut streams = Vec::new();
    if let Some(obj) = vl.as_object() {
        for (variant, data) in obj {
            let Some(url) = data.get("url").and_then(|u| u.as_str()) else { continue };
            if !seen.insert(url.to_string()) {
                continue;
            }
            let is_hls = url.contains(".m3u8") || variant.contains("HLS");
            streams.push(MediaStream {
                // carousel يقدر يحمل عدة slots بنفس أسماء variants؛
                // prefix برقم القائمة يخلي stream_id فريدًا بلا خلط.
                stream_id: format!("{list_index}-{variant}"),
                kind: if is_hls { StreamKind::Hls } else { StreamKind::Muxed },
                url: url.to_string(),
                container: Some(if is_hls { "m3u8".into() } else { "mp4".into() }),
                vcodec: Some("h264".into()),
                acodec: Some("aac".into()),
                width: data.get("width").and_then(|w| w.as_u64()).map(|w| w as u32),
                height: data.get("height").and_then(|h| h.as_u64()).map(|h| h as u32),
                bitrate_kbps: None,
                filesize: None,
                headers: HashMap::new(),
            });
        }
    }
    streams
}

pub fn parse_pinterest_page(html: &str, final_url: &str, script_id: &str) -> Result<MediaInfo, ExtractError> {
    let id = pin_id_from_url(final_url).unwrap_or_else(|| "unknown".into());
    let title = meta_content(html, "og:title")
        .or_else(|| meta_content(html, "twitter:title"))
        .unwrap_or_else(|| format!("pinterest-{id}"));
    let thumbnail = meta_content(html, "og:image");
    let mut warnings = Vec::new();
    let mut streams: Vec<MediaStream> = Vec::new();
    let mut seen = HashSet::new();

    // الاستراتيجية 1: أي script JSON فيه video_list
    // (في الصفحات الحقيقية البيانات تقدر تكون في __PWS_INITIAL_PROPS__ ماشي __PWS_DATA__)
    let mut found_script = false;
    for block in script_blocks(html) {
        if !block.contains("video_list") {
            continue;
        }
        found_script = true;
        if !block.trim_start().starts_with('{') { continue; }
        match serde_json::from_str::<Value>(block.trim()) {
            Ok(data) => {
                let mut lists = Vec::new();
                collect_video_lists(&data, &mut lists);
                // صيغ بديلة: v_hlsv4_video_list / videoListMobile
                collect_named_video_lists(&data, &mut lists);
                for (index, vl) in lists.iter().enumerate() {
                    streams.extend(streams_from_video_list(vl, index, &mut seen));
                }
            }
            Err(e) => warnings.push(format!("script JSON parse failed: {e}")),
        }
    }
    if !found_script {
        warnings.push(format!("no script with video_list found (expected {script_id} or __PWS_INITIAL_PROPS__)"));
    }

    // الاستراتيجية 2: og:video
    if streams.is_empty() {
        if let Some(video_url) = meta_content(html, "og:video") {
            if seen.insert(video_url.clone()) {
                let is_hls = video_url.contains(".m3u8");
                streams.push(MediaStream {
                    stream_id: "og-video".into(),
                    kind: if is_hls { StreamKind::Hls } else { StreamKind::Muxed },
                    url: video_url,
                    container: Some(if is_hls { "m3u8".into() } else { "mp4".into() }),
                    vcodec: None, acodec: None, width: None, height: None,
                    bitrate_kbps: None, filesize: None, headers: HashMap::new(),
                });
            }
        }
    }

    if streams.is_empty() {
        // صفحة وصلت بصح ما لقينا حتى فيديو: إما pin صورة، أو بنية تبدلت
        return Err(ExtractError::RuleOutdated {
            site: "pinterest",
            detail: format!("no video_list/og:video found (pin {id}); image pin or page structure changed. warnings: {}", warnings.join("; ")),
        });
    }
    streams.sort_by_key(|s| std::cmp::Reverse(s.height.unwrap_or(0)));
    Ok(MediaInfo {
        id, site: "pinterest".into(), title,
        duration_secs: None, thumbnail, streams, warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const FIXTURE: &str = r#"<html><head>
<meta property="og:title" content="Test &amp; Pin">
<meta property="og:image" content="https://i.pinimg.com/thumb.jpg">
<script id="__PWS_DATA__" type="application/json">{"props":{"initialReduxState":{"pins":{"123":{"videos":{"video_list":{"V_720P":{"url":"https://v.pinimg.com/videos/720.mp4","width":720,"height":1280},"V_HLSV4":{"url":"https://v.pinimg.com/videos/hls.m3u8","width":720,"height":1280}}}}}}}}</script>
</head></html>"#;

    #[test]
    fn parse_fixture() {
        let info = parse_pinterest_page(FIXTURE, "https://www.pinterest.com/pin/123/", "__PWS_DATA__").unwrap();
        assert_eq!(info.id, "123");
        assert_eq!(info.title, "Test & Pin");
        assert_eq!(info.streams.len(), 2);
        assert!(info.streams.iter().any(|s| s.kind == StreamKind::Hls));
        assert!(info.streams.iter().any(|s| s.height == Some(1280)));
    }
    #[test]
    fn carousel_slots_have_unique_stream_ids() {
        let html = r#"<script type="application/json">{"resource_response":{"data":{"carousel_data":{"carousel_slots":[{"videos":{"video_list":{"V_720P":{"url":"https://v.pinimg.com/a.mp4","width":720,"height":900}}}},{"videos":{"video_list":{"V_720P":{"url":"https://v.pinimg.com/b.mp4","width":720,"height":900}}}}]}}}}</script>"#;
        let info = parse_pinterest_page(html, "https://www.pinterest.com/pin/123/", "__PWS_DATA__").unwrap();
        let ids: HashSet<_> = info.streams.iter().map(|s| &s.stream_id).collect();
        assert_eq!(info.streams.len(), 2);
        assert_eq!(ids.len(), 2);
    }
    #[test]
    fn og_video_fallback() {
        let html = r#"<meta property="og:title" content="T"><meta property="og:video" content="https://v.pinimg.com/a.mp4">"#;
        let info = parse_pinterest_page(html, "https://www.pinterest.com/pin/9/", "__PWS_DATA__").unwrap();
        assert_eq!(info.streams.len(), 1);
    }
    #[test]
    fn no_video_is_rule_outdated() {
        let err = parse_pinterest_page("<html></html>", "https://www.pinterest.com/pin/9/", "__PWS_DATA__").unwrap_err();
        assert!(matches!(err, ExtractError::RuleOutdated { .. }));
    }
    #[test]
    fn pin_id_parse() {
        assert_eq!(pin_id_from_url("https://www.pinterest.com/pin/987654321/").unwrap(), "987654321");
    }
}
