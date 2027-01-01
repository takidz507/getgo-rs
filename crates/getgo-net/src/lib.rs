//! getgo-net: HTTP client (ureq + rustls) + downloader بـ Range/resume + HLS segments.
//! ملاحظة صريحة: هذا ماشي stealth/TLS-fingerprint client (wreq مؤجل)؛
//! يخدم للروابط العامة، والمواقع اللي تمنع بلا حساب نعلنوها blocker ماشي نتجاوزوها.
use getgo_core::{DownloadEvent, StreamKind};
use ureq::ResponseExt;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::DefaultConnector;

pub const DEFAULT_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

#[derive(Debug)]
pub struct NetError(pub String);
impl std::fmt::Display for NetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for NetError {}
fn ne<E: std::fmt::Display>(e: E) -> NetError {
    NetError(e.to_string())
}

/// IP عام فقط: نرفض loopback/private/link-local/CGNAT/documentation/reserved.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_multicast()
                || v4.is_broadcast() || v4.is_documentation() || v4.is_unspecified()
                || o[0] == 0 || o[0] >= 240
                || (o[0] == 100 && (64..=127).contains(&o[1])) // CGNAT 100.64/10
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0/24
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))) // benchmarking
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() { return is_public_ip(IpAddr::V4(v4)); }
            let seg = v6.segments();
            !(v6.is_loopback() || v6.is_unspecified() || v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00 // unique local fc00::/7
                || (seg[0] & 0xffc0) == 0xfe80 // link local fe80::/10
                || (seg[0] == 0x2001 && seg[1] == 0x0db8) // documentation
                || seg[0] == 0x0100) // discard 100::/64-ish
        }
    }
}

#[derive(Debug, Default)]
struct PublicOnlyResolver;
impl Resolver for PublicOnlyResolver {
    fn resolve(&self, uri: &ureq::http::Uri, config: &ureq::config::Config,
        timeout: ureq::unversioned::transport::NextTimeout)
        -> Result<ResolvedSocketAddrs, ureq::Error> {
        let addrs = DefaultResolver::default().resolve(uri, config, timeout)?;
        // fail-closed: أي عنوان غير عام في نتيجة DNS يرفض الاتصال كاملًا،
        // والعناوين المرجعة هي نفسها اللي يتصل بها ureq (بلا إعادة حل).
        if addrs.iter().any(|addr| !is_public_ip(addr.ip())) {
            return Err(ureq::Error::HostNotFound);
        }
        Ok(addrs)
    }
}

fn parse_url_parts(url: &str) -> Result<(String, String, Option<u16>), NetError> {
    let (scheme, rest) = url.split_once("://")
        .ok_or_else(|| NetError("blocked URL: missing scheme".into()))?;
    let scheme = scheme.to_ascii_lowercase();
    let authority = rest.split(|c| c == '/' || c == '?' || c == '#').next().unwrap_or("");
    if authority.contains('@') {
        return Err(NetError("blocked URL: credentials are not allowed".into()));
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (host, tail) = stripped.split_once(']')
            .ok_or_else(|| NetError("blocked URL: bad IPv6 host".into()))?;
        let port = tail.strip_prefix(':').map(|v| v.parse::<u16>())
            .transpose().map_err(|_| NetError("blocked URL: bad port".into()))?;
        (host.to_ascii_lowercase(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) =>
                (host.to_ascii_lowercase(), Some(port.parse::<u16>()
                    .map_err(|_| NetError("blocked URL: bad port".into()))?)),
            _ => (authority.to_ascii_lowercase(), None),
        }
    };
    if host.is_empty() || host.contains(char::is_whitespace) {
        return Err(NetError("blocked URL: bad host".into()));
    }
    Ok((scheme, host.trim_end_matches('.').to_string(), port))
}

fn validate_url_policy(url: &str, generic_web: bool) -> Result<String, NetError> {
    let (scheme, host, port) = parse_url_parts(url)?;
    let standard_port = match scheme.as_str() {
        "https" => 443,
        "http" if generic_web => 80,
        _ if generic_web => {
            return Err(NetError("blocked URL: only http/https are allowed".into()));
        }
        _ => return Err(NetError("blocked URL: only https is allowed".into())),
    };
    if port.map(|p| p != standard_port).unwrap_or(false) {
        return Err(NetError(format!(
            "blocked URL: only standard port {standard_port} is allowed for {scheme}"
        )));
    }
    if host == "localhost" || host.ends_with(".localhost") || host.ends_with(".local")
        || host.ends_with(".internal") || host.ends_with(".home.arpa") {
        return Err(NetError("blocked URL: local host".into()));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !is_public_ip(ip) {
            return Err(NetError("blocked URL: non-public IP".into()));
        }
    }
    Ok(host)
}

/// أي طلب خارجي خاص: HTTPS فقط، بلا credentials، بورت 443 فقط، وhost ماشي IP خاص.
pub fn validate_public_url(url: &str) -> Result<String, NetError> {
    validate_url_policy(url, false)
}

/// GenericExtractor: http/https على البورت القياسي فقط (80/443)، بلا
/// credentials، وhost عام. فحص DNS الفعلي عند الاتصال في PublicOnlyResolver.
pub fn validate_generic_url(url: &str) -> Result<String, NetError> {
    validate_url_policy(url, true)
}

fn host_is(host: &str, domain: &str) -> bool {
    host == domain || host.ends_with(&format!(".{domain}"))
}

/// روابط واجهة الويب: extractors الخاصة أولًا (HTTPS)، ثم GenericExtractor
/// للمواقع العامة. YouTube محذوف من الواجهة بقرار تقي، فما يرجعش عبر generic.
pub fn validate_supported_web_url(url: &str) -> Result<&'static str, NetError> {
    let (_, host, _) = parse_url_parts(url)?;
    if host_is(&host, "youtube.com") || host_is(&host, "youtu.be")
        || host_is(&host, "youtube-nocookie.com") {
        return Err(NetError("unsupported URL: YouTube is not available on this site".into()));
    }
    let pinterest = host == "pin.it" || host.split('.').any(|part| part == "pinterest");
    let special = if host_is(&host, "tiktok.com") { Some("tiktok") }
        else if pinterest { Some("pinterest") }
        else if host_is(&host, "facebook.com") || host == "fb.watch" || host == "fb.com" {
            Some("facebook")
        } else if host_is(&host, "instagram.com") { Some("instagram") }
        else { None };
    if let Some(site) = special {
        validate_public_url(url)?;
        return Ok(site);
    }
    validate_generic_url(url)?;
    Ok("generic")
}

/// تحقق وسائط صارم: Content-Type وسائطي + magic bytes مطابقة.
/// يرجع نوع stream والحاوية؛ أي اختلاف/ملف تنفيذي/أرشيف/HTML يترفض.
pub fn validate_media_content(
    content_type: Option<&str>,
    prefix: &[u8],
) -> Result<(StreamKind, &'static str), NetError> {
    let ct = content_type.unwrap_or("")
        .split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    let reject = || NetError(format!("blocked media: content-type/magic mismatch ({ct})"));

    let text_start = {
        let mut bytes = prefix;
        if bytes.starts_with(&[0xef, 0xbb, 0xbf]) { bytes = &bytes[3..]; }
        while bytes.first().map(|b| b.is_ascii_whitespace()).unwrap_or(false) {
            bytes = &bytes[1..];
        }
        bytes
    };
    if text_start.starts_with(b"#EXTM3U") {
        if matches!(ct.as_str(),
            "application/vnd.apple.mpegurl" | "application/x-mpegurl"
            | "application/mpegurl" | "audio/mpegurl" | "audio/x-mpegurl"
            | "text/plain") {
            return Ok((StreamKind::Hls, "m3u8"));
        }
        return Err(reject());
    }
    if prefix.len() >= 12 && &prefix[4..8] == b"ftyp" {
        let brand = &prefix[8..12];
        if matches!(brand, b"M4A " | b"M4B " | b"M4P ") {
            if matches!(ct.as_str(), "audio/mp4" | "audio/x-m4a" | "audio/m4a") {
                return Ok((StreamKind::AudioOnly, "m4a"));
            }
            return Err(reject());
        }
        if brand == b"qt  " {
            if ct == "video/quicktime" { return Ok((StreamKind::Muxed, "mov")); }
            return Err(reject());
        }
        if matches!(ct.as_str(), "video/mp4" | "video/x-m4v" | "video/mpeg4") {
            return Ok((StreamKind::Muxed, "mp4"));
        }
        return Err(reject());
    }
    if prefix.starts_with(&[0x1a, 0x45, 0xdf, 0xa3]) {
        return match ct.as_str() {
            "video/webm" => Ok((StreamKind::Muxed, "webm")),
            "audio/webm" => Ok((StreamKind::AudioOnly, "webm")),
            "video/x-matroska" => Ok((StreamKind::Muxed, "mkv")),
            "audio/x-matroska" => Ok((StreamKind::AudioOnly, "mka")),
            _ => Err(reject()),
        };
    }
    if prefix.starts_with(b"OggS") {
        return match ct.as_str() {
            "audio/ogg" | "application/ogg" => Ok((StreamKind::AudioOnly, "ogg")),
            "video/ogg" => Ok((StreamKind::Muxed, "ogv")),
            _ => Err(reject()),
        };
    }
    if prefix.len() >= 12 && &prefix[0..4] == b"RIFF" && &prefix[8..12] == b"WAVE" {
        if matches!(ct.as_str(), "audio/wav" | "audio/x-wav" | "audio/wave") {
            return Ok((StreamKind::AudioOnly, "wav"));
        }
        return Err(reject());
    }
    if prefix.starts_with(b"fLaC") {
        if matches!(ct.as_str(), "audio/flac" | "audio/x-flac") {
            return Ok((StreamKind::AudioOnly, "flac"));
        }
        return Err(reject());
    }
    if prefix.starts_with(b"ID3")
        || (prefix.len() >= 2 && prefix[0] == 0xff && (prefix[1] & 0xe0) == 0xe0
            && ((prefix[1] >> 1) & 0x03) != 0)
    {
        if matches!(ct.as_str(), "audio/mpeg" | "audio/mp3") {
            return Ok((StreamKind::AudioOnly, "mp3"));
        }
        return Err(reject());
    }
    if prefix.len() >= 2 && prefix[0] == 0xff && (prefix[1] & 0xf6) == 0xf0 {
        if matches!(ct.as_str(), "audio/aac" | "audio/x-aac") {
            return Ok((StreamKind::AudioOnly, "aac"));
        }
        return Err(reject());
    }
    if prefix.starts_with(b"FLV\x01") {
        if matches!(ct.as_str(), "video/x-flv" | "video/flv") {
            return Ok((StreamKind::Muxed, "flv"));
        }
        return Err(reject());
    }
    if prefix.len() > 376 && prefix[0] == 0x47 && prefix[188] == 0x47 && prefix[376] == 0x47 {
        if matches!(ct.as_str(), "video/mp2t" | "video/mpeg") {
            return Ok((StreamKind::Muxed, "ts"));
        }
        return Err(reject());
    }
    Err(reject())
}

#[derive(Clone)]
pub struct HttpClient {
    agent: ureq::Agent,
    pub user_agent: String,
    allow_private: bool,
    generic_web: bool,
    max_redirects: usize,
}

pub struct LimitedResponse {
    pub status: u16,
    pub final_url: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    pub total_length: Option<u64>,
    pub truncated: bool,
}

pub struct HttpResponse {
    pub status: u16,
    pub final_url: String,
    pub body: String,
    /// response headers بمفاتيح lowercase؛ القيم المتكررة (Set-Cookie) تتجمع بـ "\n".
    pub headers: HashMap<String, String>,
}

fn collect_headers(resp: &ureq::http::Response<ureq::Body>) -> HashMap<String, String> {
    let mut out: HashMap<String, String> = HashMap::new();
    for (k, v) in resp.headers() {
        if let Ok(v) = v.to_str() {
            out.entry(k.as_str().to_ascii_lowercase())
                .and_modify(|old| { old.push('\n'); old.push_str(v); })
                .or_insert_with(|| v.to_string());
        }
    }
    out
}

impl Default for HttpClient {
    fn default() -> Self {
        Self::new(DEFAULT_UA)
    }
}

impl HttpClient {
    fn build_agent(timeout_secs: u64, allow_private: bool) -> ureq::Agent {
        let tls = ureq::tls::TlsConfig::builder()
            .root_certs(ureq::tls::RootCerts::PlatformVerifier).build();
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(timeout_secs.max(1))))
            .http_status_as_error(false)
            // redirects تتبع يدويًا باش نتحقق من كل hop قبل الاتصال.
            .max_redirects(0).tls_config(tls).build();
        if allow_private {
            ureq::Agent::new_with_config(config)
        } else {
            ureq::Agent::with_parts(config, DefaultConnector::default(), PublicOnlyResolver)
        }
    }
    pub fn with_timeout(user_agent: &str, timeout_secs: u64) -> Self {
        Self { agent: Self::build_agent(timeout_secs, false),
            user_agent: user_agent.to_string(), allow_private: false,
            generic_web: false, max_redirects: 5 }
    }
    /// عميل GenericExtractor: http/https قياسي، 3 redirects كحد أقصى،
    /// وresolver يرفض أي DNS غير عام عند الاتصال نفسه.
    pub fn generic_with_timeout(user_agent: &str, timeout_secs: u64) -> Self {
        Self { agent: Self::build_agent(timeout_secs, false),
            user_agent: user_agent.to_string(), allow_private: false,
            generic_web: true, max_redirects: 3 }
    }
    pub fn new(user_agent: &str) -> Self {
        Self::with_timeout(user_agent, 60)
    }
    pub fn is_generic_web(&self) -> bool { self.generic_web }
    #[cfg(test)]
    fn new_allowing_private_for_tests(user_agent: &str) -> Self {
        Self { agent: Self::build_agent(60, true),
            user_agent: user_agent.to_string(), allow_private: true,
            generic_web: false, max_redirects: 5 }
    }
    fn validate(&self, url: &str) -> Result<String, NetError> {
        if self.allow_private {
            let (_, host, _) = parse_url_parts(url)?;
            Ok(host)
        } else if self.generic_web {
            validate_generic_url(url)
        } else {
            validate_public_url(url)
        }
    }
    /// GET مع تتبع redirects يدويًا والتحقق من كل وجهة قبل طلبها.
    pub fn get_validated(&self, url: &str, headers: &HashMap<String, String>,
        extra_header: Option<(&str, String)>)
        -> Result<ureq::http::Response<ureq::Body>, NetError> {
        let mut current = url.to_string();
        let mut current_headers = headers.clone();
        for hop in 0..=self.max_redirects {
            let host = self.validate(&current)?;
            let mut req = self.agent.get(&current);
            if !current_headers.keys().any(|k| k.eq_ignore_ascii_case("user-agent")) {
                req = req.header("User-Agent", &self.user_agent);
            }
            for (k, v) in &current_headers { req = req.header(k, v); }
            if let Some((name, value)) = &extra_header { req = req.header(*name, value); }
            let resp = req.call().map_err(ne)?;
            let status = resp.status().as_u16();
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                if hop >= self.max_redirects {
                    return Err(NetError(format!(
                        "blocked URL: too many redirects (max {})", self.max_redirects
                    )));
                }
                let Some(location) = resp.headers().get("location")
                    .and_then(|v| v.to_str().ok()).map(str::to_string) else {
                    return Ok(resp);
                };
                let next = resolve_url(&current, &location);
                let next_host = self.validate(&next)?;
                if next_host != host {
                    // ما نسرّبوش cookies/auth لوجهة أخرى.
                    current_headers.retain(|k, _| !k.eq_ignore_ascii_case("cookie")
                        && !k.eq_ignore_ascii_case("authorization"));
                }
                current = next;
                continue;
            }
            return Ok(resp);
        }
        Err(NetError("blocked URL: too many redirects".into()))
    }

    pub fn get_text(&self, url: &str, headers: &HashMap<String, String>) -> Result<HttpResponse, NetError> {
        let mut resp = self.get_validated(url, headers, None)?;
        let status = resp.status().as_u16();
        let final_url = resp.get_uri().to_string();
        let headers = collect_headers(&resp);
        let body = resp.body_mut().read_to_string().map_err(ne)?;
        Ok(HttpResponse { status, final_url, body, headers })
    }

    /// جلب generic محدود: Range لأول max_bytes، تحقق من كل redirect،
    /// وقراءة max_bytes+1 فقط لاكتشاف التجاوز بلا تحميل ملف كامل.
    pub fn get_generic_limited(
        &self,
        url: &str,
        headers: &HashMap<String, String>,
        max_bytes: usize,
    ) -> Result<LimitedResponse, NetError> {
        if !self.generic_web {
            return Err(NetError("generic fetch requires generic HTTP client".into()));
        }
        if max_bytes == 0 {
            return Err(NetError("generic fetch max_bytes must be positive".into()));
        }
        let range = format!("bytes=0-{}", max_bytes - 1);
        let mut resp = self.get_validated(url, headers, Some(("Range", range)))?;
        let status = resp.status().as_u16();
        let final_url = resp.get_uri().to_string();
        let headers = collect_headers(&resp);
        let total_length = if status == 206 {
            headers.get("content-range")
                .and_then(|v| v.rsplit('/').next())
                .and_then(|v| v.trim().parse::<u64>().ok())
        } else {
            headers.get("content-length")
                .and_then(|v| v.trim().parse::<u64>().ok())
        };
        let mut body = Vec::with_capacity(max_bytes.min(64 * 1024));
        let mut reader = resp.body_mut().as_reader();
        let mut buf = [0u8; 16 * 1024];
        while body.len() <= max_bytes {
            let want = (max_bytes + 1 - body.len()).min(buf.len());
            let n = reader.read(&mut buf[..want]).map_err(ne)?;
            if n == 0 { break; }
            body.extend_from_slice(&buf[..n]);
        }
        let truncated = body.len() > max_bytes
            || total_length.map(|total| total > max_bytes as u64).unwrap_or(false);
        Ok(LimitedResponse { status, final_url, headers, body, total_length, truncated })
    }

    pub fn post_form(&self, url: &str, form_body: &str) -> Result<HttpResponse, NetError> {
        self.validate(url)?;
        let mut resp = self.agent.post(url)
            .header("User-Agent", &self.user_agent)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .send(form_body).map_err(ne)?;
        let status = resp.status().as_u16();
        let final_url = resp.get_uri().to_string();
        let headers = collect_headers(&resp);
        let body = resp.body_mut().read_to_string().map_err(ne)?;
        Ok(HttpResponse { status, final_url, body, headers })
    }

    pub fn post_json(&self, url: &str, json_body: &str, headers: &HashMap<String, String>) -> Result<HttpResponse, NetError> {
        self.validate(url)?;
        let mut req = self
            .agent
            .post(url)
            .header("User-Agent", &self.user_agent)
            .header("Content-Type", "application/json");
        for (k, v) in headers {
            req = req.header(k, v);
        }
        let mut resp = req.send(json_body).map_err(ne)?;
        let status = resp.status().as_u16();
        let final_url = resp.get_uri().to_string();
        let headers = collect_headers(&resp);
        let body = resp.body_mut().read_to_string().map_err(ne)?;
        Ok(HttpResponse { status, final_url, body, headers })
    }
}

/// Retry-After بالثواني من headers (صيغة رقمية فقط؛ HTTP-date تُتجاهل بصراحة).
pub fn retry_after_secs(headers: &HashMap<String, String>) -> Option<u64> {
    headers.get("retry-after").and_then(|v| v.trim().parse::<u64>().ok())
}

fn part_path(dest: &Path) -> PathBuf {
    let mut s = dest.as_os_str().to_os_string();
    s.push(".part");
    PathBuf::from(s)
}

/// تحميل مباشر مع استئناف: يكتب في `<dest>.part`، وإذا وُجد يطلب Range من آخر بايت.
/// إذا السيرفر تجاهل Range ورجع 200، نبدا من الصفر بصراحة. في النهاية rename إلى dest.
pub fn download_resume(
    client: &HttpClient,
    url: &str,
    dest: &Path,
    headers: &HashMap<String, String>,
    on_event: &mut dyn FnMut(DownloadEvent),
) -> Result<u64, NetError> {
    download_resume_capped(client, url, dest, headers, u64::MAX, on_event)
}

pub fn download_resume_capped(
    client: &HttpClient,
    url: &str,
    dest: &Path,
    headers: &HashMap<String, String>,
    max_bytes: u64,
    on_event: &mut dyn FnMut(DownloadEvent),
) -> Result<u64, NetError> {
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() { std::fs::create_dir_all(parent).map_err(ne)?; }
    }
    let part = part_path(dest);
    let mut downloaded = std::fs::metadata(&part).map(|m| m.len()).unwrap_or(0);
    if downloaded > max_bytes {
        let _ = std::fs::remove_file(&part);
        return Err(NetError(format!("download exceeds size cap ({max_bytes} bytes)")));
    }
    // تحميل مجزأ بـ Range دائمًا: بعض CDNs (googlevideo) ترجع 403 على GET كامل
    // وتقبل Range. chunk=10MB مع استئناف من آخر بايت في .part.
    const CHUNK: u64 = 1_000_000; // googlevideo يرجع 403 على Range أكبر من ~2-4MB في بيئة الاختبار
    let mut total: Option<u64> = None;
    let mut started = false;
    loop {
        if let Some(t) = total { if downloaded >= t { break; } }
        let end = downloaded + CHUNK - 1;
        let mut resp = client.get_validated(url, headers,
            Some(("Range", format!("bytes={downloaded}-{end}"))))?;
        let status = resp.status().as_u16();
        match status {
            206 => {
                if total.is_none() {
                    total = resp.headers().get("content-range").and_then(|v| v.to_str().ok())
                        .and_then(|v| v.rsplit('/').next()).and_then(|v| v.trim().parse::<u64>().ok());
                }
            }
            200 => {
                // السيرفر تجاهل Range: نبدا من الصفر ونقرا الكل مرة واحدة
                total = resp.headers().get("content-length").and_then(|v| v.to_str().ok())
                    .and_then(|v| v.trim().parse::<u64>().ok());
                if total.map(|t| t > max_bytes).unwrap_or(false) {
                    let _ = std::fs::remove_file(&part);
                    return Err(NetError(format!("download exceeds size cap ({max_bytes} bytes)")));
                }
                downloaded = 0;
                let mut file = std::fs::File::create(&part).map_err(ne)?;
                on_event(DownloadEvent::Started { total, resumed_from: 0 }); let mut reader = resp.body_mut().as_reader();
                let mut buf = [0u8; 64 * 1024];
                loop { let n = reader.read(&mut buf).map_err(ne)?; if n == 0 { break; }
                    if downloaded + n as u64 > max_bytes {
                        drop(file);
                        let _ = std::fs::remove_file(&part);
                        return Err(NetError(format!("download exceeds size cap ({max_bytes} bytes)")));
                    }
                    file.write_all(&buf[..n]).map_err(ne)?; downloaded += n as u64;
                    on_event(DownloadEvent::Progress { downloaded, total }); }
                file.flush().map_err(ne)?;
                break;
            }
            416 if downloaded > 0 => { total = Some(downloaded); break; }
            other => return Err(NetError(format!("download HTTP {other} for {url}"))),
        }
        if total.map(|t| t > max_bytes).unwrap_or(false) {
            let _ = std::fs::remove_file(&part);
            return Err(NetError(format!("download exceeds size cap ({max_bytes} bytes)")));
        }
        if !started { on_event(DownloadEvent::Started { total, resumed_from: downloaded }); started = true; }
        let mut file = std::fs::OpenOptions::new().create(true).append(true).open(&part).map_err(ne)?;
        let mut reader = resp.body_mut().as_reader();
        let mut buf = [0u8; 64 * 1024];
        let mut chunk_got = 0u64;
        loop { let n = reader.read(&mut buf).map_err(ne)?; if n == 0 { break; }
            if downloaded + n as u64 > max_bytes {
                drop(file);
                let _ = std::fs::remove_file(&part);
                return Err(NetError(format!("download exceeds size cap ({max_bytes} bytes)")));
            }
            file.write_all(&buf[..n]).map_err(ne)?; downloaded += n as u64; chunk_got += n as u64;
            on_event(DownloadEvent::Progress { downloaded, total }); }
        file.flush().map_err(ne)?;
        drop(file);
        if chunk_got == 0 { break; }
        if total.is_none() && chunk_got < CHUNK { total = Some(downloaded); break; }
    }
    if let Some(t) = total {
        if downloaded < t {
            return Err(NetError(format!("incomplete download: {downloaded}/{t} bytes (kept .part for resume)")));
        }
    }
    std::fs::rename(&part, dest).map_err(ne)?;
    on_event(DownloadEvent::Done { bytes: downloaded });
    Ok(downloaded)
}

/// تحليل m3u8: يرجع (is_master, variant_or_segment_urls مع bandwidth إن وجد)
pub fn parse_m3u8(text: &str, base_url: &str) -> Vec<(Option<u64>, String)> {
    let mut out = Vec::new();
    let mut pending_bw: Option<u64> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("#EXT-X-STREAM-INF") {
            pending_bw = line
                .split("BANDWIDTH=")
                .nth(1)
                .and_then(|s| s.split(|c: char| c == ',' || c.is_whitespace()).next())
                .and_then(|s| s.parse::<u64>().ok());
        } else if !line.is_empty() && !line.starts_with('#') {
            out.push((pending_bw.take(), resolve_url(base_url, line)));
        }
    }
    out
}

pub fn resolve_url(base: &str, rel: &str) -> String {
    let rel = rel.trim();
    if rel.starts_with("http://") || rel.starts_with("https://") {
        return rel.to_string();
    }
    let scheme = base.split("://").next().unwrap_or("https");
    if let Some(rest) = rel.strip_prefix("//") {
        return format!("{scheme}://{rest}");
    }
    let Some((_, after_scheme)) = base.split_once("://") else {
        return rel.to_string();
    };
    let (authority, base_tail) = match after_scheme.find('/') {
        Some(i) => (&after_scheme[..i], &after_scheme[i..]),
        None => (after_scheme, "/"),
    };
    let origin = format!("{scheme}://{authority}");
    if rel.starts_with('#') {
        return format!("{}{}", base.split('#').next().unwrap_or(base), rel);
    }
    if rel.starts_with('?') {
        let base_no_query = base.split(['?', '#']).next().unwrap_or(base);
        return format!("{base_no_query}{rel}");
    }
    let (rel_path, rel_suffix) = match rel.find(['?', '#']) {
        Some(i) => (&rel[..i], &rel[i..]),
        None => (rel, ""),
    };
    let base_path = base_tail.split(['?', '#']).next().unwrap_or("/");
    let joined = if rel_path.starts_with('/') {
        rel_path.to_string()
    } else {
        let dir = base_path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        format!("{dir}/{rel_path}")
    };
    // تطبيع . و.. بلا السماح بالخروج فوق جذر origin.
    let mut segments: Vec<&str> = Vec::new();
    for segment in joined.split('/') {
        match segment {
            "" | "." => {}
            ".." => { segments.pop(); }
            value => segments.push(value),
        }
    }
    let trailing = if joined.ends_with('/') && !segments.is_empty() { "/" } else { "" };
    format!("{origin}/{}{trailing}{rel_suffix}", segments.join("/"))
}

/// تحميل HLS: master -> أعلى bandwidth، ثم segments بالترتيب في .part
/// مع ملف حالة `<dest>.hls-state` فيه عدد segments المكتملة للاستئناف.
pub fn download_hls(
    client: &HttpClient,
    url: &str,
    dest: &Path,
    headers: &HashMap<String, String>,
    on_event: &mut dyn FnMut(DownloadEvent),
) -> Result<u64, NetError> {
    download_hls_capped(client, url, dest, headers, u64::MAX, on_event)
}

fn fetch_hls_playlist(
    client: &HttpClient,
    url: &str,
    headers: &HashMap<String, String>,
) -> Result<(String, String), NetError> {
    if client.is_generic_web() {
        let resp = client.get_generic_limited(url, headers, 2 * 1024 * 1024)?;
        if !matches!(resp.status, 200 | 206) {
            return Err(NetError(format!("HLS playlist HTTP {}", resp.status)));
        }
        if resp.truncated {
            return Err(NetError("blocked HLS playlist: exceeds 2MB".into()));
        }
        validate_media_content(
            resp.headers.get("content-type").map(String::as_str), &resp.body)?;
        Ok((String::from_utf8_lossy(&resp.body).to_string(), resp.final_url))
    } else {
        let resp = client.get_text(url, headers)?;
        if resp.status != 200 {
            return Err(NetError(format!("HLS playlist HTTP {}", resp.status)));
        }
        Ok((resp.body, resp.final_url))
    }
}

pub fn download_hls_capped(
    client: &HttpClient,
    url: &str,
    dest: &Path,
    headers: &HashMap<String, String>,
    max_bytes: u64,
    on_event: &mut dyn FnMut(DownloadEvent),
) -> Result<u64, NetError> {
    let (first_body, first_final_url) = fetch_hls_playlist(client, url, headers)?;
    let entries = parse_m3u8(&first_body, &first_final_url);
    let segments: Vec<String> = if first_body.contains("#EXT-X-STREAM-INF") {
        let best = entries
            .iter()
            .max_by_key(|(bw, _)| bw.unwrap_or(0))
            .ok_or_else(|| NetError("HLS master has no variants".into()))?
            .1
            .clone();
        let (media_body, media_final_url) = fetch_hls_playlist(client, &best, headers)?;
        parse_m3u8(&media_body, &media_final_url).into_iter().map(|(_, u)| u).collect()
    } else {
        entries.into_iter().map(|(_, u)| u).collect()
    };
    if segments.is_empty() {
        return Err(NetError("HLS playlist has no segments".into()));
    }

    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(ne)?;
        }
    }
    let part = part_path(dest);
    let mut state_os = dest.as_os_str().to_os_string();
    state_os.push(".hls-state");
    let state_path = PathBuf::from(state_os);
    let done_segments: usize = std::fs::read_to_string(&state_path)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let resumed = if done_segments > 0 && part.exists() { done_segments } else { 0 };
    let mut file = if resumed > 0 {
        std::fs::OpenOptions::new().append(true).open(&part).map_err(ne)?
    } else {
        std::fs::File::create(&part).map_err(ne)?
    };
    let mut downloaded = std::fs::metadata(&part).map(|m| m.len()).unwrap_or(0);
    if downloaded > max_bytes {
        drop(file);
        let _ = std::fs::remove_file(&part);
        let _ = std::fs::remove_file(&state_path);
        return Err(NetError(format!("download exceeds size cap ({max_bytes} bytes)")));
    }
    on_event(DownloadEvent::Started { total: None, resumed_from: downloaded });

    for (i, seg) in segments.iter().enumerate().skip(resumed) {
        let mut resp = client.get_validated(seg, headers, None)?;
        if resp.status().as_u16() != 200 {
            return Err(NetError(format!("HLS segment {i} HTTP {}", resp.status().as_u16())));
        }
        if client.is_generic_web() {
            let ct = resp.headers().get("content-type")
                .and_then(|v| v.to_str().ok()).unwrap_or("")
                .split(';').next().unwrap_or("").trim().to_ascii_lowercase();
            if !(ct.starts_with("video/") || ct.starts_with("audio/")
                || matches!(ct.as_str(), "application/octet-stream" | "binary/octet-stream")) {
                return Err(NetError(format!("blocked HLS segment content-type ({ct})")));
            }
        }
        if let Some(len) = resp.headers().get("content-length")
            .and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse::<u64>().ok()) {
            if downloaded + len > max_bytes {
                drop(file);
                let _ = std::fs::remove_file(&part);
                let _ = std::fs::remove_file(&state_path);
                return Err(NetError(format!("download exceeds size cap ({max_bytes} bytes)")));
            }
        }
        let mut reader = resp.body_mut().as_reader();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buf).map_err(ne)?;
            if n == 0 {
                break;
            }
            if downloaded + n as u64 > max_bytes {
                drop(file);
                let _ = std::fs::remove_file(&part);
                let _ = std::fs::remove_file(&state_path);
                return Err(NetError(format!("download exceeds size cap ({max_bytes} bytes)")));
            }
            file.write_all(&buf[..n]).map_err(ne)?;
            downloaded += n as u64;
        }
        file.flush().map_err(ne)?;
        std::fs::write(&state_path, format!("{}", i + 1)).map_err(ne)?;
        on_event(DownloadEvent::Progress { downloaded, total: None });
    }
    drop(file);
    std::fs::rename(&part, dest).map_err(ne)?;
    let _ = std::fs::remove_file(&state_path);
    on_event(DownloadEvent::Done { bytes: downloaded });
    Ok(downloaded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;

    #[test]
    fn m3u8_master_parse() {
        let text = "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=800000,RESOLUTION=640x360\nlow.m3u8\n#EXT-X-STREAM-INF:BANDWIDTH=2500000\nhi.m3u8\n";
        let v = parse_m3u8(text, "https://cdn.example.com/v/master.m3u8");
        assert_eq!(v.len(), 2);
        assert_eq!(v[1].0, Some(2500000));
        assert_eq!(v[1].1, "https://cdn.example.com/v/hi.m3u8");
    }

    #[test]
    fn resolve_relative() {
        assert_eq!(resolve_url("https://a.com/x/y.m3u8?tok=1", "seg1.ts"), "https://a.com/x/seg1.ts");
        assert_eq!(resolve_url("https://a.com/x/y.m3u8", "/seg.ts"), "https://a.com/seg.ts");
        assert_eq!(resolve_url("https://a.com/x/y/page.html", "../v.mp4?x=1"),
            "https://a.com/x/v.mp4?x=1");
        assert_eq!(resolve_url("http://a.com/x/page", "//cdn.example.com/v.webm"),
            "http://cdn.example.com/v.webm");
    }

    /// سيرفر محلي صغير يخدم Range: نختبر resume حقيقي بلا شبكة خارجية.
    #[test]
    fn resume_with_range_local_server() {
        let payload: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let payload_srv = payload.clone();
        let server = std::thread::spawn(move || {
            // طلب واحد فقط (طلب الاستئناف)
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut range_start = 0usize;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line.trim().is_empty() {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("range: bytes=") {
                    range_start = v.trim().split('-').next().unwrap_or("0").parse().unwrap_or(0);
                }
            }
            let mut stream = stream;
            let body = &payload_srv[range_start..];
            let head = format!(
                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {}-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                range_start,
                payload_srv.len() - 1,
                payload_srv.len(),
                body.len()
            );
            stream.write_all(head.as_bytes()).unwrap();
            stream.write_all(body).unwrap();
        });

        let dir = std::env::temp_dir().join(format!("getgo-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("file.bin");
        // .part فيه أول 40000 بايت كأن تحميل سابق تقطع
        std::fs::write(dir.join("file.bin.part"), &payload[..40_000]).unwrap();

        let client = HttpClient::new_allowing_private_for_tests(DEFAULT_UA);
        let mut resumed_from = 0u64;
        let n = download_resume(
            &client,
            &format!("http://127.0.0.1:{port}/file.bin"),
            &dest,
            &HashMap::new(),
            &mut |ev| {
                if let DownloadEvent::Started { resumed_from: r, .. } = ev {
                    resumed_from = r;
                }
            },
        )
        .unwrap();
        server.join().unwrap();
        assert_eq!(resumed_from, 40_000);
        assert_eq!(n, 100_000);
        assert_eq!(std::fs::read(&dest).unwrap(), payload);
        assert!(!dir.join("file.bin.part").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ssrf_allowlist_and_public_ip() {
        assert_eq!(validate_supported_web_url("https://vt.tiktok.com/abc/").unwrap(), "tiktok");
        assert_eq!(validate_supported_web_url("https://pin.it/abc").unwrap(), "pinterest");
        assert!(validate_supported_web_url("https://www.youtube.com/watch?v=x").is_err());
        assert!(validate_supported_web_url("https://127.0.0.1/admin").is_err());
        assert!(validate_supported_web_url("https://tiktok.com@127.0.0.1/").is_err());
        assert!(validate_supported_web_url("http://www.tiktok.com/@u/video/1").is_err());
        assert_eq!(validate_supported_web_url("https://example.com/watch").unwrap(), "generic");
        assert_eq!(validate_supported_web_url("http://example.com:80/watch").unwrap(), "generic");
        assert!(validate_supported_web_url("http://example.com:8080/watch").is_err());
        assert!(validate_supported_web_url("https://example.com:80/watch").is_err());
        assert!(validate_supported_web_url("file:///etc/passwd").is_err());
        assert!(validate_supported_web_url("https://user:pass@example.com/").is_err());
        assert!(validate_public_url("https://169.254.169.254/latest/meta-data/").is_err());
        assert!(validate_public_url("https://[::1]/").is_err());
        assert!(validate_public_url("https://example.com:8443/").is_err());
        assert!(!is_public_ip("10.0.0.1".parse().unwrap()));
        assert!(!is_public_ip("100.64.0.1".parse().unwrap()));
        assert!(!is_public_ip("fd00::1".parse().unwrap()));
        assert!(is_public_ip("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn media_content_type_and_magic_must_match() {
        let mp4 = [0, 0, 0, 24, b'f', b't', b'y', b'p', b'i', b's', b'o', b'm'];
        assert_eq!(validate_media_content(Some("video/mp4"), &mp4).unwrap().1, "mp4");
        assert!(validate_media_content(Some("application/octet-stream"), &mp4).is_err());
        assert!(validate_media_content(Some("video/mp4"), b"MZ\x90\x00").is_err());
        assert_eq!(validate_media_content(
            Some("application/vnd.apple.mpegurl"), b"#EXTM3U\n").unwrap().0,
            StreamKind::Hls);
        assert_eq!(validate_media_content(
            Some("video/webm"), &[0x1a, 0x45, 0xdf, 0xa3]).unwrap().1, "webm");
        assert!(validate_media_content(Some("text/html"), b"<html>").is_err());
    }
}
