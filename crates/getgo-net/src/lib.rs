//! getgo-net: HTTP client (ureq + rustls) + downloader بـ Range/resume + HLS segments.
//! ملاحظة صريحة: هذا ماشي stealth/TLS-fingerprint client (wreq مؤجل)؛
//! يخدم للروابط العامة، والمواقع اللي تمنع بلا حساب نعلنوها blocker ماشي نتجاوزوها.
use getgo_core::DownloadEvent;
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

/// أي طلب خارجي: HTTPS فقط، بلا credentials، بورت 443 فقط، وhost ماشي IP خاص.
pub fn validate_public_url(url: &str) -> Result<String, NetError> {
    let (scheme, host, port) = parse_url_parts(url)?;
    if scheme != "https" {
        return Err(NetError("blocked URL: only https is allowed".into()));
    }
    if port.map(|p| p != 443).unwrap_or(false) {
        return Err(NetError("blocked URL: only port 443 is allowed".into()));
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

fn host_is(host: &str, domain: &str) -> bool {
    host == domain || host.ends_with(&format!(".{domain}"))
}

/// Allowlist روابط المستخدم في واجهة الويب (بلا YouTube، كما قرر تقي).
pub fn validate_supported_web_url(url: &str) -> Result<&'static str, NetError> {
    let host = validate_public_url(url)?;
    let pinterest = host == "pin.it" || host.split('.').any(|part| part == "pinterest");
    if host_is(&host, "tiktok.com") { return Ok("tiktok"); }
    if pinterest { return Ok("pinterest"); }
    if host_is(&host, "facebook.com") || host == "fb.watch" || host == "fb.com" { return Ok("facebook"); }
    if host_is(&host, "instagram.com") { return Ok("instagram"); }
    Err(NetError("unsupported URL: only TikTok, Pinterest, Facebook and Instagram public links".into()))
}

#[derive(Clone)]
pub struct HttpClient {
    agent: ureq::Agent,
    pub user_agent: String,
    allow_private: bool,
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
            user_agent: user_agent.to_string(), allow_private: false }
    }
    pub fn new(user_agent: &str) -> Self {
        Self::with_timeout(user_agent, 60)
    }
    #[cfg(test)]
    fn new_allowing_private_for_tests(user_agent: &str) -> Self {
        Self { agent: Self::build_agent(60, true),
            user_agent: user_agent.to_string(), allow_private: true }
    }
    fn validate(&self, url: &str) -> Result<String, NetError> {
        if self.allow_private {
            let (_, host, _) = parse_url_parts(url)?;
            Ok(host)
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
        for hop in 0..=5 {
            let host = self.validate(&current)?;
            let mut req = self.agent.get(&current);
            if !current_headers.keys().any(|k| k.eq_ignore_ascii_case("user-agent")) {
                req = req.header("User-Agent", &self.user_agent);
            }
            for (k, v) in &current_headers { req = req.header(k, v); }
            if let Some((name, value)) = &extra_header { req = req.header(*name, value); }
            let resp = req.call().map_err(ne)?;
            let status = resp.status().as_u16();
            if matches!(status, 301 | 302 | 303 | 307 | 308) && hop < 5 {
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
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() { std::fs::create_dir_all(parent).map_err(ne)?; }
    }
    let part = part_path(dest);
    let mut downloaded = std::fs::metadata(&part).map(|m| m.len()).unwrap_or(0);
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
                downloaded = 0;
                let mut file = std::fs::File::create(&part).map_err(ne)?;
                on_event(DownloadEvent::Started { total, resumed_from: 0 }); let mut reader = resp.body_mut().as_reader();
                let mut buf = [0u8; 64 * 1024];
                loop { let n = reader.read(&mut buf).map_err(ne)?; if n == 0 { break; }
                    file.write_all(&buf[..n]).map_err(ne)?; downloaded += n as u64;
                    on_event(DownloadEvent::Progress { downloaded, total }); }
                file.flush().map_err(ne)?;
                break;
            }
            416 if downloaded > 0 => { total = Some(downloaded); break; }
            other => return Err(NetError(format!("download HTTP {other} for {url}"))),
        }
        if !started { on_event(DownloadEvent::Started { total, resumed_from: downloaded }); started = true; }
        let mut file = std::fs::OpenOptions::new().create(true).append(true).open(&part).map_err(ne)?;
        let mut reader = resp.body_mut().as_reader();
        let mut buf = [0u8; 64 * 1024];
        let mut chunk_got = 0u64;
        loop { let n = reader.read(&mut buf).map_err(ne)?; if n == 0 { break; }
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
    if rel.starts_with("http://") || rel.starts_with("https://") {
        return rel.to_string();
    }
    if let Some(rest) = rel.strip_prefix("//") {
        let scheme = base.split("://").next().unwrap_or("https");
        return format!("{scheme}://{rest}");
    }
    // origin
    let mut parts = base.splitn(4, '/');
    let scheme = parts.next().unwrap_or("https:");
    let _ = parts.next();
    let host = parts.next().unwrap_or("");
    if rel.starts_with('/') {
        return format!("{scheme}//{host}{rel}");
    }
    let base_no_query = base.split('?').next().unwrap_or(base);
    let dir = base_no_query.rsplit_once('/').map(|(d, _)| d).unwrap_or(base_no_query);
    format!("{dir}/{rel}")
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
    let first = client.get_text(url, headers)?;
    if first.status != 200 {
        return Err(NetError(format!("HLS playlist HTTP {}", first.status)));
    }
    let entries = parse_m3u8(&first.body, &first.final_url);
    let segments: Vec<String> = if first.body.contains("#EXT-X-STREAM-INF") {
        let best = entries
            .iter()
            .max_by_key(|(bw, _)| bw.unwrap_or(0))
            .ok_or_else(|| NetError("HLS master has no variants".into()))?
            .1
            .clone();
        let media = client.get_text(&best, headers)?;
        if media.status != 200 {
            return Err(NetError(format!("HLS media playlist HTTP {}", media.status)));
        }
        parse_m3u8(&media.body, &media.final_url).into_iter().map(|(_, u)| u).collect()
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
    on_event(DownloadEvent::Started { total: None, resumed_from: downloaded });

    for (i, seg) in segments.iter().enumerate().skip(resumed) {
        let mut resp = client.get_validated(seg, headers, None)?;
        if resp.status().as_u16() != 200 {
            return Err(NetError(format!("HLS segment {i} HTTP {}", resp.status().as_u16())));
        }
        let mut reader = resp.body_mut().as_reader();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buf).map_err(ne)?;
            if n == 0 {
                break;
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
        assert!(validate_public_url("https://169.254.169.254/latest/meta-data/").is_err());
        assert!(validate_public_url("https://[::1]/").is_err());
        assert!(validate_public_url("https://example.com:8443/").is_err());
        assert!(!is_public_ip("10.0.0.1".parse().unwrap()));
        assert!(!is_public_ip("100.64.0.1".parse().unwrap()));
        assert!(!is_public_ip("fd00::1".parse().unwrap()));
        assert!(is_public_ip("8.8.8.8".parse().unwrap()));
    }
}
