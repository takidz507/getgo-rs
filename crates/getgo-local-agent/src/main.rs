//! getgo-local-agent: محرك GetGo المحلي لليوتيوب فقط (فكرة نيون، تنفيذ حقيقي بلا mock).
//!
//! https://getgo.page يتصل مباشرة بـ http://127.0.0.1:47291 بلا إضافة متصفح:
//! CORS مقيد بـ Origin تاع getgo.page برك + Private Network Access، وفحص
//! صارم Host=127.0.0.1:47291 ضد DNS rebinding. الاقتران التلقائي: المحرك
//! يطبع رابط إطلاق https://getgo.page/#pair=<nonce> (nonce لمرة واحدة،
//! 60 ثانية؛ الصفحة تمسح الـhash فورًا وتبدّل nonce بتوكن مع 127.0.0.1).
//! ما كاين حتى /auto-token مفتوح. رمز 6 أرقام يبقى احتياطيًا.
//! الاستخراج والتحميل والدمج يخدمو بمحرك Rust الحقيقي (getgo-extractors +
//! getgo-net + getgo-postproc) من IP جهاز المستخدم. TikTok/Pinterest وباقي
//! المواقع يبقاو على خادم الموقع؛ هذا الوكيل يرفض أي رابط ماشي YouTube.
//! صفر yt-dlp، صفر Python، بلا PO token، بلا كوكيز حساب، بلا تجاوز حماية.
use getgo_core::{sanitize_filename, DownloadEvent, MediaInfo, StreamKind};
use getgo_extractors::{ExtractorContext, ExtractorRegistry};
use getgo_net::HttpClient;
use getgo_rules::{default_cache_path, load_rules};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const BIND_ADDR: &str = "127.0.0.1:47291";
const ALLOWED_ORIGIN: &str = "https://getgo.page";
const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const PAIR_TTL_SECS: u64 = 120;
const PAIR_MAX_ATTEMPTS: u32 = 5;
const SESSION_TTL_SECS: u64 = 1200;
const LAUNCH_NONCE_TTL_SECS: u64 = 60;
const LAUNCH_MAX_ATTEMPTS: u32 = 5;

// ---------------------------------------------------------------------------
// Adapter حقيقي فوق محرك getgo-rs (بديل mock تاع نيون)
// ---------------------------------------------------------------------------

pub struct GetGoCoreAdapter;

impl GetGoCoreAdapter {
    /// استخراج YouTube حقيقي عبر ExtractorRegistry (InnerTube، روابط عامة).
    fn inspect(&self, url: &str, quality: &str) -> Result<(MediaInfo, ExtractorContext), String> {
        if !is_youtube_url(url) {
            return Err("local engine is YouTube only; other sites use the website server".into());
        }
        let cap = quality_cap(quality);
        let ctx = make_ctx(Some(cap.unwrap_or(2160).min(2160)))?;
        let info = ExtractorRegistry::new()
            .extract(url, &ctx)
            .map_err(|e| public_text(&e.to_string()))?;
        Ok((info, ctx))
    }
}

fn make_ctx(desired_height: Option<u32>) -> Result<ExtractorContext, String> {
    let loaded = load_rules(None, Some(&default_cache_path())).map_err(|e| e.to_string())?;
    let http = HttpClient::with_timeout(getgo_net::DEFAULT_UA, loaded.rules.resilience.timeout_secs);
    let mut ctx = ExtractorContext::new(http, loaded.rules);
    ctx.desired_height = desired_height;
    ctx.auth_cookies = None; // روابط عامة فقط، أبدًا كوكيز حساب
    Ok(ctx)
}
fn quality_cap(q: &str) -> Option<u32> {
    match q {
        "best" | "2160" | "4k" | "audio" => None,
        other => other.trim_end_matches('p').parse().ok(),
    }
}
fn is_youtube_url(url: &str) -> bool {
    let u = url.trim().to_ascii_lowercase();
    let host = u
        .split("://")
        .nth(1)
        .unwrap_or(&u)
        .split(['/', '?', '#', ':'])
        .next()
        .unwrap_or("");
    matches!(
        host,
        "youtube.com" | "www.youtube.com" | "m.youtube.com" | "music.youtube.com"
            | "youtu.be" | "www.youtu.be" | "youtube-nocookie.com" | "www.youtube-nocookie.com"
    )
}
fn origin_allowed(origin: Option<&str>) -> bool {
    match origin {
        Some(ALLOWED_ORIGIN) => true,
        // أصل تطوير محلي صريح فقط (للاختبار)، الافتراضي getgo.page وحدها.
        Some(o) if std::env::var("GETGO_LOCAL_DEV_ORIGIN").ok().as_deref() == Some(o)
            && (o.starts_with("http://127.0.0.1:") || o.starts_with("http://localhost:")) => true,
        _ => false,
    }
}
/// تنقية دفاعية: بيانات جلسة داخلية ما توصلش للواجهة أبدًا.
fn public_text(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len());
    let mut rest = msg;
    while let Some(pos) = rest.find("visitorData") {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + "visitorData".len()..];
        let after = after.strip_prefix('=').or_else(|| after.strip_prefix(':')).unwrap_or(after);
        let skip = after
            .find(|c: char| c.is_whitespace() || c == '|' || c == ';')
            .unwrap_or(after.len());
        out.push_str("[session]");
        rest = &after[skip..];
    }
    out.push_str(rest);
    out.chars().take(500).collect()
}
fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    // getrandom = CSPRNG تاع نظام التشغيل (Windows/Linux/macOS)
    getrandom::getrandom(&mut buf).expect("OS random source unavailable");
    buf
}
fn random_hex(n: usize) -> String {
    random_bytes(n).iter().map(|b| format!("{b:02x}")).collect()
}
fn random_pair_code() -> String {
    let b = random_bytes(4);
    let v = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    format!("{:06}", 100_000 + (v % 900_000))
}

// ---------------------------------------------------------------------------
// الحالة: اقتران، توكنات، جلسات inspect، مهام تحميل
// ---------------------------------------------------------------------------

struct PendingPair {
    code: String,
    expires_at: Instant,
    attempts: u32,
}
struct Session {
    url: String,
    quality: String,
    created: Instant,
}
#[derive(Clone, Debug)]
struct Job {
    id: u64,
    url: String,
    quality: String,
    status: String,
    title: String,
    site: String,
    downloaded: u64,
    total: Option<u64>,
    message: String,
    file_name: Option<String>,
    file_path: Option<PathBuf>,
}
impl Job {
    fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "id": self.id, "url": self.url, "quality": self.quality,
            "status": self.status, "title": self.title, "site": self.site,
            "downloaded": self.downloaded, "total": self.total,
            "percent": self.total.filter(|t| *t > 0).map(|t| (self.downloaded * 100 / t).min(100)),
            "message": self.message, "file_name": self.file_name,
            "file_url": self.file_name.as_ref().map(|_| format!("/api/jobs/{}/file", self.id)),
        })
    }
}
struct State {
    engine: GetGoCoreAdapter,
    paired_tokens: Mutex<HashSet<String>>,
    pending_pairs: Mutex<HashMap<String, PendingPair>>,
    launch_nonce: Mutex<Option<(String, Instant, u32)>>,
    sessions: Mutex<HashMap<String, Session>>,
    jobs: Mutex<HashMap<u64, Job>>,
    next_id: Mutex<u64>,
    downloads: PathBuf,
    token_file: PathBuf,
}

fn agent_home() -> PathBuf {
    if let Ok(p) = std::env::var("GETGO_AGENT_HOME") {
        return PathBuf::from(p);
    }
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".getgo")
}
fn downloads_dir() -> PathBuf {
    if let Ok(p) = std::env::var("GETGO_DOWNLOADS") {
        return PathBuf::from(p);
    }
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join("Downloads").join("GetGo")
}
fn load_tokens(path: &PathBuf) -> HashSet<String> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
        .map(|v| v.into_iter().collect())
        .unwrap_or_default()
}
fn save_tokens(state: &State) {
    let tokens: Vec<String> = state.paired_tokens.lock().unwrap().iter().cloned().collect();
    if let Some(parent) = state.token_file.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if std::fs::write(&state.token_file, serde_json::to_string(&tokens).unwrap_or_default()).is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&state.token_file, std::fs::Permissions::from_mode(0o600));
        }
    }
}
fn token_ok(state: &State, headers: &HashMap<String, String>) -> bool {
    match headers.get("x-getgo-token") {
        Some(t) if !t.trim().is_empty() => state.paired_tokens.lock().unwrap().contains(t.trim()),
        _ => false,
    }
}

/// فحص صارم ضد DNS rebinding: Host لازم يكون حرفيًا 127.0.0.1:47291.
fn host_ok(headers: &HashMap<String, String>) -> bool {
    headers.get("host").map(|h| h.trim()) == Some(BIND_ADDR)
}
fn ct_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() { return false; }
    a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
/// nonce إطلاق صالح؟ (لمرة واحدة + 60 ثانية + سقف محاولات)
fn launch_nonce_valid(stored: &Option<(String, Instant, u32)>, provided: &str) -> bool {
    match stored {
        Some((nonce, expires_at, attempts)) => {
            Instant::now() < *expires_at && *attempts < LAUNCH_MAX_ATTEMPTS && ct_eq(nonce, provided)
        }
        None => false,
    }
}
/// توليد nonce إطلاق جديد (يلغي القديم) وطباعة رابط الاقتران التلقائي.
fn issue_launch_link(state: &Arc<State>) -> String {
    let nonce = random_hex(32);
    *state.launch_nonce.lock().unwrap() =
        Some((nonce.clone(), Instant::now() + Duration::from_secs(LAUNCH_NONCE_TTL_SECS), 0));
    let link = format!("{ALLOWED_ORIGIN}/#pair={nonce}");
    println!("\nAuto-pair link (single use, {LAUNCH_NONCE_TTL_SECS}s):\n  {link}");
    println!("Open it to pair automatically. Press Enter here for a fresh link.\n");
    link
}
fn open_in_browser(url: &str) {
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("cmd").args(["/C", "start", "", url]).spawn();
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(url).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
}

fn main() {
    let downloads = downloads_dir();
    let _ = std::fs::create_dir_all(&downloads);
    let token_file = agent_home().join("paired_tokens.json");
    let state = Arc::new(State {
        engine: GetGoCoreAdapter,
        paired_tokens: Mutex::new(load_tokens(&token_file)),
        pending_pairs: Mutex::new(HashMap::new()),
        launch_nonce: Mutex::new(None),
        sessions: Mutex::new(HashMap::new()),
        jobs: Mutex::new(HashMap::new()),
        next_id: Mutex::new(1),
        downloads,
        token_file,
    });
    let listener = TcpListener::bind(BIND_ADDR)
        .unwrap_or_else(|e| panic!("bind {BIND_ADDR} failed (already running?): {e}"));
    println!("GetGo local engine {AGENT_VERSION} (YouTube only) on http://{BIND_ADDR}");
    println!("Downloads: {}", state.downloads.display());
    println!("Keep this window open. Ctrl+C to stop. No account, no cookies, public links only.");
    let link = issue_launch_link(&state);
    if std::env::args().any(|a| a == "--open") {
        open_in_browser(&link);
    }
    // Enter = رابط إطلاق جديد (nonce جديد يلغي القديم)
    {
        let state = state.clone();
        std::thread::spawn(move || {
            let stdin = std::io::stdin();
            let mut line = String::new();
            loop {
                line.clear();
                match stdin.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => { issue_launch_link(&state); }
                }
            }
        });
    }
    for stream in listener.incoming() {
        if let Ok(stream) = stream {
            let state = state.clone();
            std::thread::spawn(move || handle(stream, &state));
        }
    }
}

// ---------------------------------------------------------------------------
// HTTP صافي (std) + CORS/PNA مقيد بـ getgo.page
// ---------------------------------------------------------------------------

fn handle(mut stream: TcpStream, state: &Arc<State>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let Some((method, path, body, headers)) = read_request(&mut stream) else { return };
    let origin = headers.get("origin").cloned();
    let cors_ok = origin_allowed(origin.as_deref());
    if !host_ok(&headers) {
        return respond(&mut stream, 403, "application/json", br#"{"error":"host not allowed"}"#, None);
    }
    // SSE progress: بث حي حتى تكمل المهمة
    if method == "GET" && path.starts_with("/events/") {
        if !cors_ok && headers.contains_key("origin") {
            return respond(&mut stream, 403, "application/json", br#"{"error":"origin not allowed"}"#, None);
        }
        if !token_ok(state, &headers) {
            return respond(&mut stream, 401, "application/json", br#"{"error":"pairing_required"}"#, origin.as_deref().filter(|_| cors_ok));
        }
        let id: u64 = path.trim_start_matches("/events/").split('?').next().unwrap_or("").parse().unwrap_or(0);
        return serve_events(&mut stream, state, id, origin.as_deref().filter(|_| cors_ok));
    }
    let (status, ctype, payload) = if method == "OPTIONS" {
        if cors_ok { (204, "text/plain", Vec::new()) }
        else { json_resp(403, serde_json::json!({"error": "origin not allowed"})) }
    } else {
        route(&method, &path, &body, state, &headers)
    };
    respond(&mut stream, status, ctype, &payload, origin.as_deref().filter(|_| cors_ok));
}
fn respond(stream: &mut TcpStream, status: u16, ctype: &str, payload: &[u8], cors_origin: Option<&str>) {
    let reason = match status {
        200 => "OK", 204 => "No Content", 400 => "Bad Request", 401 => "Unauthorized",
        403 => "Forbidden", 404 => "Not Found", 429 => "Too Many Requests", _ => "Error",
    };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n",
        payload.len()
    );
    if let Some(origin) = cors_origin {
        head.push_str(&format!(
            "Access-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Private-Network: true\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, X-GetGo-Token\r\nAccess-Control-Max-Age: 600\r\nVary: Origin, Access-Control-Request-Private-Network\r\n"
        ));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(payload);
}
fn serve_events(stream: &mut TcpStream, state: &Arc<State>, id: u64, cors_origin: Option<&str>) {
    let mut head = String::from(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-store\r\nConnection: close\r\n",
    );
    if let Some(origin) = cors_origin {
        head.push_str(&format!(
            "Access-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Private-Network: true\r\nVary: Origin\r\n"
        ));
    }
    head.push_str("\r\n");
    if stream.write_all(head.as_bytes()).is_err() { return; }
    let deadline = Instant::now() + Duration::from_secs(3600);
    let mut last = String::new();
    loop {
        let job = state.jobs.lock().unwrap().get(&id).cloned();
        let Some(job) = job else {
            let _ = stream.write_all(b"data: {\"stage\":\"error\",\"code\":\"not_found\",\"message\":\"job not found\"}\n\n");
            return;
        };
        let evt = match job.status.as_str() {
            "done" => serde_json::json!({"stage":"done","saved_path":job.file_path.as_ref().map(|p|p.display().to_string()),"file_name":job.file_name,"message":job.message}),
            "failed" => serde_json::json!({"stage":"error","code":"download_failed","message":job.message}),
            "muxing" => serde_json::json!({"stage":"muxing","message":job.message}),
            _ => serde_json::json!({"stage":"downloading","percent":job.total.filter(|t|*t>0).map(|t|(job.downloaded*100/t).min(100)),"downloaded":job.downloaded,"total":job.total,"status":job.status}),
        };
        let line = format!("data: {evt}\n\n");
        if line != last {
            if stream.write_all(line.as_bytes()).is_err() { return; }
            let _ = stream.flush();
            last = line;
        }
        if matches!(job.status.as_str(), "done" | "failed") || Instant::now() > deadline { return; }
        std::thread::sleep(Duration::from_millis(400));
    }
}
fn read_request(stream: &mut TcpStream) -> Option<(String, String, String, HashMap<String, String>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 { return None; }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") { header_end = pos + 4; break; }
        if buf.len() > 16384 { return None; }
    }
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut headers = HashMap::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let content_length: usize = headers.get("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
    if content_length > 65536 { return None; }
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 { break; }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_length);
    Some((method, path, String::from_utf8_lossy(&body).to_string(), headers))
}
fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}
fn json_resp(status: u16, v: serde_json::Value) -> (u16, &'static str, Vec<u8>) {
    (status, "application/json; charset=utf-8", serde_json::to_vec(&v).unwrap_or_default())
}

fn route(method: &str, path: &str, body: &str, state: &Arc<State>, headers: &HashMap<String, String>) -> (u16, &'static str, Vec<u8>) {
    let path = path.split('?').next().unwrap_or(path);
    // أي طلب من متصفح لازم Origin تاع getgo.page (CSRF محلي ممنوع)
    if headers.contains_key("origin") && !origin_allowed(headers.get("origin").map(|s| s.as_str())) {
        return json_resp(403, serde_json::json!({"error": "origin not allowed"}));
    }
    match (method, path) {
        ("GET", "/health") | ("GET", "/api/health") => json_resp(200, serde_json::json!({
            "status": "ok", "ok": true, "version": AGENT_VERSION,
            "paired": token_ok(state, headers),
            "local_engine": true, "youtube_only": true, "sites": ["youtube"],
            "zero_ytdlp": true, "zero_python": true })),
        ("POST", "/pair/launch") => {
            // تبادل nonce الإطلاق (لمرة واحدة، 60s) بتوكن. ماشي endpoint مفتوح:
            // بلا nonce الصحيح اللي بان غير في نافذة المحرك/رابط الإطلاق، يترفض.
            let req: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            let provided = req["nonce"].as_str().unwrap_or("").trim();
            let mut slot = state.launch_nonce.lock().unwrap();
            if !launch_nonce_valid(&slot, provided) {
                if let Some((_, _, attempts)) = slot.as_mut() {
                    *attempts += 1;
                    if *attempts >= LAUNCH_MAX_ATTEMPTS { *slot = None; }
                }
                return json_resp(401, serde_json::json!({"error": "invalid_or_expired_launch_nonce"}));
            }
            *slot = None; // لمرة واحدة: يُستهلك فورًا
            drop(slot);
            let token = format!("gg_{}", random_hex(24));
            state.paired_tokens.lock().unwrap().insert(token.clone());
            save_tokens(state);
            println!("Auto-paired with getgo.page via launch link.");
            json_resp(200, serde_json::json!({"token": token, "paired": true}))
        }
        ("POST", "/pair/request") => {
            let request_id = random_hex(16);
            let code = random_pair_code();
            println!("\n==========================================");
            println!("  GetGo Pairing Code: {code}");
            println!("  Enter this code on https://getgo.page");
            println!("==========================================\n");
            let mut pending = state.pending_pairs.lock().unwrap();
            pending.retain(|_, p| Instant::now() < p.expires_at);
            if pending.len() >= 5 {
                return json_resp(429, serde_json::json!({"error": "too many pairing requests, wait a minute"}));
            }
            pending.insert(request_id.clone(), PendingPair {
                code, expires_at: Instant::now() + Duration::from_secs(PAIR_TTL_SECS), attempts: 0,
            });
            json_resp(200, serde_json::json!({"request_id": request_id, "expires_in_secs": PAIR_TTL_SECS}))
        }
        ("POST", "/pair/confirm") => {
            let req: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            let request_id = req["request_id"].as_str().unwrap_or("");
            let code = req["code"].as_str().unwrap_or("").trim();
            let mut pending = state.pending_pairs.lock().unwrap();
            let Some(p) = pending.get_mut(request_id) else {
                return json_resp(400, serde_json::json!({"error": "invalid_request_id"}));
            };
            p.attempts += 1;
            let valid = Instant::now() < p.expires_at && p.code == code && p.attempts <= PAIR_MAX_ATTEMPTS;
            if !valid {
                if p.attempts >= PAIR_MAX_ATTEMPTS || Instant::now() >= p.expires_at {
                    pending.remove(request_id);
                }
                return json_resp(401, serde_json::json!({"error": "invalid_or_expired_code"}));
            }
            pending.remove(request_id);
            drop(pending);
            let token = format!("gg_{}", random_hex(24));
            state.paired_tokens.lock().unwrap().insert(token.clone());
            save_tokens(state);
            println!("Paired with getgo.page. YouTube downloads now run on this connection.");
            json_resp(200, serde_json::json!({"token": token}))
        }
        _ => {
            if !token_ok(state, headers) {
                return json_resp(401, serde_json::json!({"error": "pairing_required"}));
            }
            match (method, path) {
                ("POST", "/inspect") | ("POST", "/api/info") => {
                    let req: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
                    let url = req["url"].as_str().unwrap_or("").trim().to_string();
                    let quality = req["quality"].as_str().unwrap_or("1080").to_string();
                    if url.is_empty() { return json_resp(400, serde_json::json!({"error": "paste a YouTube link first"})); }
                    match state.engine.inspect(&url, &quality) {
                        Ok((info, _ctx)) => {
                            let session_id = random_hex(16);
                            let mut sessions = state.sessions.lock().unwrap();
                            sessions.retain(|_, s| s.created.elapsed().as_secs() < SESSION_TTL_SECS);
                            sessions.insert(session_id.clone(), Session { url, quality, created: Instant::now() });
                            let mut v = info_json(&info);
                            v["session_id"] = serde_json::json!(session_id);
                            v["mode"] = serde_json::json!("local");
                            json_resp(200, v)
                        }
                        Err(e) => json_resp(200, serde_json::json!({"error": e})),
                    }
                }
                ("POST", "/download") | ("POST", "/api/jobs") => {
                    let req: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
                    // Neon protocol: {session_id, pair_id} | website protocol: {url, quality}
                    let (url, quality) = if let Some(sid) = req["session_id"].as_str() {
                        let sessions = state.sessions.lock().unwrap();
                        match sessions.get(sid) {
                            Some(s) if s.created.elapsed().as_secs() < SESSION_TTL_SECS => (
                                s.url.clone(),
                                req["pair_id"].as_str().map(|p| p.to_string()).unwrap_or_else(|| s.quality.clone()),
                            ),
                            _ => return json_resp(400, serde_json::json!({"error": "session expired, inspect again"})),
                        }
                    } else {
                        (req["url"].as_str().unwrap_or("").trim().to_string(),
                         req["quality"].as_str().unwrap_or("1080").to_string())
                    };
                    if !is_youtube_url(&url) {
                        return json_resp(400, serde_json::json!({"error": "local engine is YouTube only; other sites use the website server"}));
                    }
                    {
                        let active = state.jobs.lock().unwrap().values()
                            .filter(|j| matches!(j.status.as_str(), "queued"|"extracting"|"downloading"|"muxing")).count();
                        if active >= 2 {
                            return json_resp(429, serde_json::json!({"error": "busy: max 2 concurrent jobs"}));
                        }
                    }
                    let id = { let mut n = state.next_id.lock().unwrap(); let id = *n; *n += 1; id };
                    let job = Job { id, url: url.clone(), quality: quality.clone(), status: "queued".into(),
                        title: String::new(), site: "youtube".into(), downloaded: 0, total: None,
                        message: "Queued".into(), file_name: None, file_path: None };
                    state.jobs.lock().unwrap().insert(id, job.clone());
                    let state2 = state.clone();
                    std::thread::spawn(move || run_job(&state2, id, url, quality));
                    let mut v = job.json();
                    v["job_id"] = serde_json::json!(id.to_string());
                    json_resp(200, v)
                }
                ("GET", "/api/jobs") => {
                    let mut jobs: Vec<_> = state.jobs.lock().unwrap().values().cloned().collect();
                    jobs.sort_by_key(|j| std::cmp::Reverse(j.id));
                    json_resp(200, serde_json::json!({"jobs": jobs.iter().map(|j| j.json()).collect::<Vec<_>>()}))
                }
                _ => {
                    if method == "GET" {
                        if let Some(rest) = path.strip_prefix("/api/jobs/") {
                            if let Some(id_str) = rest.strip_suffix("/file") {
                                if let Ok(id) = id_str.parse::<u64>() { return serve_file(state, id); }
                            }
                            if let Ok(id) = rest.parse::<u64>() {
                                if let Some(job) = state.jobs.lock().unwrap().get(&id) {
                                    return json_resp(200, job.json());
                                }
                            }
                        }
                    }
                    json_resp(404, serde_json::json!({"error": "not found"}))
                }
            }
        }
    }
}
fn serve_file(state: &Arc<State>, id: u64) -> (u16, &'static str, Vec<u8>) {
    let job = state.jobs.lock().unwrap().get(&id).cloned();
    let Some(job) = job else { return json_resp(404, serde_json::json!({"error": "job not found"})); };
    let Some(path) = job.file_path else {
        return json_resp(404, serde_json::json!({"error": "file not ready"}));
    };
    match std::fs::read(&path) {
        Ok(bytes) => (200, "application/octet-stream", bytes),
        Err(e) => json_resp(404, serde_json::json!({"error": format!("file missing: {e}")})),
    }
}
fn info_json(info: &MediaInfo) -> serde_json::Value {
    // formats بصيغة نيون (pair_id = quality) + streams بصيغة الموقع الحالية
    let mut heights: Vec<u32> = info.streams.iter().filter_map(|s| s.height).collect();
    heights.sort_unstable();
    heights.dedup();
    let mut formats: Vec<serde_json::Value> = heights.iter().rev().map(|h| serde_json::json!({
        "pair_id": h.to_string(), "label": format!("{h}p"), "height": h })).collect();
    if info.best_audio().is_some() {
        formats.push(serde_json::json!({"pair_id": "audio", "label": "Audio only"}));
    }
    serde_json::json!({
        "id": info.id, "site": info.site, "title": info.title,
        "duration_secs": info.duration_secs, "thumbnail": info.thumbnail,
        "max_height": info.max_height(),
        "warnings": info.warnings.iter().map(|w| public_text(w)).collect::<Vec<_>>(),
        "formats": formats,
        "best_pair": info.best_pair().map(|(v, a)| serde_json::json!({
            "video": v.stream_id, "video_height": v.height, "vcodec": v.vcodec,
            "audio": a.stream_id, "audio_kbps": a.bitrate_kbps, "acodec": a.acodec,
            "container": MediaInfo::pair_container(v, a)})),
        "streams": info.streams.iter().map(|s| serde_json::json!({
            "id": s.stream_id, "kind": format!("{:?}", s.kind),
            "width": s.width, "height": s.height, "vcodec": s.vcodec,
            "acodec": s.acodec, "kbps": s.bitrate_kbps, "container": s.container,
        })).collect::<Vec<_>>(),
    })
}

// ---------------------------------------------------------------------------
// تحميل حقيقي: استخراج -> زوج فيديو+صوت -> mux stream-copy (أو ملف واحد/صوت)
// ---------------------------------------------------------------------------

fn update_job(state: &Arc<State>, id: u64, f: impl FnOnce(&mut Job)) {
    if let Some(job) = state.jobs.lock().unwrap().get_mut(&id) { f(job); }
}
fn run_job(state: &Arc<State>, id: u64, url: String, quality: String) {
    let fail = |state: &Arc<State>, msg: String| update_job(state, id, |j| {
        j.status = "failed".into(); j.message = public_text(&msg);
    });
    update_job(state, id, |j| { j.status = "extracting".into(); j.message = "Extracting on your connection".into(); });
    let (info, ctx) = match state.engine.inspect(&url, &quality) {
        Ok(v) => v,
        Err(e) => return fail(state, e),
    };
    update_job(state, id, |j| {
        j.title = info.title.clone(); j.site = info.site.clone();
        j.status = "downloading".into(); j.message = "Downloading".into();
    });
    let cap = quality_cap(&quality);
    let stem = sanitize_filename(&info.title, &info.id);
    let dir = state.downloads.clone();
    let progress = |state: &Arc<State>, base: u64| {
        let state = state.clone();
        move |ev: DownloadEvent| match ev {
            DownloadEvent::Started { total, .. } => update_job(&state, id, |j| {
                if total.is_some() { j.total = total.map(|t| t + base); }
            }),
            DownloadEvent::Progress { downloaded, total } => update_job(&state, id, |j| {
                j.downloaded = base + downloaded;
                if total.is_some() { j.total = total.map(|t| t + base); }
            }),
            DownloadEvent::Done { bytes } => update_job(&state, id, |j| { j.downloaded = base + bytes; }),
        }
    };
    if quality == "audio" {
        let Some(a) = info.best_audio().or_else(|| info.download_candidates(None).first().copied()) else {
            return fail(state, "no audio stream".into());
        };
        let ext = a.container.as_deref().unwrap_or("m4a");
        let dest = dir.join(format!("{stem}.{ext}"));
        let mut cb = progress(state, 0);
        return match getgo_net::download_resume(&ctx.http, &a.url, &dest, &a.headers, &mut cb) {
            Ok(bytes) => update_job(state, id, |j| {
                j.status = "done".into();
                j.message = format!("Audio saved ({bytes} bytes) in {}", dir.display());
                j.file_name = dest.file_name().map(|n| n.to_string_lossy().to_string());
                j.file_path = Some(dest.clone());
            }),
            Err(e) => fail(state, format!("audio download failed: {e}")),
        };
    }
    if let Some((v, a)) = info.best_pair_at(cap) {
        let single = info.download_candidates(cap).first().copied();
        let single_h = single.and_then(|s| s.height).unwrap_or(0);
        let single_has_audio = single
            .map(|s| matches!(s.kind, StreamKind::Muxed | StreamKind::Hls))
            .unwrap_or(false);
        if v.height.unwrap_or(0) > single_h || !single_has_audio {
            let vext = v.container.as_deref().unwrap_or("mp4");
            let aext = a.container.as_deref().unwrap_or("m4a");
            let vdest = dir.join(format!("{stem}.{}p.video.{vext}", v.height.unwrap_or(0)));
            let adest = dir.join(format!("{stem}.audio.{aext}"));
            let mut base = 0u64;
            for stream in [v, a] {
                let dest = if stream.stream_id == v.stream_id { &vdest } else { &adest };
                let mut cb = progress(state, base);
                match getgo_net::download_resume(&ctx.http, &stream.url, dest, &stream.headers, &mut cb) {
                    Ok(bytes) => base += bytes,
                    Err(e) => return fail(state, format!("download {} failed: {e} (.part kept for resume)", stream.stream_id)),
                }
            }
            update_job(state, id, |j| { j.status = "muxing".into(); j.message = "Merging video + audio".into(); });
            let container = MediaInfo::pair_container(v, a);
            let muxed = dir.join(format!("{stem}.{}p.{container}", v.height.unwrap_or(0)));
            let mux_result = (|| -> Result<getgo_postproc::MuxReport, String> {
                let vb = std::fs::read(&vdest).map_err(|e| e.to_string())?;
                let ab = std::fs::read(&adest).map_err(|e| e.to_string())?;
                let (out, rep) = getgo_postproc::mux_pair(&vb, &ab).map_err(|e| e.to_string())?;
                std::fs::write(&muxed, &out).map_err(|e| e.to_string())?;
                Ok(rep)
            })();
            match mux_result {
                Ok(rep) => {
                    let _ = std::fs::remove_file(&vdest);
                    let _ = std::fs::remove_file(&adest);
                    update_job(state, id, |j| {
                        j.status = "done".into();
                        j.message = format!("Saved {}p with audio ({}) in {}", v.height.unwrap_or(0), rep.container, dir.display());
                        j.file_name = muxed.file_name().map(|n| n.to_string_lossy().to_string());
                        j.file_path = Some(muxed.clone());
                        j.downloaded = rep.bytes as u64;
                        j.total = Some(rep.bytes as u64);
                    });
                }
                Err(e) => update_job(state, id, |j| {
                    j.status = "done".into();
                    j.message = format!("Downloaded, but merging failed: {e} — separate files kept in {}", dir.display());
                    j.file_name = vdest.file_name().map(|n| n.to_string_lossy().to_string());
                    j.file_path = Some(vdest.clone());
                }),
            }
            return;
        }
    }
    let candidates = info.download_candidates(cap);
    if candidates.is_empty() { return fail(state, "no downloadable stream".into()); }
    let mut last_err = String::new();
    for stream in candidates.iter().take(3) {
        let ext = stream.container.as_deref().unwrap_or("mp4");
        let ext = if ext == "m3u8" { "ts" } else { ext };
        let dest = dir.join(format!("{stem}.{ext}"));
        let mut cb = progress(state, 0);
        let result = if stream.kind == StreamKind::Hls {
            getgo_net::download_hls(&ctx.http, &stream.url, &dest, &stream.headers, &mut cb)
        } else {
            getgo_net::download_resume(&ctx.http, &stream.url, &dest, &stream.headers, &mut cb)
        };
        match result {
            Ok(bytes) => {
                update_job(state, id, |j| {
                    j.status = "done".into();
                    j.message = format!("Saved ({bytes} bytes) in {}", dir.display());
                    j.file_name = dest.file_name().map(|n| n.to_string_lossy().to_string());
                    j.file_path = Some(dest.clone());
                });
                return;
            }
            Err(e) => last_err = e.to_string(),
        }
    }
    fail(state, format!("download failed: {last_err}"));
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn youtube_hosts_only() {
        assert!(is_youtube_url("https://youtu.be/abc"));
        assert!(is_youtube_url("https://www.youtube.com/watch?v=abc"));
        assert!(is_youtube_url("https://music.youtube.com/watch?v=abc"));
        assert!(!is_youtube_url("https://www.tiktok.com/@a/video/1"));
        assert!(!is_youtube_url("https://youtube.com.evil.example/watch"));
        assert!(!is_youtube_url("https://evil-youtube.com/watch"));
    }
    #[test]
    fn origin_restricted_to_getgo_page() {
        assert!(origin_allowed(Some("https://getgo.page")));
        assert!(!origin_allowed(Some("https://evil.example")));
        assert!(!origin_allowed(Some("http://getgo.page")));
        assert!(!origin_allowed(None));
    }
    #[test]
    fn pair_code_is_six_digits() {
        for _ in 0..50 {
            let c = random_pair_code();
            assert_eq!(c.len(), 6);
            assert!(c.chars().all(|ch| ch.is_ascii_digit()));
        }
        assert_eq!(random_hex(24).len(), 48);
    }
    #[test]
    fn host_strict_anti_rebinding() {
        let mut h = HashMap::new();
        h.insert("host".to_string(), "127.0.0.1:47291".to_string());
        assert!(host_ok(&h));
        for bad in ["evil.example", "evil.example:47291", "localhost:47291", "127.0.0.1", "127.0.0.1:8787", "getgo.page"] {
            h.insert("host".to_string(), bad.to_string());
            assert!(!host_ok(&h), "{bad}");
        }
        assert!(!host_ok(&HashMap::new()));
    }
    #[test]
    fn launch_nonce_single_use_window() {
        let nonce = random_hex(32);
        let ok = Some((nonce.clone(), Instant::now() + Duration::from_secs(60), 0));
        assert!(launch_nonce_valid(&ok, &nonce));
        assert!(!launch_nonce_valid(&ok, &random_hex(32)));
        assert!(!launch_nonce_valid(&ok, ""));
        let expired = Some((nonce.clone(), Instant::now() - Duration::from_secs(1), 0));
        assert!(!launch_nonce_valid(&expired, &nonce));
        let exhausted = Some((nonce.clone(), Instant::now() + Duration::from_secs(60), LAUNCH_MAX_ATTEMPTS));
        assert!(!launch_nonce_valid(&exhausted, &nonce));
        assert!(!launch_nonce_valid(&None, &nonce));
    }
    #[test]
    fn quality_caps() {
        assert_eq!(quality_cap("1080"), Some(1080));
        assert_eq!(quality_cap("720p"), Some(720));
        assert_eq!(quality_cap("best"), None);
        assert_eq!(quality_cap("audio"), None);
    }
}
