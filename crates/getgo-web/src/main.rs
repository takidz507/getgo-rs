//! getgo-web: موقع GetGo المحلي — server Rust صافي (std TcpListener، بلا framework)
//! يدمج محرك getgo-rs: info/doctor، اختيار جودة، تحميل مع progress، قائمة مهام، mux.
//! بلا نشر عام افتراضيًا: يربط 127.0.0.1:8787 (HOST/PORT env للـVPS خلف reverse proxy).
use getgo_core::{sanitize_filename, DownloadEvent, ExtractError, MediaInfo, PreviewInfo, StreamKind};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use getgo_extractors::{ExtractorContext, ExtractorRegistry};
use getgo_net::HttpClient;
use getgo_rules::{default_cache_path, load_rules};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
struct Job {
    id: u64,
    url: String,
    quality: String,
    status: String, // queued|extracting|downloading|muxing|done|failed
    title: String,
    site: String,
    downloaded: u64,
    total: Option<u64>,
    message: String,
    file_name: Option<String>,
    file_path: Option<PathBuf>,
    created_at: Instant,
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

#[derive(Clone)]
struct TurnstileConfig {
    site_key: Option<String>,
    secret: Option<String>,
}
impl TurnstileConfig {
    fn from_env() -> Self {
        let clean = |k: &str| std::env::var(k).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        Self {
            // Site key عام بطبيعته؛ secret يبقى env على السيرفر فقط وما يتعرضش أبدًا.
            site_key: clean("GETGO_TURNSTILE_SITE_KEY")
                .or_else(|| Some("0x4AAAAAAHMyyuxiVVdQDnNo".to_string())),
            secret: clean("GETGO_TURNSTILE_SECRET"),
        }
    }
    fn enabled(&self) -> bool { self.site_key.is_some() && self.secret.is_some() }
}

struct CacheExpiry;
impl moka::Expiry<String, MediaInfo> for CacheExpiry {
    fn expire_after_create(&self, _key: &String, value: &MediaInfo, _created_at: Instant) -> Option<Duration> {
        // روابط CDN تاع TikTok قصيرة العمر نسبيًا؛ Pinterest أطول.
        Some(match value.site.as_str() {
            "tiktok" => Duration::from_secs(25 * 60),
            "pinterest" => Duration::from_secs(3 * 60 * 60),
            "facebook" | "instagram" => Duration::from_secs(60 * 60),
            _ => Duration::from_secs(30 * 60),
        })
    }
}

struct Flight {
    result: Mutex<Option<Result<MediaInfo, ExtractFailure>>>,
    done: Condvar,
}

/// فشل استخراج: PreviewOnly نتيجة مخصصة (بطاقة معاينة)، والباقي رسالة.
#[derive(Clone)]
enum ExtractFailure {
    Preview(PreviewInfo),
    Message(String),
}
impl ExtractFailure {
    fn message(&self) -> String {
        match self {
            ExtractFailure::Preview(p) => p.reason.clone(),
            ExtractFailure::Message(m) => m.clone(),
        }
    }
}

#[derive(Default)]
struct CacheStats {
    hits: AtomicU64,
    misses: AtomicU64,
    coalesced: AtomicU64,
}

#[derive(Clone)]
struct StreamGrant {
    url: String,
    headers: HashMap<String, String>,
    file_name: String,
    max_bytes: u64,
    expires_at: Instant,
    site: String,
}

fn stream_secret() -> Vec<u8> {
    if let Ok(secret) = std::env::var("GETGO_STREAM_SECRET") {
        if secret.len() >= 32 { return secret.into_bytes(); }
        eprintln!("GETGO_STREAM_SECRET too short; using ephemeral stream secret");
    }
    let mut buf = vec![0u8; 32];
    if let Ok(mut file) = std::fs::File::open("/dev/urandom") {
        use std::io::Read as _;
        if file.read_exact(&mut buf).is_ok() { return buf; }
    }
    // fallback أخير: وقت + pid (البيئة المستهدفة Linux وعندها /dev/urandom)
    let seed = format!("{}-{}", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos()).unwrap_or(0));
    use sha2::Digest as _;
    Sha256::digest(seed.as_bytes()).to_vec()
}

fn b64url(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 { out.push(TABLE[(n >> 6) as usize & 63] as char); }
        if chunk.len() > 2 { out.push(TABLE[n as usize & 63] as char); }
    }
    out
}
fn b64url_decode(text: &str) -> Option<Vec<u8>> {
    let val = |c: u8| match c {
        b'A'..=b'Z' => Some(c - b'A'), b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52), b'-' => Some(62), b'_' => Some(63),
        _ => None,
    };
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 == 1 { return None; }
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let mut vals = [0u8; 4];
        for (i, c) in chunk.iter().enumerate() { vals[i] = val(*c)?; }
        let n = ((vals[0] as u32) << 18) | ((vals[1] as u32) << 12)
            | ((vals[2] as u32) << 6) | vals[3] as u32;
        out.push((n >> 16) as u8);
        if chunk.len() > 2 { out.push((n >> 8) as u8); }
        if chunk.len() > 3 { out.push(n as u8); }
    }
    Some(out)
}
fn sign_stream_token(secret: &[u8], jti: &str, exp_unix: u64) -> String {
    let payload = format!("{jti}.{exp_unix}");
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC key");
    mac.update(payload.as_bytes());
    format!("{}.{}", b64url(payload.as_bytes()), b64url(&mac.finalize().into_bytes()))
}
fn verify_stream_token(secret: &[u8], token: &str) -> Option<String> {
    let (payload_b64, sig_b64) = token.split_once('.')?;
    let payload = String::from_utf8(b64url_decode(payload_b64)?).ok()?;
    let sig = b64url_decode(sig_b64)?;
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).ok()?;
    mac.update(payload.as_bytes());
    mac.verify_slice(&sig).ok()?;
    let (jti, exp) = payload.rsplit_once('.')?;
    let exp: u64 = exp.parse().ok()?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
    if exp < now { return None; }
    Some(jti.to_string())
}
fn random_id() -> String {
    let mut buf = [0u8; 16];
    if let Ok(mut file) = std::fs::File::open("/dev/urandom") {
        use std::io::Read as _;
        let _ = file.read_exact(&mut buf);
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}
const STREAM_MAX_BYTES: u64 = 10_000_000_000; // 10GB كما طلب تقي
fn stream_max_bytes() -> u64 {
    std::env::var("GETGO_STREAM_MAX_BYTES").ok().and_then(|v| v.parse().ok())
        .filter(|v| *v > 0).unwrap_or(STREAM_MAX_BYTES).min(STREAM_MAX_BYTES)
}

struct State {
    jobs: Mutex<HashMap<u64, Job>>,
    next_id: Mutex<u64>,
    downloads: PathBuf,
    hits: Mutex<HashMap<String, Vec<Instant>>>,
    cache: moka::sync::Cache<String, MediaInfo>,
    /// كاش PreviewOnly: 20 دقيقة (ضمن 15–30) باش ما نعاودوش ضرب Instagram
    /// لنفس المنشور العام اللي ما عندوش رابط وسائط بلا حساب.
    preview_cache: moka::sync::Cache<String, PreviewInfo>,
    flights: Mutex<HashMap<String, Arc<Flight>>>,
    cache_stats: CacheStats,
    extract_starts: Mutex<Vec<Instant>>,
    shared_limiter: Mutex<Option<Arc<getgo_extractors::resilience::RateLimiter>>>,
    active_files: Mutex<HashSet<PathBuf>>,
    turnstile: TurnstileConfig,
    started_at: Instant,
    connections: AtomicUsize,
    stream_grants: Mutex<HashMap<String, StreamGrant>>,
    stream_secret: Vec<u8>,
    active_streams: AtomicUsize,
}
fn rate_ok(state:&Arc<State>, ip:&str, kind:&str, max:usize, secs:u64)->bool{
    let key=format!("{ip}:{kind}"); let now=std::time::Instant::now();
    let mut h=state.hits.lock().unwrap(); let v=h.entry(key).or_default();
    v.retain(|t| now.duration_since(*t).as_secs()<secs);
    if v.len()>=max { return false; } v.push(now); true
}
fn is_protected(path: &Path, protected: &HashSet<PathBuf>) -> bool {
    if protected.contains(path) { return true; }
    // ملف الاستئناف <dest>.part محمي ما دام dest نفسه نشطًا.
    protected.iter().any(|dest| {
        let mut part = dest.as_os_str().to_os_string();
        part.push(".part");
        Path::new(&part) == path
    })
}
fn cleanup_downloads(dir: &Path, protected: &HashSet<PathBuf>) {
    // ملفات مؤقتة (.part ومكونات mux) أقدم من 10 دقائق، ونتائج أقدم من 24 ساعة.
    // الكاش في الرام ما يتمسحش هنا؛ هو اللي يحمي IP من إعادة ضرب الموقع.
    if let Ok(rd) = std::fs::read_dir(dir) { for e in rd.flatten() {
        let path = e.path();
        if is_protected(&path, protected) { continue; }
        if let Ok(m) = e.metadata() { if let Ok(t) = m.modified() {
            let age = t.elapsed().map(|d| d.as_secs()).unwrap_or(0);
            let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            let temporary = name.ends_with(".part") || name.contains(".video.") || name.contains(".audio.");
            if age > 86_400 || (temporary && age > 600) { let _ = std::fs::remove_file(&path); }
        }}
    }}
}
fn downloads_bytes(dir: &Path) -> u64 {
    std::fs::read_dir(dir).map(|rd| rd.flatten().filter_map(|e| e.metadata().ok()).map(|m| m.len()).sum()).unwrap_or(0)
}
fn protected_paths(state: &Arc<State>) -> HashSet<PathBuf> {
    let mut out = state.active_files.lock().unwrap().clone();
    for job in state.jobs.lock().unwrap().values() {
        if let Some(path) = &job.file_path { out.insert(path.clone()); }
    }
    out
}
fn spawn_cleanup(state: Arc<State>) {
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(60));
        cleanup_downloads(&state.downloads, &protected_paths(&state));
        // تقليم سجل المهام وعدادات الزوار باش ما يكبروش بلا حد.
        {
            let mut jobs = state.jobs.lock().unwrap();
            jobs.retain(|_, j| matches!(j.status.as_str(), "queued"|"extracting"|"downloading"|"muxing")
                || j.created_at.elapsed() < Duration::from_secs(86_400));
            let mut finished: Vec<u64> = jobs.values()
                .filter(|j| matches!(j.status.as_str(), "done"|"failed")).map(|j| j.id).collect();
            if finished.len() > 100 {
                finished.sort_unstable();
                for id in &finished[..finished.len() - 100] { jobs.remove(id); }
            }
        }
        {
            let now = Instant::now();
            let mut hits = state.hits.lock().unwrap();
            hits.retain(|_, v| { v.retain(|t| now.duration_since(*t) < Duration::from_secs(600)); !v.is_empty() });
        }
    });
}

fn main() {
    let host = std::env::var("HOST").unwrap_or_else(|_| "127.0.0.1".into());
    let port: u16 = std::env::var("PORT").ok().and_then(|v| v.parse().ok()).unwrap_or(8787);
    let downloads = std::env::var("GETGO_DOWNLOADS").map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("downloads"));
    std::fs::create_dir_all(&downloads).ok();
    let turnstile = TurnstileConfig::from_env();
    if !turnstile.enabled() {
        eprintln!("Turnstile verify disabled: GETGO_TURNSTILE_SECRET is not set on the server");
    }
    let state = Arc::new(State {
        jobs: Mutex::new(HashMap::new()), next_id: Mutex::new(1), downloads,
        hits: Mutex::new(HashMap::new()),
        cache: moka::sync::Cache::builder().max_capacity(2_000).expire_after(CacheExpiry).build(),
        preview_cache: moka::sync::Cache::builder().max_capacity(2_000)
            .time_to_live(Duration::from_secs(20 * 60)).build(),
        flights: Mutex::new(HashMap::new()), cache_stats: CacheStats::default(),
        extract_starts: Mutex::new(Vec::new()), shared_limiter: Mutex::new(None),
        active_files: Mutex::new(HashSet::new()), turnstile,
        started_at: Instant::now(), connections: AtomicUsize::new(0),
        stream_grants: Mutex::new(HashMap::new()), stream_secret: stream_secret(),
        active_streams: AtomicUsize::new(0),
    });
    cleanup_downloads(&state.downloads, &HashSet::new());
    spawn_cleanup(state.clone());
    let listener = TcpListener::bind((host.as_str(), port))
        .unwrap_or_else(|e| panic!("bind {host}:{port} failed: {e}"));
    eprintln!("GetGo web: http://{host}:{port}  (downloads: {})", state.downloads.display());
    eprintln!("محرك Rust مستقل — صفر yt-dlp، صفر Python. روابط عامة فقط.");
    for stream in listener.incoming() {
        if let Ok(stream) = stream {
            let state = state.clone();
            std::thread::spawn(move || handle(stream, &state));
        }
    }
}

fn make_ctx(state: &Arc<State>, desired_height: Option<u32>) -> Result<ExtractorContext, String> {
    let loaded = load_rules(None, Some(&default_cache_path())).map_err(|e| e.to_string())?;
    let http = HttpClient::with_timeout(getgo_net::DEFAULT_UA, loaded.rules.resilience.timeout_secs);
    let mut ctx = ExtractorContext::new(http, loaded.rules);
    // RateLimiter واحد مشترك بين كل الطلبات، ماشي واحد جديد لكل استخراج.
    let interval = ctx.rules.resilience.min_interval_ms_per_site;
    ctx.limiter = state.shared_limiter.lock().unwrap()
        .get_or_insert_with(|| Arc::new(getgo_extractors::resilience::RateLimiter::new(interval))).clone();
    ctx.desired_height = desired_height;
    Ok(ctx)
}
fn quality_cap(q: &str) -> Option<u32> {
    match q { "best" | "2160" | "4k" => None, other => other.trim_end_matches('p').parse().ok() }
}

fn write_json_error(stream: &mut TcpStream, status: u16, message: &str) {
    let payload = serde_json::to_vec(&serde_json::json!({"error": message})).unwrap_or_default();
    let reason = match status { 400 => "Bad Request", 403 => "Forbidden", 404 => "Not Found",
        410 => "Gone", 413 => "Payload Too Large", 429 => "Too Many Requests", _ => "Error" };
    let _ = stream.write_all(format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
        payload.len()).as_bytes());
    let _ = stream.write_all(&payload);
}

/// طلب Range من الزائر: bytes=N- / bytes=N-M / bytes=-N (واحد فقط؛
/// multi-range أو صيغة خاطئة تُتجاهل ونرجع 200 كاملًا كما يسمح RFC 9110).
#[derive(Clone, Copy, Debug, PartialEq)]
enum RangeReq { None, From(u64), Span(u64, u64), Suffix(u64) }

fn parse_range_req(value: Option<&str>) -> RangeReq {
    let Some(v) = value else { return RangeReq::None };
    let Some(spec) = v.trim().strip_prefix("bytes=") else { return RangeReq::None };
    let spec = spec.trim();
    if spec.contains(',') { return RangeReq::None; }
    let Some((a, b)) = spec.split_once('-') else { return RangeReq::None };
    let (a, b) = (a.trim(), b.trim());
    match (a.is_empty(), b.is_empty()) {
        (true, false) => b.parse::<u64>().ok().filter(|n| *n > 0)
            .map(RangeReq::Suffix).unwrap_or(RangeReq::None),
        (false, true) => a.parse::<u64>().ok().map(RangeReq::From).unwrap_or(RangeReq::None),
        (false, false) => match (a.parse::<u64>(), b.parse::<u64>()) {
            (Ok(start), Ok(end)) if end >= start => RangeReq::Span(start, end),
            _ => RangeReq::None,
        },
        (true, true) => RangeReq::None,
    }
}

/// حلّ Range مقابل الحجم الكلي: (start, end_inclusive) أو None إذا خارج النطاق (416).
fn resolve_range(req: RangeReq, total: u64) -> Option<(u64, u64)> {
    if total == 0 { return None; }
    match req {
        RangeReq::None => Some((0, total - 1)),
        RangeReq::From(start) if start < total => Some((start, total - 1)),
        RangeReq::Span(start, end) if start < total => Some((start, end.min(total - 1))),
        RangeReq::Suffix(n) => Some((total.saturating_sub(n), total - 1)),
        _ => None,
    }
}

fn parse_content_range(value: Option<&str>) -> Option<(u64, u64, Option<u64>)> {
    // bytes START-END/TOTAL  (TOTAL يقدر يكون *)
    let v = value?.trim().strip_prefix("bytes ")?;
    let (span, total) = v.split_once('/')?;
    let (start, end) = span.split_once('-')?;
    Some((start.trim().parse().ok()?, end.trim().parse().ok()?,
        total.trim().parse::<u64>().ok()))
}

fn write_range_not_satisfiable(stream: &mut TcpStream, total: Option<u64>) {
    let payload = br#"{"error":"range not satisfiable"}"#;
    let cr = total.map(|t| format!("Content-Range: bytes */{t}\r\n")).unwrap_or_default();
    let _ = stream.write_all(format!(
        "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\n{cr}Connection: close\r\nCache-Control: no-store\r\n\r\n",
        payload.len()).as_bytes());
    let _ = stream.write_all(payload);
}

/// Zero-Disk pass-through: بايتات CDN -> الزائر مباشرة، بلا ملف على القرص.
/// الحد الصريح: bandwidth الـVPS يتحمل التحميل والرفع معًا؛ هذا يوفر قرص
/// ووقت mux، ماشي bandwidth.
///
/// استئناف على مستويين:
/// 1. الزائر: Range يُحترم دائمًا (206 + Content-Range) حتى لو تجاهله الـCDN
///    ورجع 200 كاملًا — نتخطى البايتات قبل البداية ونصنع 206 بأنفسنا.
/// 2. الـCDN: إذا انقطع جسم upstream قبل Content-Length المعلن (عميل بطيء
///    عبر النفق يخلي CDN يقطع، أو قطع شبكي)، نعاود طلب Range من آخر بايت
///    وصل للزائر ونكمل في نفس اتصال الزائر، بدل إغلاق ناقص يبان كملف فاسد.
fn handle_stream(stream: &mut TcpStream, state: &Arc<State>, path: &str,
    headers: &HashMap<String, String>, ip: &str) {
    // حد أعلى من قبل: استئناف المتصفح طلبات GET جديدة لنفس token الموقّع.
    if !rate_ok(state, ip, "stream", 30, 600) {
        return write_json_error(stream, 429, "rate limited");
    }
    let query = path.split_once('?').map(|(_, q)| q).unwrap_or("");
    let token = query.split('&').filter_map(|pair| pair.split_once('='))
        .find(|(k, _)| *k == "token").map(|(_, v)| v.to_string()).unwrap_or_default();
    let Some(jti) = verify_stream_token(&state.stream_secret, &token) else {
        return write_json_error(stream, 403, "invalid or expired download token");
    };
    let grant = {
        let mut grants = state.stream_grants.lock().unwrap();
        grants.retain(|_, g| g.expires_at > Instant::now());
        grants.get(&jti).cloned()
    };
    let Some(grant) = grant else {
        return write_json_error(stream, 410, "download token expired");
    };
    if state.active_streams.fetch_add(1, Ordering::Relaxed) >= 2 {
        state.active_streams.fetch_sub(1, Ordering::Relaxed);
        return write_json_error(stream, 429, "busy: max 2 concurrent streams");
    }
    struct StreamGuard(Arc<State>);
    impl Drop for StreamGuard {
        fn drop(&mut self) { self.0.active_streams.fetch_sub(1, Ordering::Relaxed); }
    }
    let _guard = StreamGuard(state.clone());
    let generic = grant.site == "generic";
    let url_ok = if generic {
        getgo_net::validate_generic_url(&grant.url).is_ok()
    } else {
        getgo_net::validate_public_url(&grant.url).is_ok()
    };
    if !url_ok {
        return write_json_error(stream, 403, "blocked stream URL");
    }
    let client = if generic {
        HttpClient::generic_with_timeout(getgo_net::DEFAULT_UA, 3600)
    } else {
        HttpClient::with_timeout(getgo_net::DEFAULT_UA, 3600)
    };

    let range_req = parse_range_req(headers.get("range").map(String::as_str));
    // حالة التسليم: offset مطلق في الملف، وsent بايتات وصلت للزائر فعلًا.
    let mut start: Option<u64> = match range_req {
        RangeReq::From(s) | RangeReq::Span(s, _) => Some(s),
        _ => None, // None أو Suffix: البداية تتحدد من أول رد upstream
    };
    let mut client_end: Option<u64> = match range_req {
        RangeReq::Span(_, e) => Some(e),
        _ => None,
    };
    let mut total: Option<u64> = None;
    let mut sent: u64 = 0;
    let mut headers_sent = false;
    let mut resumes: u32 = 0;
    let mut last_progress_sent: u64 = 0;
    const MAX_RESUMES: u32 = 12;

    'attempts: loop {
        let offset = start.unwrap_or(0) + sent;
        // طلب upstream: أول مرة بلا Range إذا الزائر ما طلبش؛ بعدها Range
        // صريح من offset باش الاستئناف يكون دقيقًا.
        let upstream_range: Option<String> = if !headers_sent && sent == 0 {
            match range_req {
                RangeReq::None => None,
                RangeReq::From(s) => Some(format!("bytes={s}-")),
                RangeReq::Span(s, e) => Some(format!("bytes={s}-{e}")),
                RangeReq::Suffix(n) => Some(format!("bytes=-{n}")),
            }
        } else {
            Some(match client_end {
                Some(end) => format!("bytes={offset}-{end}"),
                None => format!("bytes={offset}-"),
            })
        };
        let extra = upstream_range.as_ref().map(|value| ("Range", value.clone()));
        let mut resp = match client.get_validated(&grant.url, &grant.headers, extra) {
            Ok(resp) => resp,
            Err(_) => {
                if headers_sent && resumes < MAX_RESUMES {
                    resumes += 1;
                    std::thread::sleep(Duration::from_millis(300 * u64::from(resumes.min(5))));
                    continue 'attempts;
                }
                if headers_sent { return; }
                return write_json_error(stream, 502, "upstream stream unavailable");
            }
        };
        let status = resp.status().as_u16();
        let resp_len = resp.headers().get("content-length")
            .and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok());
        let resp_cr = parse_content_range(resp.headers().get("content-range")
            .and_then(|v| v.to_str().ok()));
        let content_type = resp.headers().get("content-type")
            .and_then(|v| v.to_str().ok()).unwrap_or("application/octet-stream").to_string();

        // كم بايت نتخطى من جسم هذا الرد قبل ما نبدا نبعث للزائر
        // (upstream تجاهل Range ورجع من الصفر، أو رجع بداية أبكر من offset).
        let skip: u64;
        match status {
            206 => {
                let Some((cr_start, cr_end, cr_total)) = resp_cr else {
                    if headers_sent { return; }
                    return write_json_error(stream, 502, "upstream stream unavailable");
                };
                if cr_total.is_some() { total = cr_total; }
                if start.is_none() { start = Some(cr_start); }
                if client_end.is_none() && range_req != RangeReq::None {
                    // نهاية النطاق للزائر: cr_end تاع أول رد (Suffix/From)
                    if !headers_sent { client_end = Some(cr_end); }
                }
                let offset = start.unwrap_or(0) + sent;
                if cr_start > offset {
                    // فجوة: بايتات ناقصة ما نقدروش نخترعوها؛ عاود الطلب.
                    if resumes < MAX_RESUMES {
                        resumes += 1;
                        std::thread::sleep(Duration::from_millis(300));
                        continue 'attempts;
                    }
                    if headers_sent { return; }
                    return write_json_error(stream, 502, "upstream stream unavailable");
                }
                skip = offset - cr_start;
            }
            200 => {
                if resp_len.is_some() { total = resp_len; }
                if start.is_none() {
                    // Suffix أو بلا Range: نحسب البداية من الحجم الكلي إن عُرف.
                    start = Some(match (range_req, total) {
                        (RangeReq::Suffix(n), Some(t)) => t.saturating_sub(n),
                        _ => 0,
                    });
                }
                skip = start.unwrap_or(0) + sent;
                if let Some(t) = total {
                    if skip > t {
                        if headers_sent { return; }
                        return write_range_not_satisfiable(stream, total);
                    }
                }
            }
            416 => {
                // offset وصل/تجاوز النهاية: إذا بعثنا كل المتوقع فهذا إكمال.
                if headers_sent { return; }
                // upstream يقدر يعلن الحجم في Content-Range: bytes */TOTAL
                let upstream_total = resp.headers().get("content-range")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.rsplit('/').next())
                    .and_then(|v| v.trim().parse::<u64>().ok());
                return write_range_not_satisfiable(stream, total.or(upstream_total));
            }
            _ => {
                if headers_sent && resumes < MAX_RESUMES {
                    resumes += 1;
                    std::thread::sleep(Duration::from_millis(300 * u64::from(resumes.min(5))));
                    continue 'attempts;
                }
                if headers_sent { return; }
                return write_json_error(stream, 502, "upstream stream unavailable");
            }
        }
        let start = start.unwrap_or(0);
        if let Some(t) = total {
            if start >= t && t > 0 {
                if headers_sent { return; }
                return write_range_not_satisfiable(stream, total);
            }
            if client_end.is_none() && range_req != RangeReq::None {
                client_end = Some(t - 1);
            }
            if let Some(end) = client_end {
                if end >= t { client_end = Some(t - 1); }
            }
        }
        // المتوقع إرساله للزائر في هذا الطلب (إن عُرف).
        let expected: Option<u64> = match (total, client_end) {
            (_, Some(end)) => Some(end + 1 - start),
            (Some(t), None) => Some(t - start),
            _ => resp_len.map(|len| len.saturating_sub(skip) + sent),
        };
        if expected.map(|len| len > grant.max_bytes).unwrap_or(false)
            || total.map(|t| t > grant.max_bytes).unwrap_or(false) {
            if headers_sent { return; }
            return write_json_error(stream, 413, "file exceeds streaming size cap");
        }

        let mut reader = resp.body_mut().as_reader();
        // Generic: افحص CT+magic قبل أي header للزائر كي نبداو من الصفر.
        // Range من offset>0 ما فيهش magic؛ نكتفي بـCT وسائطي لأن grant نفسه
        // ما تصنعش إلا بعد probe ناجح في GenericExtractor.
        let mut prefix = Vec::new();
        if generic && !headers_sent {
            let ct = content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
            let media_ct = ct.starts_with("video/") || ct.starts_with("audio/")
                || matches!(ct.as_str(), "application/vnd.apple.mpegurl" | "application/x-mpegurl");
            if start > 0 {
                if !media_ct {
                    return write_json_error(stream, 403, "blocked media content-type");
                }
            } else {
                let mut buf = [0u8; 8192];
                while prefix.len() < 512 {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => prefix.extend_from_slice(&buf[..n]),
                        Err(_) => return write_json_error(stream, 502, "upstream stream unavailable"),
                    }
                }
                if getgo_net::validate_media_content(Some(&content_type), &prefix).is_err() {
                    return write_json_error(stream, 403, "blocked media: content-type/magic mismatch");
                }
                // prefix بايتات من بداية الجسم؛ skip (إن وجد) يُخصم منها أولًا.
                // start==0 هنا وsent==0، فـskip==0 عمليًا في أول محاولة.
            }
        }

        if !headers_sent {
            let is_partial = range_req != RangeReq::None;
            let status_out = if is_partial { 206 } else { 200 };
            let mut head = format!(
                "HTTP/1.1 {status_out} {}\r\nContent-Type: {content_type}\r\nAccept-Ranges: bytes\r\nConnection: close\r\nCache-Control: no-store\r\n{}\r\n",
                if is_partial { "Partial Content" } else { "OK" },
                content_disposition(&grant.file_name));
            if let Some(len) = expected {
                head.push_str(&format!("Content-Length: {len}\r\n"));
            }
            if is_partial {
                let end = client_end.or_else(|| total.map(|t| t - 1))
                    .or_else(|| expected.map(|len| start + len - 1));
                if let Some(end) = end {
                    head.push_str(&format!("Content-Range: bytes {start}-{end}/{}\r\n",
                        total.map(|t| t.to_string()).unwrap_or_else(|| "*".into())));
                }
            }
            if let Some(t) = total {
                head.push_str(&format!("ETag: \"{jti}-{t}\"\r\n"));
            }
            head.push_str("\r\n");
            if stream.write_all(head.as_bytes()).is_err() { return; }
            headers_sent = true;
        }

        // تخطي بايتات قبل offset (upstream رجع من أبكر مما نحتاج).
        let mut to_skip = skip;
        if !prefix.is_empty() {
            let take = (prefix.len() as u64).min(to_skip) as usize;
            to_skip -= take as u64;
            let rest = &prefix[take..];
            // ما نتجاوزوش نهاية النطاق المطلوب
            let allowed = expected.map(|e| e.saturating_sub(sent)).unwrap_or(u64::MAX);
            let rest = &rest[..(rest.len() as u64).min(allowed) as usize];
            if !rest.is_empty() {
                if stream.write_all(rest).is_err() { return; }
                sent += rest.len() as u64;
            }
        }
        let mut buf = [0u8; 64 * 1024];
        while to_skip > 0 {
            let want = (to_skip.min(buf.len() as u64)) as usize;
            match reader.read(&mut buf[..want]) {
                Ok(0) => break,
                Ok(n) => to_skip -= n as u64,
                Err(_) => break,
            }
        }
        if to_skip > 0 {
            // الجسم قصير عن offset: استئناف يعاود من نفس النقطة.
            if resumes < MAX_RESUMES && expected.map(|e| sent < e).unwrap_or(true) {
                resumes += 1;
                std::thread::sleep(Duration::from_millis(300));
                continue 'attempts;
            }
            return;
        }

        // نسخ الجسم؛ انقطاع قبل expected = استئناف upstream، ماشي إغلاق ناقص.
        let mut interrupted = false;
        loop {
            if let Some(e) = expected { if sent >= e { break; } }
            match reader.read(&mut buf) {
                Ok(0) => {
                    interrupted = expected.map(|e| sent < e).unwrap_or(false);
                    break;
                }
                Ok(n) => {
                    let allowed = expected.map(|e| e.saturating_sub(sent)).unwrap_or(u64::MAX);
                    let n = (n as u64).min(allowed) as usize;
                    if sent + n as u64 > grant.max_bytes { return; }
                    if stream.write_all(&buf[..n]).is_err() { return; } // الزائر راح
                    sent += n as u64;
                }
                Err(_) => { interrupted = true; break; }
            }
        }
        let _ = stream.flush();
        if !interrupted { return; }
        if sent > last_progress_sent {
            // تقدّم فعلي منذ آخر استئناف: عدّاد المحاولات يتصفّر جزئيًا
            // باش ملف كبير على اتصال متقطع يكمل، بصح بلا حلقة لا نهائية.
            last_progress_sent = sent;
            resumes = resumes.saturating_sub(1);
        }
        if resumes >= MAX_RESUMES { return; }
        resumes += 1;
        eprintln!("stream resume {resumes}: sent={sent} expected={expected:?} site={}", grant.site);
        std::thread::sleep(Duration::from_millis(300 * u64::from(resumes.min(5))));
    }
}

/// تسليم ملف job من القرص بـstreaming + Range/resume حقيقي.
/// قبل: الملف كامل في الرام + write_all واحد + مهلة كتابة 30s وRange
/// متجاهَل — عميل بطيء عبر النفق ياخذ ملفًا ناقصًا وما يقدرش يستأنف.
fn handle_job_file(stream: &mut TcpStream, state: &Arc<State>, id: u64,
    headers: &HashMap<String, String>, head_only: bool) {
    let job = state.jobs.lock().unwrap().get(&id).cloned();
    let Some(job) = job else { return write_json_error(stream, 404, "job not found"); };
    let (Some(path), Some(name)) = (job.file_path, job.file_name) else {
        return write_json_error(stream, 404, "file not ready");
    };
    let Ok(mut file) = std::fs::File::open(&path) else {
        return write_json_error(stream, 404, "file missing");
    };
    let Ok(meta) = file.metadata() else {
        return write_json_error(stream, 404, "file missing");
    };
    let total = meta.len();
    let mtime = meta.modified().ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs()).unwrap_or(0);
    let etag = format!("\"job{id}-{total}-{mtime}\"");
    let mut range_req = parse_range_req(headers.get("range").map(String::as_str));
    // If-Range: إذا الملف تبدّل منذ ما بدا الزائر، ابعث الكل من جديد.
    if let Some(if_range) = headers.get("if-range") {
        if if_range.trim() != etag { range_req = RangeReq::None; }
    }
    let (start, end) = match resolve_range(range_req, total) {
        Some(span) => span,
        None => {
            if total == 0 && range_req == RangeReq::None { (0, 0) }
            else { return write_range_not_satisfiable(stream, Some(total)); }
        }
    };
    let len = if total == 0 { 0 } else { end + 1 - start };
    let is_partial = range_req != RangeReq::None && total > 0;
    let ctype = match path.extension().and_then(|e| e.to_str()).unwrap_or("")
        .to_ascii_lowercase().as_str() {
        "mp4" | "m4v" => "video/mp4",
        "webm" => "video/webm",
        "mov" => "video/quicktime",
        "mkv" => "video/x-matroska",
        "m4a" => "audio/mp4",
        "mp3" => "audio/mpeg",
        "ogg" => "audio/ogg",
        "wav" => "audio/wav",
        "flac" => "audio/flac",
        "aac" => "audio/aac",
        "ts" => "video/mp2t",
        _ => "application/octet-stream",
    };
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {ctype}\r\nContent-Length: {len}\r\nAccept-Ranges: bytes\r\nETag: {etag}\r\nConnection: close\r\nCache-Control: no-store\r\n{}\r\n",
        if is_partial { 206 } else { 200 },
        if is_partial { "Partial Content" } else { "OK" },
        content_disposition(&name));
    if is_partial {
        head.push_str(&format!("Content-Range: bytes {start}-{end}/{total}\r\n"));
    }
    head.push_str("\r\n");
    if stream.write_all(head.as_bytes()).is_err() || head_only || len == 0 { return; }
    use std::io::{Seek, SeekFrom};
    if file.seek(SeekFrom::Start(start)).is_err() { return; }
    let mut remaining = len;
    let mut buf = [0u8; 64 * 1024];
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        match file.read(&mut buf[..want]) {
            Ok(0) => break,
            Ok(n) => {
                if stream.write_all(&buf[..n]).is_err() { return; }
                remaining -= n as u64;
            }
            Err(_) => return,
        }
    }
    let _ = stream.flush();
}

fn handle(mut stream: TcpStream, state: &Arc<State>) {
    // سقف اتصالات متزامنة: عطل/إغراق اتصال ما يطيحش باقي الخدمة.
    if state.connections.fetch_add(1, Ordering::Relaxed) >= 128 {
        state.connections.fetch_sub(1, Ordering::Relaxed);
        let payload = br#"{"error":"busy"}"#;
        let _ = stream.write_all(format!("HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", payload.len()).as_bytes());
        let _ = stream.write_all(payload);
        return;
    }
    struct ConnGuard(Arc<State>);
    impl Drop for ConnGuard { fn drop(&mut self) { self.0.connections.fetch_sub(1, Ordering::Relaxed); } }
    let _guard = ConnGuard(state.clone());
    let peer = stream.peer_addr().map(|a| a.ip()).ok();
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let Some((method, path, headers, body)) = read_request(&mut stream) else { return };
    let ip = visitor_ip(peer, &headers);
    if method == "GET" && path.split('?').next() == Some("/api/stream") {
        // تمرير حتى 10GB عبر نفق لعميل بطيء: مهلة الكتابة مهلة توقف
        // (stall) لكل write، ماشي سقف لمدة التحميل كاملة.
        let _ = stream.set_write_timeout(Some(Duration::from_secs(300)));
        handle_stream(&mut stream, state, &path, &headers, &ip);
        return;
    }
    if matches!(method.as_str(), "GET" | "HEAD") {
        if let Some(id) = path.split('?').next()
            .and_then(|p| p.strip_prefix("/api/jobs/"))
            .and_then(|rest| rest.strip_suffix("/file"))
            .and_then(|id| id.parse::<u64>().ok()) {
            let _ = stream.set_write_timeout(Some(Duration::from_secs(300)));
            handle_job_file(&mut stream, state, id, &headers, method == "HEAD");
            return;
        }
    }
    let (status, ctype, payload, extra_header): (u16, &str, Vec<u8>, Option<String>) =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| route(&method, &path, &body, state, &ip)))
            .unwrap_or_else(|_| json_resp(500, serde_json::json!({"error":"internal error, try again"})));
    let reason = match status { 200 => "OK", 400 => "Bad Request", 403 => "Forbidden", 404 => "Not Found", 429 => "Too Many Requests", 500 => "Internal Server Error", _ => "Error" };
    let extra = extra_header.map(|h| format!("{h}\r\n")).unwrap_or_default();
    let head = format!("HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n{extra}\r\n", payload.len());
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&payload);
}

fn read_request(stream: &mut TcpStream) -> Option<(String, String, HashMap<String, String>, String)> {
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
    let headers: HashMap<String, String> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string())).collect();
    let content_length: usize = headers.get("content-length")
        .and_then(|v| v.parse().ok()).unwrap_or(0);
    if content_length > 65536 { return None; }
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 { break; }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_length);
    Some((method, path, headers, String::from_utf8_lossy(&body).to_string()))
}
fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn json_resp(status: u16, v: serde_json::Value) -> (u16, &'static str, Vec<u8>, Option<String>) {
    (status, "application/json; charset=utf-8", serde_json::to_vec(&v).unwrap_or_default(), None)
}

fn content_disposition(file_name: &str) -> String {
    let fallback: String = file_name.chars().map(|c| {
        if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ') { c } else { '_' }
    }).collect();
    let fallback = if fallback.trim_matches(|c| c == '.' || c == ' ' || c == '_').is_empty() {
        "download".to_string()
    } else { fallback };
    format!("Content-Disposition: attachment; filename=\"{fallback}\"; filename*=UTF-8''{}",
        urlencode(file_name))
}

fn visitor_ip(peer: Option<std::net::IpAddr>, headers: &HashMap<String, String>) -> String {
    // خلف Cloudflare Tunnel الاتصال المحلي peer=127.0.0.1، والزائر الحقيقي في
    // CF-Connecting-IP. ما نثقوش في الهيدر إلا إذا peer محلي (proxy تاعنا).
    if peer.map(|ip| ip.is_loopback()).unwrap_or(false) {
        for key in ["cf-connecting-ip", "x-forwarded-for"] {
            if let Some(value) = headers.get(key) {
                let candidate = value.split(',').next().unwrap_or("").trim();
                if candidate.parse::<std::net::IpAddr>().is_ok() { return candidate.to_string(); }
            }
        }
    }
    peer.map(|ip| ip.to_string()).unwrap_or_else(|| "unknown".into())
}

fn urlencode(value: &str) -> String {
    let mut out = String::new();
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn verify_turnstile(state: &Arc<State>, req: &serde_json::Value, ip: &str) -> Result<(), String> {
    if !state.turnstile.enabled() { return Ok(()); }
    let token = req["turnstile_token"].as_str().unwrap_or("").trim();
    if token.is_empty() || token.len() > 4096 { return Err("verification required".into()); }
    let secret = state.turnstile.secret.as_deref().unwrap_or_default();
    let body = format!("secret={}&response={}&remoteip={}",
        urlencode(secret), urlencode(token), urlencode(ip));
    let client = HttpClient::with_timeout(getgo_net::DEFAULT_UA, 10);
    let resp = client.post_form("https://challenges.cloudflare.com/turnstile/v0/siteverify", &body)
        .map_err(|_| "verification unavailable, try again".to_string())?;
    let data: serde_json::Value = serde_json::from_str(&resp.body).unwrap_or_default();
    if resp.status != 200 || data["success"].as_bool() != Some(true) {
        return Err("verification failed, try again".into());
    }
    if let Some(hostname) = data["hostname"].as_str() {
        if !matches!(hostname, "getgo.page" | "www.getgo.page" | "localhost" | "127.0.0.1") {
            return Err("verification failed, try again".into());
        }
    }
    Ok(())
}

fn route(method: &str, path: &str, body: &str, state: &Arc<State>, ip: &str) -> (u16, &'static str, Vec<u8>, Option<String>) {
    let path = path.split('?').next().unwrap_or(path);
    match (method, path) {
        ("GET", "/") => (200, "text/html; charset=utf-8", INDEX_HTML.as_bytes().to_vec(), None),
        ("GET", "/api/health") => { state.cache.run_pending_tasks(); json_resp(200, serde_json::json!({
            "ok": true, "engine": "getgo-rs", "version": env!("CARGO_PKG_VERSION"),
            "sites": ["pinterest", "tiktok", "facebook", "instagram", "generic"],
            "zero_ytdlp": true, "zero_python": true,
            "turnstile_enabled": state.turnstile.enabled(),
            "cache": { "entries": state.cache.entry_count(),
                "hits": state.cache_stats.hits.load(Ordering::Relaxed),
                "misses": state.cache_stats.misses.load(Ordering::Relaxed),
                "coalesced": state.cache_stats.coalesced.load(Ordering::Relaxed) } })) },
        ("GET", "/api/config") => json_resp(200, serde_json::json!({
            "turnstile_enabled": state.turnstile.enabled(),
            "turnstile_site_key": if state.turnstile.enabled() { state.turnstile.site_key.clone() } else { None } })),
        ("GET", "/api/status") => {
            state.cache.run_pending_tasks();
            let jobs = state.jobs.lock().unwrap();
            let count = |names: &[&str]| jobs.values().filter(|j| names.contains(&j.status.as_str())).count();
            json_resp(200, serde_json::json!({
                "ok": true, "engine": "getgo-rs", "version": env!("CARGO_PKG_VERSION"),
                "uptime_secs": state.started_at.elapsed().as_secs(),
                "sites": ["pinterest", "tiktok", "facebook", "instagram", "generic"],
                "jobs": { "active": count(&["queued","extracting","downloading","muxing"]),
                    "done": count(&["done"]), "failed": count(&["failed"]) },
                "connections": state.connections.load(Ordering::Relaxed),
                "active_streams": state.active_streams.load(Ordering::Relaxed),
                "downloads_bytes": downloads_bytes(&state.downloads),
                "turnstile_verify_enabled": state.turnstile.enabled(),
                "preview_cache_entries": state.preview_cache.entry_count(),
                "cache": { "entries": state.cache.entry_count(),
                    "hits": state.cache_stats.hits.load(Ordering::Relaxed),
                    "misses": state.cache_stats.misses.load(Ordering::Relaxed),
                    "coalesced": state.cache_stats.coalesced.load(Ordering::Relaxed) } }))
        }
        ("POST", "/api/info") => {
            if !rate_ok(state, ip, "info", 10, 60) { return json_resp(429, serde_json::json!({"error":"rate limited"})); }
            let req: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            if let Err(e) = verify_turnstile(state, &req, ip) {
                return json_resp(403, serde_json::json!({"error": e}));
            }
            let url = req["url"].as_str().unwrap_or("").trim().to_string();
            let quality = req["quality"].as_str().unwrap_or("1080").to_string();
            if url.is_empty() { return json_resp(400, serde_json::json!({"error": "حط رابط أولًا"})); }
            if let Err(e) = getgo_net::validate_supported_web_url(&url) {
                return json_resp(400, serde_json::json!({"error": e.to_string()}));
            }
            match extract_cached(state, &url, &quality) {
                Ok(info) => json_resp(200, info_json(&info)),
                Err(ExtractFailure::Preview(p)) => json_resp(200, preview_json(&p)),
                Err(e) => json_resp(200, serde_json::json!({"error": e.message()})),
            }
        }
        ("POST", "/api/stream-token") => {
            if !rate_ok(state, ip, "stream-token", 5, 600) {
                return json_resp(429, serde_json::json!({"error":"rate limited: max 5 stream tokens / 10 min"}));
            }
            let req: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            if let Err(e) = verify_turnstile(state, &req, ip) {
                return json_resp(403, serde_json::json!({"error": e}));
            }
            let url = req["url"].as_str().unwrap_or("").trim().to_string();
            let quality = req["quality"].as_str().unwrap_or("1080").to_string();
            if url.is_empty() { return json_resp(400, serde_json::json!({"error": "حط رابط أولًا"})); }
            if let Err(e) = getgo_net::validate_supported_web_url(&url) {
                return json_resp(400, serde_json::json!({"error": e.to_string()}));
            }
            let info = match extract_cached(state, &url, &quality) {
                Ok(info) => info,
                // PreviewOnly: بطاقة معاينة مباشرة، بلا job وبلا إعادة محاولات.
                Err(ExtractFailure::Preview(p)) => return json_resp(200, preview_json(&p)),
                Err(e) => return json_resp(200, serde_json::json!({"error": e.message()})),
            };
            let cap = quality_cap(&quality);
            // pass-through لملف مباشر واحد فقط؛ HLS والزوج المنفصل يبقاو job+mux.
            let stream = if quality == "audio" {
                info.best_audio()
            } else {
                info.download_candidates(cap).into_iter()
                    .find(|s| s.kind == StreamKind::Muxed)
            };
            let Some(stream) = stream else {
                return json_resp(409, serde_json::json!({
                    "error": "streaming unavailable for this format; use download job",
                    "fallback": "job" }));
            };
            let max_bytes = stream_max_bytes();
            if stream.filesize.map(|len| len > max_bytes).unwrap_or(false) {
                return json_resp(413, serde_json::json!({
                    "error": "file exceeds streaming size cap", "fallback": "job" }));
            }
            let stream_url_ok = if info.site == "generic" {
                getgo_net::validate_generic_url(&stream.url).is_ok()
            } else {
                getgo_net::validate_public_url(&stream.url).is_ok()
            };
            if !stream_url_ok {
                return json_resp(403, serde_json::json!({"error": "blocked stream URL"}));
            }
            let ext = stream.container.as_deref().unwrap_or("mp4");
            let file_name = format!("{}.{}", sanitize_filename(&info.title, &info.id), ext);
            let jti = random_id();
            let exp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() + 600).unwrap_or(0);
            {
                let mut grants = state.stream_grants.lock().unwrap();
                grants.retain(|_, g| g.expires_at > Instant::now());
                grants.insert(jti.clone(), StreamGrant {
                    url: stream.url.clone(), headers: stream.headers.clone(),
                    file_name: file_name.clone(), max_bytes,
                    expires_at: Instant::now() + Duration::from_secs(600),
                    site: info.site.clone(),
                });
            }
            let token = sign_stream_token(&state.stream_secret, &jti, exp);
            json_resp(200, serde_json::json!({
                "stream_url": format!("/api/stream?token={token}"),
                "file_name": file_name, "expires_in_secs": 600,
                "max_bytes": max_bytes, "zero_disk": true }))
        }
        ("POST", "/api/jobs") => {
            if !rate_ok(state, ip, "jobs", 5, 600) { return json_resp(429, serde_json::json!({"error":"rate limited: max 5 jobs / 10 min"})); }
            let req: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            if let Err(e) = verify_turnstile(state, &req, ip) {
                return json_resp(403, serde_json::json!({"error": e}));
            }
            cleanup_downloads(&state.downloads, &protected_paths(state));
            if downloads_bytes(&state.downloads) > 2_000_000_000 { return json_resp(429, serde_json::json!({"error":"storage quota full, try later"})); }
            {
                let active = state.jobs.lock().unwrap().values().filter(|j| matches!(j.status.as_str(),"queued"|"extracting"|"downloading"|"muxing")).count();
                if active >= 2 { return json_resp(429, serde_json::json!({"error":"busy: max 2 concurrent jobs"})); }
            }
            let url = req["url"].as_str().unwrap_or("").trim().to_string();
            let quality = req["quality"].as_str().unwrap_or("1080").to_string();
            if url.is_empty() { return json_resp(400, serde_json::json!({"error": "حط رابط أولًا"})); }
            if let Err(e) = getgo_net::validate_supported_web_url(&url) {
                return json_resp(400, serde_json::json!({"error": e.to_string()}));
            }
            let id = { let mut n = state.next_id.lock().unwrap(); let id = *n; *n += 1; id };
            let job = Job { id, url: url.clone(), quality: quality.clone(), status: "queued".into(),
                title: String::new(), site: String::new(), downloaded: 0, total: None,
                message: "في الانتظار".into(), file_name: None, file_path: None, created_at: Instant::now() };
            state.jobs.lock().unwrap().insert(id, job.clone());
            let state2 = state.clone();
            std::thread::spawn(move || {
                let state3 = state2.clone();
                if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run_job(&state2, id, url, quality))).is_err() {
                    update_job(&state3, id, |j| {
                        if matches!(j.status.as_str(), "queued"|"extracting"|"downloading"|"muxing") {
                            j.status = "failed".into();
                            j.message = "internal error, try again".into();
                        }
                    });
                }
            });
            json_resp(200, job.json())
        }
        ("GET", "/api/jobs") => {
            let mut jobs: Vec<_> = state.jobs.lock().unwrap().values().cloned().collect();
            jobs.sort_by_key(|j| std::cmp::Reverse(j.id));
            json_resp(200, serde_json::json!({"jobs": jobs.iter().map(|j| j.json()).collect::<Vec<_>>()}))
        }
        ("POST", "/api/canary") => {
            if std::env::var("GETGO_ENABLE_CANARY").ok().as_deref() != Some("1") {
                return json_resp(404, serde_json::json!({"error":"not found"}));
            }
            json_resp(200, run_canary(state))
        }
        _ => {
            if method == "GET" {
                if let Some(rest) = path.strip_prefix("/api/jobs/") {
                    // /file يُخدَم في handle() بـstreaming + Range؛ هنا 404 فقط
                    // إذا وصل بلا headers (ما يصراش في المسار العادي).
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

/// تنقية دفاعية: أي بيانات جلسة داخلية ما توصلش للواجهة العامة أبدًا.
fn public_text(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len());
    let mut rest = msg;
    while let Some(pos) = rest.find("visitorData") {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + "visitorData".len()..];
        let after = after.strip_prefix('=').or_else(|| after.strip_prefix(':')).unwrap_or(after);
        let skip = after.find(|c: char| c.is_whitespace() || c == '|' || c == ';').unwrap_or(after.len());
        out.push_str("[session]");
        rest = &after[skip..];
    }
    out.push_str(rest);
    out.chars().take(500).collect()
}

fn extract_info(state: &Arc<State>, url: &str, quality: &str) -> Result<MediaInfo, ExtractFailure> {
    let cap = quality_cap(quality);
    let ctx = make_ctx(state, Some(cap.unwrap_or(2160).min(2160)))
        .map_err(ExtractFailure::Message)?;
    ExtractorRegistry::new().extract(url, &ctx).map_err(|e| match e {
        ExtractError::PreviewOnly(p) => ExtractFailure::Preview(p),
        other => ExtractFailure::Message(public_text(&other.to_string())),
    })
}

fn preview_json(p: &PreviewInfo) -> serde_json::Value {
    serde_json::json!({
        "preview_only": true, "downloadable": false,
        "id": p.id, "site": p.site, "title": public_text(&p.title),
        "author": p.author, "thumbnail": p.thumbnail,
        "page_url": p.page_url, "open_url": p.page_url,
        "reason": p.reason,
    })
}

/// مفتاح كاش مستقر: نفس الفيديو بروابط تتبع مختلفة = نفس المفتاح.
/// الروابط القصيرة تبقى بمفتاح كودها (حلّها يحتاج طلبًا خارجيًا)، وبعد أول
/// استخراج نزيد alias site:id باش الرابط canonical يلقى نفس النتيجة.
fn normalize_url_key(raw: &str) -> String {
    let raw = raw.trim();
    let without_fragment = raw.split('#').next().unwrap_or(raw);
    let (base, query) = match without_fragment.split_once('?') {
        Some((b, q)) => (b, q),
        None => (without_fragment, ""),
    };
    let rest = base.split("://").nth(1).unwrap_or(base);
    let (host_raw, path_raw) = match rest.split_once('/') {
        Some((h, p)) => (h, p),
        None => (rest, ""),
    };
    let host = host_raw.rsplit('@').next().unwrap_or(host_raw)
        .split(':').next().unwrap_or("").to_ascii_lowercase();
    let host = host.strip_prefix("www.").or_else(|| host.strip_prefix("m."))
        .unwrap_or(&host).to_string();
    let segments: Vec<&str> = path_raw.split('/').filter(|v| !v.is_empty()).collect();
    let query_value = |name: &str| query.split('&').filter_map(|pair| pair.split_once('='))
        .find(|(k, _)| *k == name).map(|(_, v)| v.to_string());
    let id_after = |names: &[&str]| segments.windows(2)
        .find(|w| names.contains(&w[0])).map(|w| w[1].to_string());

    if host == "tiktok.com" || host.ends_with(".tiktok.com") {
        if let Some(id) = id_after(&["video", "photo"]) { return format!("tiktok:{id}"); }
    }
    if host == "vt.tiktok.com" || host == "vm.tiktok.com" {
        if let Some(code) = segments.first() { return format!("tiktok-short:{code}"); }
    }
    if host == "pinterest.com" || host.ends_with(".pinterest.com") || host.starts_with("pinterest.") {
        if let Some(id) = id_after(&["pin"]) { return format!("pinterest:{id}"); }
    }
    if host == "pin.it" {
        if let Some(code) = segments.first() { return format!("pinterest-short:{code}"); }
    }
    if host == "instagram.com" || host.ends_with(".instagram.com") {
        if let Some(id) = id_after(&["reel", "reels", "p", "tv"]) { return format!("instagram:{id}"); }
    }
    if host == "facebook.com" || host.ends_with(".facebook.com") || host == "fb.watch" || host == "fb.com" {
        if let Some(id) = query_value("v") { return format!("facebook:{id}"); }
        if let Some(id) = id_after(&["videos", "reel", "reels", "watch"]) { return format!("facebook:{id}"); }
        if host == "fb.watch" || host == "fb.com" {
            if let Some(code) = segments.first() { return format!("facebook-short:{code}"); }
        }
    }
    // fallback generic: host+path+query معنوي مرتب، مع حذف tracking فقط.
    // حذف كل query يقدر يخلط فيديوهات مختلفة على نفس /watch?id=...
    let path = segments.join("/");
    let mut pairs: Vec<String> = query.split('&')
        .filter(|pair| !pair.is_empty())
        .filter(|pair| {
            let key = pair.split('=').next().unwrap_or("").to_ascii_lowercase();
            !key.starts_with("utm_")
                && !matches!(key.as_str(), "fbclid" | "gclid" | "igsh" | "ref" | "si")
        })
        .map(str::to_string)
        .collect();
    pairs.sort();
    if pairs.is_empty() {
        format!("{host}/{path}")
    } else {
        format!("{host}/{path}?{}", pairs.join("&"))
    }
}

fn cache_key(url: &str, quality: &str) -> String {
    let cap = quality_cap(quality).map(|v| v.to_string()).unwrap_or_else(|| "best".into());
    format!("{}|cap={cap}", normalize_url_key(url))
}

/// سقف عالمي: بدايتا استخراج/ثانية كحد أقصى نحو كل المواقع، مع انتظار قصير.
fn global_extract_gate(state: &Arc<State>) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let wait = {
            let mut starts = state.extract_starts.lock().unwrap();
            let now = Instant::now();
            starts.retain(|t| now.duration_since(*t) < Duration::from_secs(1));
            if starts.len() < 2 {
                starts.push(now);
                return Ok(());
            }
            starts.iter().min().map(|oldest| Duration::from_secs(1)
                .saturating_sub(now.duration_since(*oldest))).unwrap_or(Duration::from_millis(50))
        };
        if Instant::now() + wait > deadline {
            return Err("busy: extraction queue full, try again shortly".into());
        }
        std::thread::sleep(wait.max(Duration::from_millis(10)));
    }
}

/// كاش moka + singleflight: 500 طلب لنفس الفيديو = استخراج خارجي واحد.
fn extract_cached(state: &Arc<State>, url: &str, quality: &str) -> Result<MediaInfo, ExtractFailure> {
    let key = cache_key(url, quality);
    if let Some(info) = state.cache.get(&key) {
        state.cache_stats.hits.fetch_add(1, Ordering::Relaxed);
        return Ok(info);
    }
    // PreviewOnly مخزن 20 دقيقة بمفتاح بلا quality: نفس المنشور = نفس البطاقة
    // بلا أي طلب جديد نحو Instagram.
    let preview_key = normalize_url_key(url);
    if let Some(p) = state.preview_cache.get(&preview_key) {
        state.cache_stats.hits.fetch_add(1, Ordering::Relaxed);
        return Err(ExtractFailure::Preview(p));
    }
    let (flight, leader) = {
        let mut flights = state.flights.lock().unwrap();
        if let Some(existing) = flights.get(&key) {
            (existing.clone(), false)
        } else {
            let flight = Arc::new(Flight { result: Mutex::new(None), done: Condvar::new() });
            flights.insert(key.clone(), flight.clone());
            (flight, true)
        }
    };
    if !leader {
        state.cache_stats.coalesced.fetch_add(1, Ordering::Relaxed);
        let deadline = Instant::now() + Duration::from_secs(180);
        let mut result = flight.result.lock().unwrap();
        loop {
            if let Some(done) = &*result { return done.clone(); }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() { return Err(ExtractFailure::Message("busy: extraction timed out, try again".into())); }
            let (guard, _) = flight.done.wait_timeout(result, left).unwrap();
            result = guard;
        }
    }
    // القائد: يعيد فحص الكاش (طلب سابق ربما ملأه) ثم يستخرج مرة واحدة.
    let outcome = if let Some(info) = state.cache.get(&key) {
        state.cache_stats.hits.fetch_add(1, Ordering::Relaxed);
        Ok(info)
    } else {
        state.cache_stats.misses.fetch_add(1, Ordering::Relaxed);
        match global_extract_gate(state) {
            Ok(()) => {
                let state2 = state.clone();
                let url2 = url.to_string();
                let quality2 = quality.to_string();
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                    extract_info(&state2, &url2, &quality2)
                })).unwrap_or_else(|_| Err(ExtractFailure::Message("extraction failed internally, try again".into())))
            }
            Err(e) => Err(ExtractFailure::Message(e)),
        }
    };
    if let Ok(info) = &outcome {
        state.cache.insert(key.clone(), info.clone());
        let cap = quality_cap(quality).map(|v| v.to_string()).unwrap_or_else(|| "best".into());
        state.cache.insert(format!("{}:{}|cap={cap}", info.site, info.id), info.clone());
    }
    if let Err(ExtractFailure::Preview(p)) = &outcome {
        state.preview_cache.insert(preview_key.clone(), p.clone());
        state.preview_cache.insert(format!("{}:{}", p.site, p.id), p.clone());
    }
    {
        let mut result = flight.result.lock().unwrap();
        *result = Some(outcome.clone());
    }
    state.flights.lock().unwrap().remove(&key);
    flight.done.notify_all();
    outcome
}

fn info_json(info: &MediaInfo) -> serde_json::Value {
    serde_json::json!({
        "id": info.id, "site": info.site, "title": info.title,
        "duration_secs": info.duration_secs, "thumbnail": info.thumbnail,
        "max_height": info.max_height(), "warnings": info.warnings.iter().map(|w| public_text(w)).collect::<Vec<_>>(),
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

fn update_job(state: &Arc<State>, id: u64, f: impl FnOnce(&mut Job)) {
    if let Some(job) = state.jobs.lock().unwrap().get_mut(&id) { f(job); }
}

struct ActiveFiles {
    state: Arc<State>,
    paths: Vec<PathBuf>,
}
impl ActiveFiles {
    fn new(state: &Arc<State>) -> Self { Self { state: state.clone(), paths: Vec::new() } }
    fn add(&mut self, path: &Path) {
        self.state.active_files.lock().unwrap().insert(path.to_path_buf());
        self.paths.push(path.to_path_buf());
    }
}
impl Drop for ActiveFiles {
    fn drop(&mut self) {
        let mut active = self.state.active_files.lock().unwrap();
        for path in &self.paths { active.remove(path); }
    }
}

fn validate_generic_downloaded(path: &Path, container: &str) -> Result<(), String> {
    use std::io::Read as _;
    let mut file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut prefix = vec![0u8; 8192];
    let n = file.read(&mut prefix).map_err(|e| e.to_string())?;
    prefix.truncate(n);
    let content_types: &[&str] = match container {
        "mp4" | "m4v" => &["video/mp4"],
        "mov" => &["video/quicktime"],
        "webm" => &["video/webm", "audio/webm"],
        "mkv" => &["video/x-matroska"],
        "mka" => &["audio/x-matroska"],
        "m4a" => &["audio/mp4"],
        "mp3" => &["audio/mpeg"],
        "ogg" => &["audio/ogg"],
        "ogv" => &["video/ogg"],
        "wav" => &["audio/wav"],
        "flac" => &["audio/flac"],
        "aac" => &["audio/aac"],
        // HLS job يخزن segments: TS عادة، أو fMP4 يبدأ ftyp.
        "ts" | "m3u8" => &["video/mp2t", "video/mp4"],
        _ => &[],
    };
    if content_types.iter().any(|ct| {
        getgo_net::validate_media_content(Some(ct), &prefix).is_ok()
    }) {
        Ok(())
    } else {
        Err("downloaded generic file failed media magic validation".into())
    }
}

fn run_job(state: &Arc<State>, id: u64, url: String, quality: String) {
    let fail = |state: &Arc<State>, msg: String| update_job(state, id, |j| {
        j.status = "failed".into(); j.message = public_text(&msg);
    });
    update_job(state, id, |j| { j.status = "extracting".into(); j.message = "نستخرج معلومات الفيديو".into(); });
    let cap = quality_cap(&quality);
    let ctx = match make_ctx(state, Some(cap.unwrap_or(2160).min(2160))) {
        Ok(c) => c, Err(e) => return fail(state, e),
    };
    let info = match extract_cached(state, &url, &quality) {
        Ok(i) => i,
        Err(ExtractFailure::Preview(p)) => {
            update_job(state, id, |j| { j.title = p.title.clone(); j.site = p.site.clone(); });
            return fail(state, format!("preview only: {}", p.reason));
        }
        Err(e) => return fail(state, e.message()),
    };
    update_job(state, id, |j| {
        j.title = info.title.clone(); j.site = info.site.clone();
        j.status = "downloading".into(); j.message = "التحميل بدا".into();
    });
    let stem = sanitize_filename(&info.title, &info.id);
    let generic = info.site == "generic";
    let download_client = if generic {
        HttpClient::generic_with_timeout(&ctx.http.user_agent, 120)
    } else {
        ctx.http.clone()
    };
    // التمرير zero-disk حتى 10GB؛ job على القرص يبقى داخل quota التخزين.
    let job_max_bytes = if generic { 2_000_000_000 } else { STREAM_MAX_BYTES };
    let dir = state.downloads.clone();
    let mut active_files = ActiveFiles::new(state);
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
    // وضع صوت فقط (نفس Mode تاع التطبيق): أفضل audio stream وحدو
    if quality == "audio" {
        let Some(a) = info.best_audio().or_else(|| info.download_candidates(None).first().copied()) else {
            return fail(state, "ما كاين حتى stream صوت".into());
        };
        let ext = a.container.as_deref().unwrap_or("m4a");
        let dest = state.downloads.join(format!("{stem}.{ext}"));
        active_files.add(&dest);
        let mut cb = progress(state, 0);
        let result = getgo_net::download_resume_capped(
            &download_client, &a.url, &dest, &a.headers, job_max_bytes, &mut cb)
            .and_then(|bytes| {
                if generic {
                    validate_generic_downloaded(&dest, ext)
                        .map_err(|e| {
                            let _ = std::fs::remove_file(&dest);
                            getgo_net::NetError(e)
                        })?;
                }
                Ok(bytes)
            });
        return match result {
            Ok(bytes) => update_job(state, id, |j| {
                j.status = "done".into();
                j.message = format!("كمل تحميل الصوت ({bytes} بايت)");
                j.file_name = dest.file_name().map(|n| n.to_string_lossy().to_string());
                j.file_path = Some(dest.clone());
            }),
            Err(e) => fail(state, format!("فشل تحميل الصوت: {e}")),
        };
    }
    // زوج فيديو+صوت أعلى/أنظف -> تحميل + mux stream-copy
    if let Some((v, a)) = info.best_pair_at(cap) {
        let single = info.download_candidates(cap).first().copied();
        let single_h = single.and_then(|s| s.height).unwrap_or(0);
        let single_has_audio = single.map(|s| matches!(s.kind, StreamKind::Muxed | StreamKind::Hls)).unwrap_or(false);
        if v.height.unwrap_or(0) > single_h || !single_has_audio {
            let vext = v.container.as_deref().unwrap_or("mp4");
            let aext = a.container.as_deref().unwrap_or("m4a");
            let vdest = dir.join(format!("{stem}.{}p.video.{vext}", v.height.unwrap_or(0)));
            let adest = dir.join(format!("{stem}.audio.{aext}"));
            active_files.add(&vdest);
            active_files.add(&adest);
            let mut base = 0u64;
            for stream in [v, a] {
                let dest = if stream.stream_id == v.stream_id { &vdest } else { &adest };
                let mut cb = progress(state, base);
                match getgo_net::download_resume_capped(&download_client, &stream.url, dest, &stream.headers, job_max_bytes, &mut cb) {
                    Ok(bytes) => base += bytes,
                    Err(e) => return fail(state, format!("download {} failed: {e} (الملف .part بقى للاستئناف)", stream.stream_id)),
                }
            }
            update_job(state, id, |j| { j.status = "muxing".into(); j.message = "ندمج الفيديو والصوت (stream-copy)".into(); });
            let container = MediaInfo::pair_container(v, a);
            let muxed = dir.join(format!("{stem}.{}p.{container}", v.height.unwrap_or(0)));
            active_files.add(&muxed);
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
                        j.message = format!("كمل: {}p مع الصوت، مدموج {} ({:.1}s)", v.height.unwrap_or(0), rep.container, rep.duration_secs);
                        j.file_name = muxed.file_name().map(|n| n.to_string_lossy().to_string());
                        j.file_path = Some(muxed.clone());
                        j.downloaded = rep.bytes as u64; j.total = Some(rep.bytes as u64);
                    });
                }
                Err(e) => {
                    // نخلي الفيديو المنفصل كملف متاح ونعلن فشل الدمج بصراحة
                    update_job(state, id, |j| {
                        j.status = "done".into();
                        j.message = format!("التحميل كمل بصح الدمج فشل: {e} — الفيديو والصوت منفصلين في downloads");
                        j.file_name = vdest.file_name().map(|n| n.to_string_lossy().to_string());
                        j.file_path = Some(vdest.clone());
                    });
                }
            }
            return;
        }
    }
    // ملف واحد مع fallback جودة
    let candidates = info.download_candidates(cap);
    if candidates.is_empty() { return fail(state, "ما كاين حتى stream قابل للتحميل".into()); }
    let mut last_err = String::new();
    for stream in candidates.iter().take(3) {
        let ext = stream.container.as_deref().unwrap_or("mp4");
        let ext = if ext == "m3u8" { "ts" } else { ext };
        let dest = dir.join(format!("{stem}.{ext}"));
        active_files.add(&dest);
        let mut cb = progress(state, 0);
        let result = if stream.kind == StreamKind::Hls {
            getgo_net::download_hls_capped(&download_client, &stream.url, &dest, &stream.headers, job_max_bytes, &mut cb)
        } else {
            getgo_net::download_resume_capped(&download_client, &stream.url, &dest, &stream.headers, job_max_bytes, &mut cb)
        }.and_then(|bytes| {
            if generic {
                validate_generic_downloaded(&dest, ext).map_err(|e| {
                    let _ = std::fs::remove_file(&dest);
                    getgo_net::NetError(e)
                })?;
            }
            Ok(bytes)
        });
        match result {
            Ok(bytes) => {
                update_job(state, id, |j| {
                    j.status = "done".into();
                    j.message = format!("كمل التحميل ({bytes} بايت)");
                    j.file_name = dest.file_name().map(|n| n.to_string_lossy().to_string());
                    j.file_path = Some(dest.clone());
                });
                return;
            }
            Err(e) => last_err = e.to_string(),
        }
    }
    fail(state, format!("فشل التحميل: {last_err}"));
}

fn run_canary(state: &Arc<State>) -> serde_json::Value {
    let ctx = match make_ctx(state, Some(1080)) {
        Ok(c) => c, Err(e) => return serde_json::json!({"error": e}),
    };
    let registry = ExtractorRegistry::new();
    let mut results = Vec::new();
    for (site, url) in &ctx.rules.resilience.canary_urls {
        let started = std::time::Instant::now();
        let entry = match registry.extract(url, &ctx) {
            Ok(info) => serde_json::json!({"site": site, "ok": true, "title": info.title,
                "streams": info.streams.len(), "max_height": info.max_height(),
                "elapsed_ms": started.elapsed().as_millis() as u64}),
            Err(e) => serde_json::json!({"site": site, "ok": false, "error": e.diagnostics_json(),
                "elapsed_ms": started.elapsed().as_millis() as u64}),
        };
        results.push(entry);
    }
    serde_json::json!({"canary": results, "health": ctx.health.snapshot_json(),
        "rules_revision": ctx.rules.rules_revision})
}

const INDEX_HTML: &str = include_str!("index.html");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalization_unifies_tracking_variants() {
        assert_eq!(normalize_url_key("https://www.tiktok.com/@u/video/123?is_from_webapp=1&_r=1"),
            normalize_url_key("https://tiktok.com/@other/video/123"));
        assert_eq!(normalize_url_key("https://pin.it/AbC?x=1"), "pinterest-short:AbC");
        assert_eq!(normalize_url_key("https://www.pinterest.com/pin/456/?utm_source=x"), "pinterest:456");
        assert_eq!(normalize_url_key("https://www.instagram.com/reel/XYZ/?igsh=abc"), "instagram:XYZ");
        assert_eq!(normalize_url_key("https://www.facebook.com/watch/?v=789&ref=share"), "facebook:789");
        assert_eq!(cache_key("https://vt.tiktok.com/AbC/", "1080"),
            cache_key("https://vt.tiktok.com/AbC?y=1", "1080p"));
        assert_eq!(normalize_url_key("https://example.com/watch?id=42&utm_source=x"),
            "example.com/watch?id=42");
        assert_ne!(normalize_url_key("https://example.com/watch?id=42"),
            normalize_url_key("https://example.com/watch?id=43"));
    }

    #[test]
    fn range_req_parsing_and_resolution() {
        assert_eq!(parse_range_req(None), RangeReq::None);
        assert_eq!(parse_range_req(Some("bytes=100-")), RangeReq::From(100));
        assert_eq!(parse_range_req(Some("bytes=100-199")), RangeReq::Span(100, 199));
        assert_eq!(parse_range_req(Some("bytes=-500")), RangeReq::Suffix(500));
        assert_eq!(parse_range_req(Some("bytes=0-99,200-299")), RangeReq::None);
        assert_eq!(parse_range_req(Some("bytes=abc-")), RangeReq::None);
        assert_eq!(resolve_range(RangeReq::From(700), 1000), Some((700, 999)));
        assert_eq!(resolve_range(RangeReq::Span(700, 5000), 1000), Some((700, 999)));
        assert_eq!(resolve_range(RangeReq::Suffix(500), 1000), Some((500, 999)));
        assert_eq!(resolve_range(RangeReq::Suffix(5000), 1000), Some((0, 999)));
        assert_eq!(resolve_range(RangeReq::From(1000), 1000), None);
        assert_eq!(parse_content_range(Some("bytes 700-999/1000")), Some((700, 999, Some(1000))));
        assert_eq!(parse_content_range(Some("bytes 700-999/*")), Some((700, 999, None)));
    }

    #[test]
    fn stream_cap_is_10gb() {
        assert_eq!(STREAM_MAX_BYTES, 10_000_000_000);
        assert!(stream_max_bytes() <= STREAM_MAX_BYTES);
    }

    #[test]
    fn stream_token_hmac_expiry_and_tamper() {
        let secret = b"0123456789abcdef0123456789abcdef";
        let exp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .unwrap().as_secs() + 600;
        let token = sign_stream_token(secret, "abc123", exp);
        assert_eq!(verify_stream_token(secret, &token).as_deref(), Some("abc123"));
        assert!(verify_stream_token(secret, &format!("{token}x")).is_none());
        let expired = sign_stream_token(secret, "abc123", 1);
        assert!(verify_stream_token(secret, &expired).is_none());
    }

    #[test]
    fn content_disposition_preserves_arabic_and_emoji() {
        let header = content_disposition("فيديو رائع 😀.mp4");
        assert!(header.contains("filename*=UTF-8''%D9%81"));
        assert!(header.contains("%F0%9F%98%80.mp4"));
        assert!(!header.contains('\n'));
    }

    #[test]
    fn visitor_ip_only_trusts_proxy_headers_from_loopback() {
        let mut headers = HashMap::new();
        headers.insert("cf-connecting-ip".into(), "203.0.113.7".into());
        assert_eq!(visitor_ip(Some("127.0.0.1".parse().unwrap()), &headers), "203.0.113.7");
        assert_eq!(visitor_ip(Some("198.51.100.9".parse().unwrap()), &headers), "198.51.100.9");
    }

    #[test]
    fn cleanup_removes_old_temp_but_keeps_protected() {
        let dir = std::env::temp_dir().join(format!("getgo-cleanup-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let old_temp = dir.join("x.mp4.part");
        let protected = dir.join("y.mp4.part");
        let fresh = dir.join("z.mp4");
        for path in [&old_temp, &protected, &fresh] { std::fs::write(path, b"x").unwrap(); }
        // نرجع mtime بساعة للملفات المؤقتة عبر touch -d إن توفر، وإلا نتخطى الجزء الزمني.
        let touched = std::process::Command::new("touch")
            .args(["-d", "1 hour ago"]).arg(&old_temp).arg(&protected)
            .status().map(|s| s.success()).unwrap_or(false);
        if touched {
            let mut keep = HashSet::new();
            keep.insert(dir.join("y.mp4"));
            cleanup_downloads(&dir, &keep);
            assert!(!old_temp.exists());
            assert!(protected.exists());
            assert!(fresh.exists());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
