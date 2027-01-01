//! getgo-web: موقع GetGo المحلي — server Rust صافي (std TcpListener، بلا framework)
//! يدمج محرك getgo-rs: info/doctor، اختيار جودة، تحميل مع progress، قائمة مهام، mux.
//! بلا نشر عام افتراضيًا: يربط 127.0.0.1:8787 (HOST/PORT env للـVPS خلف reverse proxy).
use getgo_core::{sanitize_filename, DownloadEvent, MediaInfo, StreamKind};
use getgo_extractors::{ExtractorContext, ExtractorRegistry};
use getgo_net::HttpClient;
use getgo_rules::{default_cache_path, load_rules};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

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
    jobs: Mutex<HashMap<u64, Job>>,
    next_id: Mutex<u64>,
    downloads: PathBuf,
    hits: Mutex<HashMap<String, Vec<std::time::Instant>>>,
}
fn rate_ok(state:&Arc<State>, ip:&str, kind:&str, max:usize, secs:u64)->bool{
    let key=format!("{ip}:{kind}"); let now=std::time::Instant::now();
    let mut h=state.hits.lock().unwrap(); let v=h.entry(key).or_default();
    v.retain(|t| now.duration_since(*t).as_secs()<secs);
    if v.len()>=max { return false; } v.push(now); true
}
fn cleanup_downloads(dir:&std::path::Path){
    // حذف ملفات أقدم من 24 ساعة عند بدء مهمة جديدة (حد مساحة للاستضافة العامة)
    if let Ok(rd)=std::fs::read_dir(dir){ for e in rd.flatten(){
        if let Ok(m)=e.metadata(){ if let Ok(t)=m.modified(){
            if t.elapsed().map(|d|d.as_secs()>86400).unwrap_or(false){ let _=std::fs::remove_file(e.path()); }
        }}}
    }
}
fn downloads_bytes(dir:&std::path::Path)->u64{
    std::fs::read_dir(dir).map(|rd|rd.flatten().filter_map(|e|e.metadata().ok()).map(|m|m.len()).sum()).unwrap_or(0)
}

fn main() {
    let host = std::env::var("HOST").unwrap_or_else(|_| "127.0.0.1".into());
    let port: u16 = std::env::var("PORT").ok().and_then(|v| v.parse().ok()).unwrap_or(8787);
    let downloads = std::env::var("GETGO_DOWNLOADS").map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("downloads"));
    std::fs::create_dir_all(&downloads).ok();
    cleanup_downloads(&downloads);
    let state = Arc::new(State { jobs: Mutex::new(HashMap::new()), next_id: Mutex::new(1), downloads, hits: Mutex::new(HashMap::new()) });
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

fn make_ctx(desired_height: Option<u32>) -> Result<ExtractorContext, String> {
    let loaded = load_rules(None, Some(&default_cache_path())).map_err(|e| e.to_string())?;
    let http = HttpClient::with_timeout(getgo_net::DEFAULT_UA, loaded.rules.resilience.timeout_secs);
    let mut ctx = ExtractorContext::new(http, loaded.rules);
    ctx.desired_height = desired_height;
    Ok(ctx)
}
fn quality_cap(q: &str) -> Option<u32> {
    match q { "best" | "2160" | "4k" => None, other => other.trim_end_matches('p').parse().ok() }
}

fn handle(mut stream: TcpStream, state: &Arc<State>) {
    let ip = stream.peer_addr().map(|a| a.ip().to_string()).unwrap_or_else(|_| "unknown".into());
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(15)));
    let Some((method, path, body)) = read_request(&mut stream) else { return };
    let (status, ctype, payload): (u16, &str, Vec<u8>) = route(&method, &path, &body, state, &ip);
    let reason = match status { 200 => "OK", 400 => "Bad Request", 404 => "Not Found", 429 => "Too Many Requests", _ => "Error" };
    let head = format!("HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n", payload.len());
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&payload);
}

fn read_request(stream: &mut TcpStream) -> Option<(String, String, String)> {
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
    let content_length: usize = lines
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse().ok()).unwrap_or(0);
    if content_length > 65536 { return None; }
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 { break; }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_length);
    Some((method, path, String::from_utf8_lossy(&body).to_string()))
}
fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn json_resp(status: u16, v: serde_json::Value) -> (u16, &'static str, Vec<u8>) {
    (status, "application/json; charset=utf-8", serde_json::to_vec(&v).unwrap_or_default())
}

fn route(method: &str, path: &str, body: &str, state: &Arc<State>, ip: &str) -> (u16, &'static str, Vec<u8>) {
    let path = path.split('?').next().unwrap_or(path);
    match (method, path) {
        ("GET", "/") => (200, "text/html; charset=utf-8", INDEX_HTML.as_bytes().to_vec()),
        ("GET", "/api/health") => json_resp(200, serde_json::json!({
            "ok": true, "engine": "getgo-rs", "version": env!("CARGO_PKG_VERSION"),
            "sites": ["pinterest", "youtube", "tiktok", "facebook", "instagram"],
            "zero_ytdlp": true, "zero_python": true })),
        ("POST", "/api/info") => {
            if !rate_ok(state, ip, "info", 20, 60) { return json_resp(429, serde_json::json!({"error":"rate limited"})); }
            let req: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            let url = req["url"].as_str().unwrap_or("").trim().to_string();
            let quality = req["quality"].as_str().unwrap_or("1080").to_string();
            if url.is_empty() { return json_resp(400, serde_json::json!({"error": "حط رابط أولًا"})); }
            match extract_info(&url, &quality) {
                Ok(info) => json_resp(200, info_json(&info)),
                Err(e) => json_resp(200, serde_json::json!({"error": e})),
            }
        }
        ("POST", "/api/jobs") => {
            if !rate_ok(state, ip, "jobs", 5, 600) { return json_resp(429, serde_json::json!({"error":"rate limited: max 5 jobs / 10 min"})); }
            cleanup_downloads(&state.downloads);
            if downloads_bytes(&state.downloads) > 2_000_000_000 { return json_resp(429, serde_json::json!({"error":"storage quota full, try later"})); }
            {
                let active = state.jobs.lock().unwrap().values().filter(|j| matches!(j.status.as_str(),"queued"|"extracting"|"downloading"|"muxing")).count();
                if active >= 2 { return json_resp(429, serde_json::json!({"error":"busy: max 2 concurrent jobs"})); }
            }
            let req: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            let url = req["url"].as_str().unwrap_or("").trim().to_string();
            let quality = req["quality"].as_str().unwrap_or("1080").to_string();
            if url.is_empty() { return json_resp(400, serde_json::json!({"error": "حط رابط أولًا"})); }
            let id = { let mut n = state.next_id.lock().unwrap(); let id = *n; *n += 1; id };
            let job = Job { id, url: url.clone(), quality: quality.clone(), status: "queued".into(),
                title: String::new(), site: String::new(), downloaded: 0, total: None,
                message: "في الانتظار".into(), file_name: None, file_path: None };
            state.jobs.lock().unwrap().insert(id, job.clone());
            let state2 = state.clone();
            std::thread::spawn(move || run_job(&state2, id, url, quality));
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
            json_resp(200, run_canary())
        }
        _ => {
            if method == "GET" {
                if let Some(rest) = path.strip_prefix("/api/jobs/") {
                    if let Some(id_str) = rest.strip_suffix("/file") {
                        if let Ok(id) = id_str.parse::<u64>() {
                            return serve_file(state, id);
                        }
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

fn serve_file(state: &Arc<State>, id: u64) -> (u16, &'static str, Vec<u8>) {
    let job = state.jobs.lock().unwrap().get(&id).cloned();
    let Some(job) = job else { return json_resp(404, serde_json::json!({"error": "job not found"})); };
    let (Some(path), Some(name)) = (job.file_path, job.file_name) else {
        return json_resp(404, serde_json::json!({"error": "file not ready"}));
    };
    match std::fs::read(&path) {
        Ok(bytes) => {
            // Content-Disposition يتحط في handle؟ هنا نرجع bytes بنوع عام؛
            // الاسم يقترحو المتصفح من download attribute في الواجهة.
            let _ = name;
            (200, "application/octet-stream", bytes)
        }
        Err(e) => json_resp(404, serde_json::json!({"error": format!("file missing: {e}")})),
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

fn extract_info(url: &str, quality: &str) -> Result<MediaInfo, String> {
    let cap = quality_cap(quality);
    let ctx = make_ctx(Some(cap.unwrap_or(2160).min(2160)))?;
    ExtractorRegistry::new().extract(url, &ctx).map_err(|e| public_text(&e.to_string()))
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

fn run_job(state: &Arc<State>, id: u64, url: String, quality: String) {
    let fail = |state: &Arc<State>, msg: String| update_job(state, id, |j| {
        j.status = "failed".into(); j.message = public_text(&msg);
    });
    update_job(state, id, |j| { j.status = "extracting".into(); j.message = "نستخرج معلومات الفيديو".into(); });
    let cap = quality_cap(&quality);
    let ctx = match make_ctx(Some(cap.unwrap_or(2160).min(2160))) {
        Ok(c) => c, Err(e) => return fail(state, e),
    };
    let info = match ExtractorRegistry::new().extract(&url, &ctx) {
        Ok(i) => i, Err(e) => return fail(state, e.to_string()),
    };
    update_job(state, id, |j| {
        j.title = info.title.clone(); j.site = info.site.clone();
        j.status = "downloading".into(); j.message = "التحميل بدا".into();
    });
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
    // وضع صوت فقط (نفس Mode تاع التطبيق): أفضل audio stream وحدو
    if quality == "audio" {
        let Some(a) = info.best_audio().or_else(|| info.download_candidates(None).first().copied()) else {
            return fail(state, "ما كاين حتى stream صوت".into());
        };
        let ext = a.container.as_deref().unwrap_or("m4a");
        let dest = state.downloads.join(format!("{stem}.{ext}"));
        let mut cb = progress(state, 0);
        return match getgo_net::download_resume(&ctx.http, &a.url, &dest, &a.headers, &mut cb) {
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
            let mut base = 0u64;
            for stream in [v, a] {
                let dest = if stream.stream_id == v.stream_id { &vdest } else { &adest };
                let mut cb = progress(state, base);
                match getgo_net::download_resume(&ctx.http, &stream.url, dest, &stream.headers, &mut cb) {
                    Ok(bytes) => base += bytes,
                    Err(e) => return fail(state, format!("download {} failed: {e} (الملف .part بقى للاستئناف)", stream.stream_id)),
                }
            }
            update_job(state, id, |j| { j.status = "muxing".into(); j.message = "ندمج الفيديو والصوت (stream-copy)".into(); });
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

fn run_canary() -> serde_json::Value {
    let ctx = match make_ctx(Some(1080)) {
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
