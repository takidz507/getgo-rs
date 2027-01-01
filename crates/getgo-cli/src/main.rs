//! getgo-cli <url> [--info] [--out path] [--rules path]
//! --info: يطبع metadata JSON برك. بلا --info: يطبع metadata ويحمّل أفضل stream.
use getgo_core::{sanitize_filename, DownloadEvent, StreamKind};
use getgo_extractors::{ExtractorContext, ExtractorRegistry};
use getgo_net::HttpClient;
use getgo_rules::{default_cache_path, load_rules};
use std::path::PathBuf;
use std::process::ExitCode;

fn usage() -> ExitCode {
    eprintln!("usage: getgo-cli <url> [--info] [--out path] [--rules path] [--max-height N] [--quality best|2160|1440|1080|720|480|360]");
    eprintln!("       getgo-cli doctor <url> [--rules path]  # table of all streams");
    eprintln!("       getgo-cli canary [--rules path]   # JSON report all sites");
    eprintln!("       getgo-cli mux <video-file> <audio-file> <out-file>  # stream-copy remux");
    eprintln!("       getgo-cli rules-apply <rules.json> <sig-hex> <pubkey-hex>  # Ed25519 OTA apply to cache");
    eprintln!("       getgo-cli rules-rollback  # restore previous cached rules");
    eprintln!("  sites: Pinterest, YouTube, TikTok, Facebook, Instagram, Generic web — public links only");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut url: Option<String> = None;
    let mut info_only = false;
    let mut out: Option<PathBuf> = None;
    let mut rules_path: Option<PathBuf> = None;
    let mut max_height: Option<u32> = None;
    if args.first().map(|a| a == "mux").unwrap_or(false) {
        let (Some(v), Some(a), Some(o)) = (args.get(1), args.get(2), args.get(3)) else { return usage(); };
        let (Ok(vb), Ok(ab)) = (std::fs::read(v), std::fs::read(a)) else {
            eprintln!("mux: cannot read input files"); return ExitCode::from(1); };
        return match getgo_postproc::mux_pair(&vb, &ab) {
            Ok((out, rep)) => match std::fs::write(o, &out) {
                Ok(()) => { eprintln!("muxed {} -> {} ({} bytes, {} video + {} audio samples, {:.2}s)",
                    rep.container, o, rep.bytes, rep.video_samples, rep.audio_samples, rep.duration_secs);
                    ExitCode::SUCCESS }
                Err(e) => { eprintln!("mux write failed: {e}"); ExitCode::from(1) }
            },
            Err(e) => { eprintln!("{e}"); ExitCode::from(1) }
        };
    }
    if args.first().map(|a| a == "rules-apply").unwrap_or(false) {
        let (Some(f), Some(sig), Some(pubkey)) = (args.get(1), args.get(2), args.get(3)) else { return usage(); };
        let Ok(text) = std::fs::read_to_string(f) else { eprintln!("rules-apply: cannot read {f}"); return ExitCode::from(1); };
        return match getgo_rules::apply_signed_rules(&text, sig, pubkey, &default_cache_path()) {
            Ok(r) => { eprintln!("rules applied: revision {} (Ed25519 verified, previous cached for rollback)", r.rules_revision); ExitCode::SUCCESS }
            Err(e) => { eprintln!("rules-apply failed: {e}"); ExitCode::from(1) }
        };
    }
    if args.first().map(|a| a == "rules-rollback").unwrap_or(false) {
        return match getgo_rules::rollback_rules(&default_cache_path()) {
            Ok(r) => { eprintln!("rules rolled back: revision {}", r.rules_revision); ExitCode::SUCCESS }
            Err(e) => { eprintln!("rules-rollback failed: {e}"); ExitCode::from(1) }
        };
    }
    let canary = args.first().map(|a| a == "canary").unwrap_or(false);
    let doctor = args.first().map(|a| a == "doctor").unwrap_or(false);
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--info" => info_only = true,
            "--out" => {
                i += 1;
                out = args.get(i).map(PathBuf::from);
            }
            "--max-height" => {
                i += 1;
                max_height = args.get(i).and_then(|v| v.parse().ok());
            }
            "--quality" => {
                i += 1;
                max_height = match args.get(i).map(|v| v.as_str()) {
                    Some("best") | Some("2160") | Some("4k") => None,
                    Some(v) => v.trim_end_matches('p').parse().ok(),
                    None => None,
                };
            }
            "--rules" => {
                i += 1;
                rules_path = args.get(i).map(PathBuf::from);
            }
            "-h" | "--help" => return usage(),
            "canary" | "doctor" if i == 0 => {}
            other if !other.starts_with('-') && url.is_none() => url = Some(other.to_string()),
            other => {
                eprintln!("unknown argument: {other}");
                return usage();
            }
        }
        i += 1;
    }
    if !canary && url.is_none() { return usage(); }
    let loaded = match load_rules(rules_path.as_deref(), Some(&default_cache_path())) {
        Ok(l) => l,
        Err(e) => { eprintln!("rules error: {e}"); return ExitCode::from(1); }
    };
    let rules = loaded.rules;
    eprintln!("getgo-rs v{} | rules {} ({:?}) | zero yt-dlp, zero Python",
        env!("CARGO_PKG_VERSION"), rules.rules_revision, loaded.source);
    let http = HttpClient::with_timeout(getgo_net::DEFAULT_UA, rules.resilience.timeout_secs);
    let mut ctx = ExtractorContext::new(http, rules);
    ctx.desired_height = Some(max_height.unwrap_or(2160).min(2160));
    if max_height.is_none() && !args.iter().any(|a| a == "--quality") { ctx.desired_height = Some(1080); }
    let registry = ExtractorRegistry::new();
    if canary { return run_canary(&ctx, &registry); }
    let url = url.unwrap();
    let info = match registry.extract(&url, &ctx) {
        Ok(info) => info,
        Err(e) => {
            eprintln!("extract failed: {e}");
            return ExitCode::from(1);
        }
    };
    if doctor {
        println!("doctor: {} | {} | max {}p", info.site, info.title, info.max_height());
        println!("{:<10} {:<10} {:<12} {:<28} {:<16} {:>8} {}", "itag", "kind", "resolution", "vcodec", "acodec", "kbps", "source");
        for st in &info.streams {
            let res = match (st.width, st.height) { (Some(w), Some(h)) => format!("{w}x{h}"), _ => "-".into() };
            let source = if st.kind == StreamKind::Hls { "HLS" } else { "url" };
            println!("{:<10} {:<10} {:<12} {:<28} {:<16} {:>8} {}", st.stream_id, format!("{:?}", st.kind), res,
                st.vcodec.as_deref().unwrap_or("-"), st.acodec.as_deref().unwrap_or("-"), st.bitrate_kbps.unwrap_or(0), source);
        }
        if let Some((v, a)) = info.best_pair_at(max_height) {
            println!("best_pair: video {} {}p {} + audio {} {} -> container .{} (mux stream-copy available)",
                v.stream_id, v.height.unwrap_or(0), v.vcodec.as_deref().unwrap_or("-"),
                a.stream_id, a.acodec.as_deref().unwrap_or("-"), getgo_core::MediaInfo::pair_container(v, a));
        }
        for w in &info.warnings { println!("warning: {w}"); }
        return ExitCode::SUCCESS;
    }
    // ما نطبعوش قيم Cookie (جلسة مجهولة) في metadata
    let mut printable = info.clone();
    for stream in &mut printable.streams {
        for (k, v) in stream.headers.iter_mut() {
            if k.eq_ignore_ascii_case("cookie") { *v = "<redacted>".into(); }
        }
    }
    println!("{}", serde_json::to_string_pretty(&printable).unwrap_or_default());
    if info_only {
        return ExitCode::SUCCESS;
    }
    let download_client = if info.site == "generic" {
        HttpClient::generic_with_timeout(&ctx.http.user_agent, 120)
    } else {
        ctx.http.clone()
    };
    const MAX_DOWNLOAD_BYTES: u64 = 10_000_000_000;

    if let Some((v, a)) = info.best_pair_at(max_height) {
        let single = info.download_candidates(max_height).first().copied();
        let single_h = single.and_then(|s| s.height).unwrap_or(0);
        let single_has_audio = single.map(|s| matches!(s.kind, StreamKind::Muxed | StreamKind::Hls)).unwrap_or(false);
        eprintln!("best pair: video {} {}p {} + audio {} {}kbps -> .{} (mux stream-copy)",
            v.stream_id, v.height.unwrap_or(0), v.vcodec.as_deref().unwrap_or("-"), a.stream_id, a.bitrate_kbps.unwrap_or(0),
            getgo_core::MediaInfo::pair_container(v, a));
        // إذا الزوج أعلى جودة من أي ملف واحد، حمّل فيديو+صوت منفصلين بتسمية واضحة
        if v.height.unwrap_or(0) > single_h || !single_has_audio {
            let base = out.clone().unwrap_or_else(|| PathBuf::from(sanitize_filename(&info.title, &info.id)));
            let stem = base.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| info.id.clone());
            let dir = base.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| PathBuf::from("."));
            let vext = v.container.as_deref().unwrap_or("mp4");
            let aext = a.container.as_deref().unwrap_or("m4a");
            let vdest = dir.join(format!("{stem}.{}p.video.{vext}", v.height.unwrap_or(0)));
            let adest = dir.join(format!("{stem}.audio.{aext}"));
            for (stream, dest) in [(v, &vdest), (a, &adest)] {
                eprintln!("downloading {} {} -> {}", stream.stream_id, format!("{:?}", stream.kind), dest.display());
                let mut cb = |ev: DownloadEvent| if let DownloadEvent::Done { bytes } = ev { eprintln!("done: {bytes} bytes"); };
                match getgo_net::download_resume_capped(&download_client, &stream.url, dest, &stream.headers, MAX_DOWNLOAD_BYTES, &mut cb) {
                    Ok(bytes) => eprintln!("saved {} ({bytes} bytes)", dest.display()),
                    Err(e) => { eprintln!("pair download failed {}: {e}", stream.stream_id); return ExitCode::from(1); }
                }
            }
            // mux stream-copy بـ Rust صافي؛ إذا نجح نحذف المنفصلين، وإذا فشل نخليهم ونعلن
            let container = getgo_core::MediaInfo::pair_container(v, a);
            let muxed = dir.join(format!("{stem}.{}p.{container}", v.height.unwrap_or(0)));
            match (std::fs::read(&vdest), std::fs::read(&adest)) {
                (Ok(vb), Ok(ab)) => match getgo_postproc::mux_pair(&vb, &ab) {
                    Ok((out, rep)) => {
                        match std::fs::write(&muxed, &out) {
                            Ok(()) => {
                                eprintln!("muxed {} ({} bytes, {:.2}s); removing separate files", muxed.display(), rep.bytes, rep.duration_secs);
                                let _ = std::fs::remove_file(&vdest);
                                let _ = std::fs::remove_file(&adest);
                            }
                            Err(e) => eprintln!("mux write failed: {e}; separate files kept"),
                        }
                    }
                    Err(e) => eprintln!("mux failed: {e}; separate files kept"),
                },
                _ => eprintln!("mux skipped: cannot read downloaded pair; separate files kept"),
            }
            return ExitCode::SUCCESS;
        }
    }
    let candidates = info.download_candidates(max_height);
    if candidates.is_empty() {
        eprintln!("no downloadable stream (audio/dash only)");
        return ExitCode::from(1);
    }
    let mut last_err = String::new();
    for stream in candidates.iter().take(3) {
        let ext = stream.container.as_deref().unwrap_or("mp4");
        let ext = if ext == "m3u8" { "ts" } else { ext };
        let dest = out.clone().unwrap_or_else(|| {
            PathBuf::from(format!("{}.{}", sanitize_filename(&info.title, &info.id), ext))
        });
        eprintln!("downloading stream {} ({:?} {}p) -> {}",
            stream.stream_id, stream.kind, stream.height.unwrap_or(0), dest.display());
        if stream.kind == StreamKind::VideoOnly {
            eprintln!("warning: VideoOnly stream has no audio");
        }
        let mut last_pct = -1i64;
        let mut on_event = |ev: DownloadEvent| match ev {
            DownloadEvent::Started { total, resumed_from } =>
                eprintln!("started: total={total:?} resumed_from={resumed_from}"),
            DownloadEvent::Progress { downloaded, total } => {
                if let Some(t) = total.filter(|t| *t > 0) {
                    let pct = (downloaded * 100 / t) as i64;
                    if pct != last_pct && pct % 10 == 0 { last_pct = pct; eprintln!("  {pct}% ({downloaded}/{t})"); }
                }
            }
            DownloadEvent::Done { bytes } => eprintln!("done: {bytes} bytes"),
        };
        let result = if stream.kind == StreamKind::Hls {
            getgo_net::download_hls_capped(&download_client, &stream.url, &dest, &stream.headers, MAX_DOWNLOAD_BYTES, &mut on_event)
        } else {
            getgo_net::download_resume_capped(&download_client, &stream.url, &dest, &stream.headers, MAX_DOWNLOAD_BYTES, &mut on_event)
        };
        match result {
            Ok(bytes) => { eprintln!("saved {} ({bytes} bytes)", dest.display()); return ExitCode::SUCCESS; }
            Err(e) => { last_err = e.to_string(); eprintln!("stream {} failed: {e}; trying lower quality", stream.stream_id); }
        }
    }
    eprintln!("download failed for all candidates: {last_err}");
    return ExitCode::from(1);

}

fn run_canary(ctx: &ExtractorContext, registry: &ExtractorRegistry) -> ExitCode {
    let mut results = Vec::new();
    let mut all_ok = true;
    for (site, url) in &ctx.rules.resilience.canary_urls {
        let started = std::time::Instant::now();
        let entry = match registry.extract(url, ctx) {
            Ok(info) => {
                let best = info.best_downloadable();
                serde_json::json!({"site": site, "url": url, "ok": true,
                    "title": info.title, "streams": info.streams.len(),
                    "max_height": info.streams.iter().filter_map(|s| s.height).max(),
                    "best_stream": best.map(|s| s.stream_id.clone()),
                    "best_pair": info.best_pair().map(|(v,a)| serde_json::json!({"video": v.stream_id, "video_height": v.height, "audio": a.stream_id, "audio_kbps": a.bitrate_kbps})),
                    "warnings": info.warnings, "elapsed_ms": started.elapsed().as_millis() as u64})
            }
            Err(e) => { all_ok = false;
                serde_json::json!({"site": site, "url": url, "ok": false,
                    "error": e.diagnostics_json(), "elapsed_ms": started.elapsed().as_millis() as u64}) }
        };
        results.push(entry);
    }
    println!("{}", serde_json::to_string_pretty(&serde_json::json!({
        "canary": results, "health": ctx.health.snapshot_json(),
        "rules_revision": ctx.rules.rules_revision })).unwrap_or_default());
    if all_ok { ExitCode::SUCCESS } else { ExitCode::from(1) }
}
