//! getgo-core: الأنواع المشتركة والأخطاء. ما يعرف والو على تفاصيل المواقع.
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaInfo {
    pub id: String,
    pub site: String,
    pub title: String,
    pub duration_secs: Option<f64>,
    pub thumbnail: Option<String>,
    pub streams: Vec<MediaStream>,
    /// تحذيرات صريحة (مثلا formats محمية بـ signatureCipher تم تخطيها)
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaStream {
    pub stream_id: String,
    pub kind: StreamKind,
    pub url: String,
    pub container: Option<String>,
    pub vcodec: Option<String>,
    pub acodec: Option<String>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub bitrate_kbps: Option<u32>,
    pub filesize: Option<u64>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StreamKind {
    Muxed,
    VideoOnly,
    AudioOnly,
    Hls,
    Dash,
}

impl MediaInfo {
    /// أفضل stream قابل للتحميل المباشر في ملف واحد (Muxed ثم Hls ثم VideoOnly)
    /// مرشحون للتحميل مرتبون مع fallback جودة: الأفضل أولًا ثم الأقل.
    /// max_height اختياري؛ إذا كلهم فوقه نرجع الأقرب من فوق بدل الفشل.
    pub fn download_candidates(&self, max_height: Option<u32>) -> Vec<&MediaStream> {
        let score = |s: &MediaStream| -> i64 {
            let kind_bonus = match s.kind {
                StreamKind::Muxed => 3_000_000,
                StreamKind::Hls => 2_000_000,
                StreamKind::VideoOnly => 1_000_000,
                _ => 0,
            };
            kind_bonus + s.height.unwrap_or(0) as i64 * 10 + s.bitrate_kbps.unwrap_or(0) as i64 / 100
        };
        let mut v: Vec<&MediaStream> = self.streams.iter()
            .filter(|s| s.kind != StreamKind::AudioOnly && s.kind != StreamKind::Dash)
            .collect();
        v.sort_by_key(|s| std::cmp::Reverse(score(s)));
        if let Some(cap) = max_height {
            let (mut under, mut over): (Vec<_>, Vec<_>) = v.into_iter()
                .partition(|s| s.height.map(|h| h <= cap).unwrap_or(true));
            // فوق السقف: الأقرب ارتفاعًا أولًا، وعند التساوي Muxed قبل Hls
            // (HLS تاع Pinterest مثلا يقدر يكون بلا صوت؛ MP4 المدمج أولى).
            over.sort_by_key(|s| (s.height.unwrap_or(0), std::cmp::Reverse(score(s))));
            if under.is_empty() { return over; }
            under.extend(over);
            return under;
        }
        v
    }
    pub fn best_video(&self) -> Option<&MediaStream> {
        self.streams.iter().filter(|s| matches!(s.kind, StreamKind::VideoOnly|StreamKind::Muxed|StreamKind::Hls))
            .max_by_key(|s| (s.height.unwrap_or(0), s.bitrate_kbps.unwrap_or(0)))
    }
    pub fn best_audio(&self) -> Option<&MediaStream> {
        self.streams.iter().filter(|s| s.kind == StreamKind::AudioOnly)
            .max_by_key(|s| s.bitrate_kbps.unwrap_or(0))
    }
    /// أفضل زوج فيديو+صوت منفصلين (يحتاج mux لاحقًا؛ ماشي ملف واحد جاهز).
    pub fn best_pair(&self) -> Option<(&MediaStream, &MediaStream)> { self.best_pair_at(None) }
    /// أفضل زوج فيديو+صوت بسقف ارتفاع اختياري (720/1080/1440/2160).
    /// يفضّل avc1 عند تساوي الارتفاع لتوافق MP4/mux لاحقًا، ثم الأعلى bitrate.
    pub fn best_pair_at(&self, max_height: Option<u32>) -> Option<(&MediaStream, &MediaStream)> {
        let v = self.streams.iter().filter(|s| s.kind == StreamKind::VideoOnly)
            .filter(|s| max_height.map(|cap| s.height.unwrap_or(0) <= cap).unwrap_or(true))
            .max_by_key(|s| (s.height.unwrap_or(0),
                s.vcodec.as_deref().map(|c| c.starts_with("avc1")).unwrap_or(false),
                s.bitrate_kbps.unwrap_or(0)))?;
        Some((v, self.best_audio()?))
    }
    /// حاوية مناسبة لزوج فيديو+صوت حسب الكودكات (خطة Neon).
    pub fn pair_container(v: &MediaStream, a: &MediaStream) -> &'static str {
        let vc = v.vcodec.as_deref().unwrap_or("");
        let ac = a.acodec.as_deref().unwrap_or_else(|| a.vcodec.as_deref().unwrap_or(""));
        if (vc.starts_with("avc1") || vc.starts_with("av01")) && ac.starts_with("mp4a") { "mp4" }
        else if vc.starts_with("vp09") || vc.starts_with("vp9") { if ac.contains("opus") { "webm" } else { "mkv" } }
        else { "mkv" }
    }
    pub fn max_height(&self) -> u32 { self.streams.iter().filter_map(|s| s.height).max().unwrap_or(0) }
    /// حذف streams مكررة (نفس id+kind) مع إبقاء أول ظهور.
    pub fn dedupe_streams(&mut self) {
        let mut seen = std::collections::HashSet::new();
        self.streams.retain(|s| seen.insert((s.stream_id.clone(), format!("{:?}", s.kind))));
    }
    pub fn best_downloadable(&self) -> Option<&MediaStream> {
        let score = |s: &MediaStream| -> i64 {
            let kind_bonus = match s.kind {
                StreamKind::Muxed => 3_000_000,
                StreamKind::Hls => 2_000_000,
                StreamKind::VideoOnly => 1_000_000,
                _ => 0,
            };
            kind_bonus + s.height.unwrap_or(0) as i64 * 10 + s.bitrate_kbps.unwrap_or(0) as i64 / 100
        };
        self.streams
            .iter()
            .filter(|s| s.kind != StreamKind::AudioOnly && s.kind != StreamKind::Dash)
            .max_by_key(|s| score(s))
    }
}

/// نتيجة PreviewOnly مخصصة: المنشور عام ومؤكد (oEmbed) بصح الموقع ما يعطيش
/// رابط وسائط بلا حساب/جلسة. ماشي خطأ قابل للإعادة: الواجهة تعرض بطاقة
/// معاينة (عنوان/مؤلف/صورة) وزر فتح في الموقع الأصلي، بلا retries.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreviewInfo {
    pub id: String,
    pub site: String,
    pub title: String,
    pub author: Option<String>,
    pub thumbnail: Option<String>,
    /// رابط المنشور الأصلي لزر "Open on <site>".
    pub page_url: String,
    pub reason: String,
}

#[derive(Debug)]
pub enum ExtractError {
    /// معاينة فقط: عام ومؤكد، بلا ملف قابل للتحميل بلا حساب. نهائي، بلا إعادة.
    PreviewOnly(PreviewInfo),
    UnsupportedUrl(String),
    Network(String),
    /// القواعد ما عادتش تطابق بنية الموقع -> المحرك يقدر يجدد rules ويعاود
    RuleOutdated { site: &'static str, detail: String },
    /// الموقع يطلب حسابًا/تسجيل دخول فعليًا (detail فيه reason كامل من الموقع).
    AuthRequired { site: &'static str, detail: String },
    /// فحص آلي/bot-check على الاتصال الحالي؛ ماشي مشكلة rules بالضرورة.
    BotCheck { site: &'static str, detail: String },
    /// HTTP 429 / طلبات كثيرة؛ retry_after_secs من Retry-After إن وُجد.
    RateLimited { site: &'static str, detail: String, retry_after_secs: Option<u64> },
    NotFound(String),
    Parse(String),
}

impl fmt::Display for ExtractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExtractError::PreviewOnly(p) => write!(f, "preview only for {}: {}", p.site, p.reason),
            ExtractError::UnsupportedUrl(u) => write!(f, "unsupported URL: {u}"),
            ExtractError::Network(e) => write!(f, "network error: {e}"),
            ExtractError::RuleOutdated { site, detail } => {
                write!(f, "rules outdated for {site}: {detail}")
            }
            ExtractError::AuthRequired { site, detail } => {
                write!(f, "auth required for {site}: {detail}")
            }
            ExtractError::BotCheck { site, detail } => {
                write!(f, "bot check for {site}: {detail}")
            }
            ExtractError::RateLimited { site, detail, retry_after_secs } => {
                write!(f, "rate limited for {site}: {detail} (retry_after={retry_after_secs:?})")
            }
            ExtractError::NotFound(m) => write!(f, "media not found or private: {m}"),
            ExtractError::Parse(m) => write!(f, "parse error: {m}"),
        }
    }
}
impl std::error::Error for ExtractError {}

/// تصنيف موحد قابل للاستعمال في canary/تقارير JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorKind { PreviewOnly, BotCheck, AuthRequired, RuleOutdated, RateLimited, Network, NotFound, UnsupportedUrl, Parse }

impl ExtractError {
    pub fn kind(&self) -> ErrorKind {
        match self {
            ExtractError::PreviewOnly(_) => ErrorKind::PreviewOnly,
            ExtractError::BotCheck{..} => ErrorKind::BotCheck,
            ExtractError::AuthRequired{..} => ErrorKind::AuthRequired,
            ExtractError::RuleOutdated{..} => ErrorKind::RuleOutdated,
            ExtractError::RateLimited{..} => ErrorKind::RateLimited,
            ExtractError::Network(_) => ErrorKind::Network,
            ExtractError::NotFound(_) => ErrorKind::NotFound,
            ExtractError::UnsupportedUrl(_) => ErrorKind::UnsupportedUrl,
            ExtractError::Parse(_) => ErrorKind::Parse,
        }
    }
    pub fn site(&self) -> Option<&'static str> {
        match self {
            ExtractError::BotCheck{site,..}|ExtractError::AuthRequired{site,..}
            |ExtractError::RuleOutdated{site,..}|ExtractError::RateLimited{site,..} => Some(site),
            ExtractError::PreviewOnly(p) => match p.site.as_str() {
                "instagram" => Some("instagram"),
                "facebook" => Some("facebook"),
                "tiktok" => Some("tiktok"),
                "pinterest" => Some("pinterest"),
                _ => None,
            },
            _ => None,
        }
    }
    pub fn preview(&self) -> Option<&PreviewInfo> {
        match self { ExtractError::PreviewOnly(p) => Some(p), _ => None }
    }
    /// هل إعادة نفس الاستراتيجية بعد انتظار عندها معنى؟ BotCheck/Auth/NotFound/Rule لا.
    pub fn retryable_same_strategy(&self) -> bool {
        matches!(self, ExtractError::Network(_) | ExtractError::RateLimited{..})
    }
    pub fn retry_after_secs(&self) -> Option<u64> {
        match self { ExtractError::RateLimited{retry_after_secs,..} => *retry_after_secs, _ => None }
    }
    pub fn diagnostics_json(&self) -> serde_json::Value {
        serde_json::json!({"kind": format!("{:?}", self.kind()), "site": self.site(),
            "message": self.to_string(), "retryable_same_strategy": self.retryable_same_strategy(),
            "retry_after_secs": self.retry_after_secs(),
            "preview": self.preview().map(|p| serde_json::to_value(p).unwrap_or_default())})
    }
}

#[derive(Debug, Clone)]
pub enum DownloadEvent {
    Started { total: Option<u64>, resumed_from: u64 },
    Progress { downloaded: u64, total: Option<u64> },
    Done { bytes: u64 },
}

/// تنظيف اسم ملف من عنوان الفيديو مع الحفاظ على العربية والإيموجي.
/// نحذف فواصل المسار والتحكم وBidi overrides، ونحد الطول بالبايتات.
pub fn sanitize_filename(title: &str, fallback: &str) -> String {
    let cleaned: String = title.chars().map(|c| {
        if "/\\:*?\"<>|".contains(c) || c.is_control()
            || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}') {
            '_'
        } else { c }
    }).collect();
    let trimmed = cleaned.trim().trim_matches(|c| c == '.' || c == ' ');
    let mut out = String::new();
    for c in trimmed.chars() {
        if out.len() + c.len_utf8() > 180 { break; }
        out.push(c);
    }
    let out = out.trim().trim_matches(|c| c == '.' || c == ' ').to_string();
    if out.is_empty() { fallback.to_string() } else { out }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preview_only_is_terminal() {
        let e = ExtractError::PreviewOnly(PreviewInfo {
            id: "ABC".into(), site: "instagram".into(), title: "t".into(),
            author: Some("someone".into()), thumbnail: None,
            page_url: "https://www.instagram.com/reel/ABC/".into(),
            reason: "public post, no media URL without an account".into(),
        });
        assert_eq!(e.kind(), ErrorKind::PreviewOnly);
        assert_eq!(e.site(), Some("instagram"));
        assert!(!e.retryable_same_strategy());
        assert!(e.preview().is_some());
        assert!(e.to_string().starts_with("preview only for instagram:"));
    }
    #[test]
    fn sanitize_works() {
        assert_eq!(sanitize_filename("a/b:c", "x"), "a_b_c");
        assert_eq!(sanitize_filename("  ", "fallback"), "fallback");
        assert_eq!(sanitize_filename("فيديو رائع 😀", "x"), "فيديو رائع 😀");
        assert_eq!(sanitize_filename("a\u{202e}b", "x"), "a_b");
        assert!(sanitize_filename(&"ع".repeat(200), "x").len() <= 180);
    }
    #[test]
    fn best_prefers_muxed() {
        let mk = |kind, h| MediaStream {
            stream_id: "s".into(), kind, url: "u".into(), container: None,
            vcodec: None, acodec: None, width: None, height: Some(h),
            bitrate_kbps: None, filesize: None, headers: HashMap::new(),
        };
        let info = MediaInfo {
            id: "1".into(), site: "t".into(), title: "t".into(),
            duration_secs: None, thumbnail: None,
            streams: vec![mk(StreamKind::VideoOnly, 2160), mk(StreamKind::Muxed, 720)],
            warnings: vec![],
        };
        assert_eq!(info.best_downloadable().unwrap().kind, StreamKind::Muxed);
    }
    #[test]
    fn pair_container_codec_aware() {
        let mk = |vc:&str,ac:&str| MediaStream { stream_id:"s".into(), kind:StreamKind::VideoOnly, url:"u".into(),
            container:None,vcodec:Some(vc.into()),acodec:Some(ac.into()),width:None,height:Some(1080),bitrate_kbps:None,filesize:None,headers:HashMap::new() };
        assert_eq!(MediaInfo::pair_container(&mk("avc1.640028",""), &mk("","mp4a.40.2")), "mp4");
        assert_eq!(MediaInfo::pair_container(&mk("av01.0.09M",""), &mk("","mp4a.40.2")), "mp4");
        assert_eq!(MediaInfo::pair_container(&mk("vp09.00.40.08",""), &mk("","opus")), "webm");
        assert_eq!(MediaInfo::pair_container(&mk("vp09.00.40.08",""), &mk("","mp4a.40.2")), "mkv");
    }
    #[test]
    fn candidates_quality_fallback() {
        let mk = |id:&str,h| MediaStream { stream_id:id.into(), kind:StreamKind::Muxed, url:"u".into(),
            container:None,vcodec:None,acodec:None,width:None,height:Some(h),bitrate_kbps:None,filesize:None,headers:HashMap::new() };
        let info = MediaInfo { id:"1".into(),site:"t".into(),title:"t".into(),duration_secs:None,thumbnail:None,
            streams:vec![mk("240",240),mk("1080",1080),mk("720",720)],warnings:vec![] };
        let ids:Vec<_>=info.download_candidates(Some(720)).iter().map(|s|s.stream_id.as_str()).collect();
        assert_eq!(ids, vec!["720","240","1080"]);
        assert!(matches!(ExtractError::RateLimited{site:"x",detail:"429".into(),retry_after_secs:Some(5)}.kind(), ErrorKind::RateLimited));
        assert!(!ExtractError::BotCheck{site:"x",detail:"b".into()}.retryable_same_strategy());
    }
}
