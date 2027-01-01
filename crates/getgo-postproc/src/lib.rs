//! getgo-postproc: معالجة بعد التحميل بـ Rust صافي.
//! VTT->SRT + فحص MP4 + mux stream-copy فعلي: fragmented/عادي MP4 وWebM، بلا FFmpeg.
pub mod mux_mp4;
pub mod mux_webm;
pub use mux_mp4::{mux_mp4, probe_mp4, MuxError, MuxReport};
pub use mux_webm::{mux_webm, probe_webm};

/// دمج زوج فيديو+صوت حسب magic bytes: MP4 (ftyp) أو WebM/Matroska (EBML).
pub fn mux_pair(video: &[u8], audio: &[u8]) -> Result<(Vec<u8>, MuxReport), MuxError> {
    let is_mp4 = |b: &[u8]| b.len() >= 8 && &b[4..8] == b"ftyp";
    let is_webm = |b: &[u8]| b.len() >= 4 && b[..4] == [0x1A, 0x45, 0xDF, 0xA3];
    if is_mp4(video) && is_mp4(audio) { mux_mp4(video, audio) }
    else if is_webm(video) && is_webm(audio) { mux_webm(video, audio) }
    else { Err(MuxError(format!(
        "unsupported mux pair: video mp4={} webm={}, audio mp4={} webm={} (mixed containers need transcoding, not stream-copy)",
        is_mp4(video), is_webm(video), is_mp4(audio), is_webm(audio)))) }
}

/// تحويل WebVTT إلى SRT (أساسي: timestamps + نص، بلا styling)
pub fn vtt_to_srt(vtt: &str) -> String {
    let mut out = String::new();
    let mut idx = 0usize;
    let mut lines = vtt.lines().peekable();
    while let Some(line) = lines.next() {
        let line = line.trim();
        if line.contains("-->") {
            idx += 1;
            let ts = line.replace('.', ",");
            // نحذف إعدادات المحاذاة بعد الوقت الثاني
            let ts = ts.split_whitespace().take(3).collect::<Vec<_>>().join(" ");
            out.push_str(&format!("{idx}\n{ts}\n"));
            while let Some(next) = lines.peek() {
                if next.trim().is_empty() {
                    break;
                }
                out.push_str(lines.next().unwrap().trim());
                out.push('\n');
            }
            out.push('\n');
        }
    }
    out
}

/// فحص سريع: هل الملف يبدا بـ ftyp box تاع MP4؟
pub fn looks_like_mp4(bytes: &[u8]) -> bool {
    bytes.len() >= 12 && &bytes[4..8] == b"ftyp"
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MuxPlan {
    pub video_stream_id: String,
    pub audio_stream_id: String,
    pub output_container: &'static str,
    /// الدمج الفعلي (remux stream-copy) مطبق في mux_mp4/mux_webm
    pub implemented: bool,
}

pub fn plan_mux(video_stream_id: &str, audio_stream_id: &str) -> MuxPlan {
    MuxPlan {
        video_stream_id: video_stream_id.to_string(),
        audio_stream_id: audio_stream_id.to_string(),
        output_container: "mp4",
        implemented: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn vtt_convert() {
        let vtt = "WEBVTT\n\n00:00:01.000 --> 00:00:03.500 align:center\nHello\n\n00:00:04.000 --> 00:00:05.000\nWorld\n";
        let srt = vtt_to_srt(vtt);
        assert!(srt.contains("1\n00:00:01,000 --> 00:00:03,500\nHello"));
        assert!(srt.contains("2\n00:00:04,000 --> 00:00:05,000\nWorld"));
    }
    #[test]
    fn mp4_magic() {
        assert!(looks_like_mp4(b"\x00\x00\x00\x18ftypmp42rest"));
        assert!(!looks_like_mp4(b"not a video file"));
    }
}
