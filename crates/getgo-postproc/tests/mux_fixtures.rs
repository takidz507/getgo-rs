//! Mux fixtures حقيقية مولدة بـ ffmpeg مرة واحدة (اختبار فقط؛ المحرك Rust صافي).
use getgo_postproc::{mux_pair, probe_mp4, probe_webm};
const V_FRAG: &[u8] = include_bytes!("fixtures/v_frag.mp4");
const A_FRAG: &[u8] = include_bytes!("fixtures/a_frag.mp4");
const V_PLAIN: &[u8] = include_bytes!("fixtures/v_plain.mp4");
const A_PLAIN: &[u8] = include_bytes!("fixtures/a_plain.mp4");
const V_WEBM: &[u8] = include_bytes!("fixtures/v.webm");
const A_WEBM: &[u8] = include_bytes!("fixtures/a.webm");

#[test]
fn mux_fragmented_mp4_two_tracks() {
    let (out, rep) = mux_pair(V_FRAG, A_FRAG).unwrap();
    assert_eq!(rep.container, "mp4");
    assert!(rep.video_samples >= 28 && rep.audio_samples >= 80, "{rep:?}");
    assert!(rep.duration_secs > 1.8 && rep.duration_secs < 2.3, "{rep:?}");
    let (tracks, frags, handlers) = probe_mp4(&out).unwrap();
    assert_eq!(tracks, 2);
    assert!(frags >= 3);
    assert_eq!(handlers, vec!["vide".to_string(), "soun".to_string()]);
    // إعادة mux للمخرج كفيديو مع نفس الصوت ما لازمش تنهار (parser يقرا مخرجو)
    assert!(mux_pair(&out, A_FRAG).is_ok());
}
#[test]
fn mux_plain_mp4_two_tracks() {
    let (out, rep) = mux_pair(V_PLAIN, A_PLAIN).unwrap();
    assert!(rep.video_samples >= 28 && rep.audio_samples >= 80, "{rep:?}");
    let (tracks, _, handlers) = probe_mp4(&out).unwrap();
    assert_eq!(tracks, 2);
    assert_eq!(handlers, vec!["vide".to_string(), "soun".to_string()]);
}
#[test]
fn mux_webm_two_tracks() {
    let (out, rep) = mux_pair(V_WEBM, A_WEBM).unwrap();
    assert_eq!(rep.container, "webm");
    assert!(rep.video_samples >= 28 && rep.audio_samples >= 50, "{rep:?}");
    let (tracks, blocks, types) = probe_webm(&out).unwrap();
    assert_eq!(tracks, 2);
    assert_eq!(types, vec![1, 2]);
    assert_eq!(blocks, rep.video_samples + rep.audio_samples);
}
#[test]
fn mux_rejects_mixed_and_garbage() {
    assert!(mux_pair(V_FRAG, A_WEBM).is_err());
    assert!(mux_pair(b"garbage", A_FRAG).is_err());
    assert!(mux_pair(A_FRAG, V_FRAG).is_err()); // معكوسين
}
