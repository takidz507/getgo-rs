//! واجهة محرك JS لفك n-param / signatureCipher تاع YouTube.
//! MVP v0.1: placeholder صريح — rquickjs ما تدمجش بعد.
//! العملاء اللي ما يحتاجوش JS (ANDROID/IOS) يخدمو بلا هذا ويعطيو حتى 2160p؛ WEB/TVHTML5 يحتاجوه لفك signatureCipher؛
//! أي format يحتاج فك توقيع يتخطى مع warning، ما نخترعوش نتيجة.

#[derive(Debug)]
pub struct JsNotImplemented;

impl std::fmt::Display for JsNotImplemented {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "JS runtime (rquickjs) not integrated in MVP v0.1")
    }
}
impl std::error::Error for JsNotImplemented {}

pub trait JsEngine {
    fn eval_nsig(&self, _player_js: &str, _n_value: &str) -> Result<String, JsNotImplemented> {
        Err(JsNotImplemented)
    }
}

pub struct NoJsEngine;
impl JsEngine for NoJsEngine {}
