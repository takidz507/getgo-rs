//! getgo-ffi: placeholder خفيف في MVP v0.1.
//! الربط الحقيقي مع تطبيق GetGo (UniFFI لـ Kotlin/Android أو C-ABI)
//! مؤجل حتى يثبت المحرك في CLI. هنا غير version + حدود موثقة.

pub const ENGINE_NAME: &str = "getgo-rs";
pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn engine_version() -> &'static str {
    ENGINE_VERSION
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_present() {
        assert!(!super::engine_version().is_empty());
    }
}
