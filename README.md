# GetGo Rust Engine — MVP v0.1

أول نسخة تجريبية مستقلة من محرك GetGo، بقرار تقي: **صفر yt-dlp، صفر Python، Rust فقط**.
هذي نسخة تجريبية منفصلة؛ تطبيق GetGo الحالي ما تبدّلش.

## واش يخدم دروك

- **Cargo workspace** مقسم: `getgo-core` (أنواع/أخطاء)، `getgo-rules` (قواعد قابلة للتحديث)،
  `getgo-net` (HTTP + downloader)، `getgo-extractors` (المواقع)، `getgo-postproc` (ترجمة/فحص)،
  `getgo-ffi` (placeholder للربط مع التطبيق لاحقًا)، `getgo-cli` (واجهة اختبار).
- **Extractor trait + registry** مع `MediaInfo`/`MediaStream` وخطأ `RuleOutdated`
  (يعني: بنية الموقع تبدلت والقواعد لازم تتجدد).
- **`rules/rules.v1.json`** لPinterest وYouTube (hosts، عملاء InnerTube بالأولوية)،
  مع loader وتحقق، ونسخة مدمجة في الـbinary.
- **Pinterest extractor**: يتبع redirect تاع `pin.it`، يقرا JSON تاع `__PWS_DATA__`
  ويجمع `video_list` (MP4 + HLS)، وfallback على `og:video`. روابط عامة برك، بلا كوكيز حساب.
- **YouTube extractor**: InnerTube `/youtubei/v1/player` بعملاء من rules بالترتيب
  (ANDROID ثم IOS ثم TVHTML5 ثم WEB ثم ANDROID_VR)، يحلل `formats`/`adaptiveFormats`/`hlsManifestUrl`.
  قبل player يجلب `visitorData` من صفحة watch العامة (ytcfg، أو `visitor_id` cookie إذا رجع)
  بلا حساب، ويمررو `X-Goog-Visitor-Id` + `context.client.visitorData`؛
  `X-YouTube-Client-Name` رقم (WEB=1, IOS=5, TVHTML5=7, ANDROID_VR=28) مع version،
  وOrigin/Referer لWEB/TVHTML5، و`signatureTimestamp` (sts) من base.js لWEB/TVHTML5.
  الأخطاء مفرقة: `BotCheck` / `AuthRequired` / `RuleOutdated` مع
  `playabilityStatus.reason` و`errorScreen` و`visitorData` في التشخيص.
- **Downloader بـ Rust**: تحميل مباشر مع **Range/resume** (ملف `.part`، يكمل من آخر بايت،
  وإذا السيرفر تجاهل Range يبدا من الصفر)، و**HLS segments** بالترتيب مع ملف حالة للاستئناف.
- **CLI**: يطبع metadata JSON ويحمّل أفضل stream قابل للتحميل في ملف واحد،
  مع fallback لجودة أقل إذا فشل stream (حتى 3 مرشحين) و`--max-height`.
- **Anti-Block Resilience (مشروع)**: strategy runner موحد بترتيب من rules،
  timeout من rules، retry/backoff+jitter لأخطاء Network/RateLimited فقط،
  rate-limit لكل موقع، ووقف مبكر عند BotCheck (سقف استراتيجيتين).
  **StrategyHealth/Circuit Breaker**: بعد BotCheck/RateLimited تنفتح الدائرة
  cooldown (900s/300s أو Retry-After) وتُskip الاستراتيجية — مثلا ANDROID_VR —
  والحالة تتحفظ في `~/.cache/getgo-rs/strategy-health.json`
  (`GETGO_HEALTH_FILE` للمسار، `GETGO_RESET_HEALTH=1` للتجاوز في الاختبار).
  بلا CAPTCHA solving، بلا proxy rotation، بلا fingerprint spoofing، بلا حسابات وهمية.
- **Error taxonomy موحدة**: BotCheck/AuthRequired/RuleOutdated/RateLimited/Network/NotFound
  مع diagnostics JSON (`kind/site/message/retryable/retry_after`).
- **Rules loader**: ملف صريح ← cache صالح (`~/.cache/getgo-rs/rules.v1.json`) ← مدمج،
  مع تحقق schema + `min_engine_version`. OTA الموقّع Ed25519 واجهة موثقة فقط، ما تطبقش.
- **YouTube HLS**: `hlsManifestUrl` يتحلل لvariants بجوداتها (RESOLUTION/BANDWIDTH)
  لاستخراج جودات أعلى من IOS إن وجدت. `best_video`/`best_audio`/`best_pair` موجودين،
  بصح الزوج المنفصل يحتاج mux — ما هوش ملف واحد جاهز.
- **Canary**: `getgo-cli canary` يختبر Pinterest+YouTube ويطبع تقرير JSON مع health.

## واش ما يخدمش / الحدود الصريحة

- **TikTok / Facebook / Instagram**: ما زالو ما تطبقوش (مرحلة جاية فوق نفس البنية).
- **YouTube signatureCipher / n-param**: محرك JS (`rquickjs`) ما تدمجش بعد؛
  الـformats المحمية تتخطى مع warning واضح، وروابط WEB تقدر تكون مخنوقة السرعة.
- **PO token / bot-check**: إذا رجع YouTube فحص آلي نعلنوها `BotCheck` مع reason كامل؛
  ما كاين حتى تجاوز CAPTCHA/login/DRM، وما نستعملوش كوكيز شخصية ولا SAPISID.
  كاينة واجهة `auth_cookies` اختيارية في الذاكرة للمستدعي فقط؛ CLI يخليها `None` دايمًا.
- **دمج فيديو+صوت (mux)**: خطة برك في `getgo-postproc`، ما تطبقش؛
  التحميل يختار stream مدمج (Muxed/HLS) إذا وُجد.
- **Stealth/TLS fingerprint (wreq)**: مؤجل؛ العميل الحالي ureq+rustls عادي.
- **تحديث rules OTA موقّع Ed25519**: مؤجل (واجهة `RulesUpdater` موثقة)؛
  الـloader يقرا ملف صريح/cache/مدمج.
- **حد تحميل YouTube في هذي البيئة (IP/session)**: الاستخراج يعطي حتى 2160p،
  بصح googlevideo يسمح بأول ~2MB برك ثم يرجع 403 على Range الموالي
  (ANDROID وIOS كيف كيف، بـheader ولا query range). هذا حد جلسة/PO-token
  على IP بيئة الاختبار، ماشي حد استخراج؛ يتعاود من اتصال سكني/هاتف تقي
  أو بجلسة مستخدم اختيارية داخل التطبيق. ما كاين تجاوز.
- **getgo-ffi / UniFFI**: placeholder برك حتى يثبت المحرك.
- الاستخراج sync (بلا tokio) في هذي النسخة، للبساطة.

## كيفاش تختبر

```bash
export PATH="$HOME/.cargo/bin:$PATH"
cd ~/workspace/getgo-rs
cargo test
cargo build

# metadata برك
./target/debug/getgo-cli "https://www.pinterest.com/pin/<id>/" --info
./target/debug/getgo-cli "https://www.youtube.com/watch?v=jNQXAC9IVRw" --info

# تحميل
./target/debug/getgo-cli "https://pin.it/<code>" --out video.mp4
./target/debug/getgo-cli canary   # تقرير JSON
cargo test -- --ignored          # canary حي
```

## نتائج اختبار حي (2027-01-01)

- **Pinterest**: استخراج + تحميل فعلي نجح على pin عام
  (`689473024221439055`): streams MP4/HLS حتى 1080x1920، وتحميل ملف 6,270,146 بايت
  ببداية `ftyp` صحيحة. ملاحظة: بيانات الفيديو كانت في `__PWS_INITIAL_PROPS__`
  ماشي `__PWS_DATA__`، والـparser يمسح كل script JSON فيه `video_list`.
- **YouTube قبل إصلاحات Neon**: كل العملاء رجعو `LOGIN_REQUIRED`.
- **YouTube بعد إصلاحات Neon (نفس البيئة، 2027-01-01)**: `visitorData` تجلب من
  watch-ytcfg و`sts=20802001` من base.js. عميل ANDROID_VR بقى
  `BotCheck: LOGIN_REQUIRED / "Sign in to confirm you're not a bot"` (errorScreen فارغ)،
  بصح عميل **IOS نجح**: استخراج "Me at the zoo" بـ8 streams، وتحميل فعلي
  223,779 بايت (itag 395، VideoOnly 240p، بداية `ftypdash`).
  بصراحة: الجودة المتاحة من IOS في هذي البيئة محدودة (حتى 240p برك في هذا الاختبار)
  والملف بلا صوت لأن mux ما زال ما تطبقش؛ ماشي إصلاح كامل لكل العملاء/الجودات.

## نتائج Resilience (2027-01-01)

- `cargo test`: **30/30** (runner/backoff/rate-limit/circuit-breaker/rules cache/HLS variants).
- Canary حي: Pinterest ok (حتى 1920p)، YouTube ok عبر IOS (240p، best_pair فيديو 133 + صوت 140)،
  وANDROID_VR تُskip بالـcircuit breaker بعد BotCheck بدل ضربه كل مرة.
- ملاحظة صريحة: Pinterest رجع مرة بصفحة بلا video_list (variant متقطع)؛
  إعادة محاولة RuleOutdated بـbackoff في Pinterest حلتها في التشغيل الموالي.

## الخطوة الجاية المقترحة

1. تثبيت Pinterest + YouTube على روابط عامة حقيقية (canary يومي).
2. دمج `rquickjs` لفك n-param/signatureCipher.
3. TikTok ثم Facebook/Instagram كـextractors جدد فوق نفس الـtrait.
4. mux بـ Rust صافي، ثم `getgo-ffi` (UniFFI) للربط مع تطبيق GetGo.

## جودة عالية + doctor (2027-01-01)

- عميل **ANDROID** (InnerTube، روابط مباشرة بلا signatureCipher) ولى الأول في rules.
  على فيديو عام 4K (`LXb3EKWsInQ` Costa Rica): **2160p** (vp9/vp9.2/av01)،
  1440p، 1080p (avc1/vp9/av01)، 720p... + صوت mp4a/opus حتى 148kbps.
  IOS على نفس الفيديو: حتى 720p avc1. TVHTML5: muxed 360p برك usable
  (الباقي signatureCipher). WEB: playability OK بصح كل formats بـsignatureCipher
  (تحتاج rquickjs decipher لاحقًا). ANDROID_VR: BotCheck على IP البيئة،
  والـcircuit breaker يskipيه.
- **Quality-seek**: extractor ما يوقفش عند أول نجاح إذا أقل من المرغوب؛
  يجرب العملاء المواليين ويدمج streams مع dedupe. `--quality best|2160|1440|1080|720|480|360`
  و`--max-height N` في CLI (الافتراضي desired=1080).
- **`getgo-cli doctor <url>`**: جدول كل streams (itag/kind/resolution/vcodec/acodec/kbps/url-vs-HLS)
  + best_pair والحاوية المقترحة + warnings (signatureCipher بـsp/has_s/has_url).
- **Selector codec-aware**: `best_pair_at(cap)` يفضل avc1 عند تساوي الارتفاع؛
  الحاوية: avc1/av01+mp4a ← mp4، vp09+opus ← webm، غير ذلك mkv.
- **تحميل زوج منفصل**: إذا الزوج أعلى/بلا صوت في الملف الواحد، CLI يحمّل
  `<name>.<H>p.video.<ext>` + `<name>.audio.<ext>` بتسمية واضحة.
  mux stream-copy بـRust صافي ما تطبقش: streams تاع YouTube fragmented DASH
  (ftypdash+moof) ودمجها الصحيح يحتاج MP4 box remux كامل — blocker موثق،
  ماشي ادعاء. التحميل مجزأ Range بـ1MB (googlevideo يرجع 403 على Range كبير)
  وبنفس User-Agent تاع عميل الاستخراج.
- اختبار حي: doctor max=2160p؛ تحميل زوج 360p وصل 2,000,000 بايت
  (ftypdash صحيح) ثم 403 عند حد الجلسة أعلاه — الاستخراج عالي الجودة مثبت،
  إكمال تحميل ملف كبير من هذي البيئة ماشي مثبت.

## اكتمال 2027-01-01: mux + TikTok/Facebook/Instagram + Ed25519 + موقع + VPS prep

- **Mux Rust صافي stream-copy (بلا FFmpeg في runtime)** في `getgo-postproc`:
  `mux_mp4.rs` يدمج fragmented DASH MP4 (ftyp+moov+mvex+moof/mdat) وMP4 عادي
  (stts/ctts/stsz/stsc/stco/co64/stss) في fragmented MP4 بحاويتين مرقمة 1/2،
  fragments مرتبة بالـdecode time، trun data-offset معاود حسابو، sample flags/cto محفوظة.
  `mux_webm.rs` يدمج WebM (EBML/SimpleBlock/BlockGroup) مع ترقيم tracks وتحويل
  timestamp scale وكتابة Duration. حدود صريحة: المدخلات تتقرا كاملة في الذاكرة،
  track واحد لكل ملف، بلا transcoding، حاويات مختلطة تترفض، WebM بلا Cues/SeekHead
  (الـseek يقدر يكون أبطأ). CLI: `getgo-cli mux <video> <audio> <out>`؛
  تحميل الزوج يدمج تلقائيًا في `<stem>.<H>p.<container>` ويمسح المنفصلين عند النجاح.
  تحقق بـffprobe/decode (للاختبار فقط) على fixtures: frag/plain MP4 وWebM كلهم
  h264+aac / vp9+opus يتشغلو.
- **TikTok extractor عام**: `__UNIVERSAL_DATA_FOR_REHYDRATION__` ثم `SIGI_STATE`
  ثم og:video؛ bitrateInfo variants حتى 1080x1920. بلا كوكيز حساب وبلا X-Bogus؛
  كوكيز الجلسة المجهولة تاع الصفحة العامة تتنقل للـCDN كيما المتصفح (تتخفى في `--info`).
  اختبار حي: doctor حتى 1920p، تحميل فعلي 3,288,875 بايت h264 576x1024 + aac.
- **Facebook/Instagram extractors عامة**: Relay/GraphQL JSON
  (`browser_native_hd_url`/`playable_url`/`video_url`) + og:video + استراتيجية embed،
  من rules (hosts/strategies/headers). الـparsers مثبتة بـfixtures، بصح **حيًا في بيئة
  الاختبار الموقعان يرجعو جدار تسجيل دخول/أمان بلا media JSON عام** (تصنيف
  BotCheck/AuthRequired، والـcircuit breaker يوقف المحاولات بالـcooldown).
  ما كاين تجاوز؛ الحل المشروع لاحقًا جلسة مستخدم اختيارية داخل التطبيق بقرار تقي.
- **Rules OTA Ed25519 فعلي** (`ed25519-dalek`): تحقق توقيع حقيقي،
  `apply_signed_rules` (تحقق ← validation ← نسخة `.bak` ← كتابة atomic)،
  `rollback_rules`، وCLI `rules-apply <rules.json> <sig-hex> <pubkey-hex>` /
  `rules-rollback`. مثبت بمفتاح اختبار محلي فقط (توقيع خاطئ يترفض والـcache ما يتبدلش).
  لا مفتاح إنتاج ولا مصدر OTA منشور — قرار تقي لاحقًا.
- **موقع GetGo (`getgo-web`)**: server Rust صافي (std TcpListener، بلا framework)
  يدمج المحرك: إدخال رابط، فحص/doctor، اختيار جودة، مهام تحميل بـprogress وresume
  (.part)، قائمة تحميلات أخيرة، canary للمواقع الخمسة. الواجهة بنفس هوية GetGo
  الحقيقية (أزرق `#3A9AD9`، ورقي دافئ `#FDF6EC`، داكن `#1B1B1B`، بطاقات glass،
  أزرار pill، أوزان خط عادية) بـlayout موقع desktop عريض (1180px، عمودين، nav)،
  وزر **Download** بالإنجليزية. تشغيل محلي: `./deploy/run-local.sh`
  ثم `http://127.0.0.1:8787` — **محلي فقط، ماشي استضافة عامة**.
- **تجهيز VPS** في `deploy/` (Dockerfile، docker-compose على 127.0.0.1 فقط،
  systemd unit، run-local.sh، README): تحضير برك، **ما تنشرش وما تشغلش على Altare**
  بلا قرار صريح من تقي. الموقع بلا auth: ممنوع تعريضه مباشرة للإنترنت.
- **اختبار شامل أخير (2027-01-01)**: `cargo test` **42 passed + 1 ignored**،
  `cargo build` ناجح، ~4,498 سطر Rust. Canary حي: YouTube OK، Pinterest OK (1920p)،
  TikTok OK (1920p)؛ Facebook/Instagram FAIL بجدار دخول/أمان + circuit open.
  مهام ويب حية: Pinterest 720p كمل 1,526,762 بايت h264 540x960 + aac،
  TikTok كمل 3,288,875 بايت h264 576x1024 + aac.


## الموقع والاستضافة

`getgo-web` يدمج المحرك في موقع (English افتراضيًا + عربية، وضع ليلي/نهاري، responsive):

```bash
cargo run --release -p getgo-web   # http://127.0.0.1:8787
```

حدود الاستضافة العامة: rate limit لكل IP (info: 20/دقيقة، jobs: 5/10 دقائق)،
مهمتان متزامنتان كحد أقصى، quota تخزين 2GB، حذف ملفات أقدم من 24 ساعة،
و`/api/canary` مقفل افتراضيًا (`GETGO_ENABLE_CANARY=1` للتفعيل).
روابط عامة فقط، بلا كوكيز حساب وبلا تجاوز حماية/CAPTCHA/DRM.

## المحرك المحلي لليوتيوب (getgo-local-agent)

`getgo.page` يقدر يحوّل YouTube فقط لمحرك Rust محلي على جهاز المستخدم
(`127.0.0.1:47291`) باش الاستخراج والتحميل يخرجو من IP المستخدم بدل IP
السيرفر المحجوب بـBotCheck، بلا إضافة متصفح وبلا تطبيق. الاقتران تلقائي
برابط إطلاق `#pair=<nonce>` (لمرة واحدة، 60 ثانية) أو رمز 6 أرقام احتياطي،
مع فحص صارم Host/Origin. TikTok/Pinterest يبقاو على خادم الموقع.
التفاصيل والتشغيل Windows/Linux: `crates/getgo-local-agent/README.md`.

## Instagram (2027-01-01)

استراتيجيات عامة فقط: صفحة، canonical `/p/<code>/` بلا params، embed،
embed/captioned، ثم oEmbed الرسمي. الـparser يقرا `video_versions`
و`video_url`/`playback_url` و`og:video(:secure_url)`. اختبار حي على reel
`Dg2-dxbRtGR`: oEmbed أثبت أنه عام (عنوان/مؤلف/صورة) بصح ما يعطيش رابط
وسائط، والصفحة/embed رجعو shell تسجيل دخول بلا media من IP الاختبار والـVPS
معًا — حد صريح: لا تحميل Instagram بلا حساب/جلسة مستخدم اختيارية لاحقًا،
وما كاين تجاوز. رسالة الخطأ ولات تقول هذا بدل "private/unavailable".

## GenericExtractor الآمن

بعد extractors الخاصة، `generic` يخدم المواقع العامة وروابط الوسائط المباشرة:
`video/source`، `og:video`، JSON-LD `VideoObject`، وروابط
mp4/webm/m3u8 الواضحة. الحماية محروقة في المحرك: http/https على 80/443
فقط، رفض credentials وDNS غير العام عند الاتصال وكل redirect (3 كحد
أقصى)، HTML حتى 2MB، timeout استخراج 15s، وفحص كل مرشح
بـContent-Type + magic bytes وسائط فقط. تمرير zero-disk في الويب حتى
10GB مع HMAC/Turnstile/rate limit؛ job على القرص يبقى داخل quota
التخزين. YouTube مرفوض من واجهة الويب وما يرجعش عبر generic.
