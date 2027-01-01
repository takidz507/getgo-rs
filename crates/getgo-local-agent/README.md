# getgo-local-agent — محرك GetGo المحلي (YouTube فقط)

يحل مشكلة BotCheck تاع YouTube على IP السيرفر بلا إضافة متصفح وبلا تطبيق:
`https://getgo.page` يتصل مباشرة بهذا المحرك على `http://127.0.0.1:47291`،
والاستخراج والتحميل والدمج يخدمو بمحرك Rust الحقيقي من **IP جهاز المستخدم**.
TikTok/Pinterest/Facebook/Instagram يبقاو على خادم الموقع؛ المحرك المحلي
يرفض أي رابط ماشي YouTube.

صفر yt-dlp، صفر Python، بلا PO token، بلا كوكيز حساب، بلا تجاوز حماية/CAPTCHA/DRM.
روابط عامة فقط.

## التشغيل

### Windows
1. حمّل `getgo-local-agent.exe` من GitHub Releases (أو ابنِه: `cargo build --release -p getgo-local-agent`).
2. شغّلو (نافذة تبقى مفتوحة). للاقتران التلقائي وفتح المتصفح وحدو:
   `getgo-local-agent.exe --open`
3. إذا ما فتحش المتصفح، انسخ رابط **Auto-pair link** من النافذة وافتحو.
   الرابط من الشكل `https://getgo.page/#pair=<nonce>`، صالح **60 ثانية ولمرة واحدة**؛
   الصفحة تمسح الـhash فورًا وتبدّل nonce بتوكن مع `127.0.0.1` وتحفظو.
   انتهت الصلاحية؟ اضغط **Enter** في نافذة المحرك لرابط جديد.
4. الصق رابط YouTube في getgo.page وحمّل عادي. الملفات تتسجل في `Downloads\GetGo`.

### Linux
```bash
cargo build --release -p getgo-local-agent
./target/release/getgo-local-agent --open   # أو بلا --open وانسخ رابط الاقتران
```
الملفات في `~/Downloads/GetGo` (بدّل بـ `GETGO_DOWNLOADS=/path`).

الاقتران الاحتياطي: إذا فتحت getgo.page بلا رابط إطلاق وحاولت YouTube،
المحرك يطبع رمز **6 أرقام** تدخلو في الصفحة مرة واحدة.

## الأمان
- يربط `127.0.0.1:47291` فقط، ماشي الشبكة.
- فحص صارم `Host: 127.0.0.1:47291` ضد DNS rebinding (أي Host آخر = 403).
- CORS/PNA مقيد بـ `Origin: https://getgo.page` وحدها؛ أي موقع آخر يترفض.
- ما كاين حتى `/auto-token` مفتوح: التوكن يتعطى غير مقابل nonce إطلاق
  (256-bit، لمرة واحدة، 60 ثانية، 5 محاولات) أو رمز 6 أرقام (120 ثانية، 5 محاولات).
- التوكنات تتحفظ في `~/.getgo/paired_tokens.json` (0600 على Unix)؛
  احذف الملف لإلغاء كل الاقترانات.
- مهمتان متزامنتان كحد أقصى، YouTube فقط.

## API (للمطورين)
- `GET /health` → `{status, version, paired, youtube_only}`
- `POST /pair/launch {nonce}` → `{token}` (اقتران تلقائي)
- `POST /pair/request` → `{request_id}` ثم `POST /pair/confirm {request_id, code}` → `{token}`
- `POST /inspect {url, quality}` + `X-GetGo-Token` → metadata + `session_id` + `formats`
- `POST /download {session_id, pair_id}` أو `POST /api/jobs {url, quality}` → job
- `GET /events/<job_id>` (SSE progress) · `GET /api/jobs` · `GET /api/jobs/<id>/file`
