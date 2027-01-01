# GetGo — تشغيل محلي وتجهيز VPS

> هذي ملفات تجهيز فقط. ما تنشر حتى شيء وحدك، وما تشغّلش على Altare ولا أي VPS
> إلا بقرار صريح من تقي. الموقع يخدم روابط عامة فقط، بلا كوكيز حساب وبلا تجاوز حماية.

## تجربة محلية (عند تقي ولا عندنا)

```bash
cd ~/workspace/getgo-rs
./deploy/run-local.sh
# افتح http://127.0.0.1:8787
```

ولا بلا سكربت:

```bash
export PATH="$HOME/.cargo/bin:$PATH"
cargo run --release -p getgo-web
```

المتغيرات: `HOST` (افتراضي 127.0.0.1)، `PORT` (8787)،
`GETGO_DOWNLOADS` (مجلد الملفات)، `GETGO_RULES_CACHE` (cache القواعد).

## VPS بـ Docker (بعد قرار النشر)

```bash
cd getgo-rs/deploy
docker compose up -d --build
curl http://127.0.0.1:8787/api/health
```

الـcompose يربط `127.0.0.1:8787` برك. للنشر العام لازم reverse proxy
(Caddy/Nginx) بـ HTTPS قدامو، وحدود حجم/معدل، ومراقبة مساحة `downloads`
(الملفات تبقى على القرص حتى تحذفها).

## VPS بـ systemd (بلا Docker)

```bash
cargo build --release -p getgo-web -p getgo-cli
sudo useradd --system --home /opt/getgo-rs getgo || true
sudo mkdir -p /opt/getgo-rs/downloads /opt/getgo-rs/cache
sudo chown -R getgo:getgo /opt/getgo-rs
sudo cp deploy/getgo-web.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now getgo-web
curl http://127.0.0.1:8787/api/health
```

## ملاحظات صريحة

- ما كاين حتى حسابات مستخدمين ولا مصادقة في هذي النسخة؛ ما تعرّضهاش للإنترنت
  مباشرة بلا reverse proxy وحدود.
- تحميلات YouTube الكبيرة من IP سيرفر تقدر تطيح في bot-check/403 عند حد الجلسة؛
  المحرك يعلنها بصراحة وما يتجاوزش الحماية. اتصال سكني/هاتف أثبت أكثر.
- قواعد OTA الموقّعة Ed25519 جاهزة في المحرك (`rules-apply`)، بصح مصدر النشر
  والمفتاح العام للإنتاج ما زالو ما تقرروش.


## حماية IP والكاش (getgo-web)

- تطبيع روابط (TikTok/Pinterest/Facebook/Instagram) + كاش moka في الرام:
  TikTok ‏25 دقيقة، Pinterest ‏3 ساعات، Facebook/Instagram ساعة.
- Singleflight: طلبات متزامنة لنفس الفيديو تتشارك استخراجًا واحدًا.
- سقف عالمي بدايتا استخراج/ثانية + RateLimiter مشترك لكل موقع،
  وحد زائر: info ‏10/دقيقة، jobs ‏5/10 دقائق (IP الزائر من
  `CF-Connecting-IP` فقط كي يكون peer محليًا خلف Cloudflare Tunnel).
- تنظيف تلقائي كل دقيقة: مؤقتات أقدم من 10 دقائق ونتائج أقدم من 24 ساعة،
  مع حماية ملفات المهام النشطة. الكاش ما يتمسحش مع كل طلب.
- `GET /api/status`: uptime، مهام، اتصالات، كاش، وحالة Turnstile بلا أسرار.
- عزل أعطال: panic في طلب/مهمة/استخراج يرجع خطأ نظيف وما يطيحش الخدمة،
  سقف 128 اتصالًا متزامنًا، ومهلات قراءة/كتابة.

### Turnstile invisible

الواجهة مدمجة بـsite key العام. التحقق على السيرفر يتفعل فقط كي يتحط
`GETGO_TURNSTILE_SECRET` في بيئة السيرفر (ملف env بصلاحيات 600).
بلا secret يبقى verify معطلًا بوضوح في `/api/status` والموقع يخدم عادي؛
الsecret ما يتحطش في Git ولا يتعرض في الواجهة ولا في API.

### فصل الواجهة لاحقًا (يحتاج قرار تقي + DNS)

التصميم المقترح: الواجهة الثابتة على Cloudflare Pages (`getgo.page`)،
والAPI على `api.getgo.page` عبر Cloudflare Tunnel للـVPS، مع CORS مقيد
بـ`https://getgo.page`. ما تطبقش تغيير DNS ولا فصل فعلي بلا موافقة تقي؛
الحالي يبقى واجهة+API من نفس الخدمة خلف Tunnel.

### تنبيهات Telegram

ما كاين حتى إرسال Telegram في الكود الحالي. تفعيلها يحتاج قرار تقي
وbot/chat مخصصين، وتتحدد عتبات التنبيه من `/api/status` أولًا.


### WASM وCloudflare Workers (تقييم، بلا نشر)

- **دمج WASM على جهاز المستخدم ممكن تقنيًا**: `getgo-postproc` يخدم على
  bytes في الذاكرة بلا شبكة/قرص، فهو أقرب جزء للتجميع WASM. بصح التحميل
  نفسه من CDN الموقع يصطدم غالبًا بـCORS/Range، والملفات الكبيرة تضغط
  ذاكرة المتصفح؛ لذلك ما يلغي لا السيرفر ولا التحميل الحالي.
- **الاستخراج الشبكي يحتاج طرفًا خارج صفحة الويب** بسبب CORS وهيدرز
  محمية؛ صفحة عارية ما تقدرش تقرا ردود TikTok/Pinterest مباشرة.
- **Cloudflare Workers بديل محتمل للاستخراج الخفيف فقط**: fetch من
  datacenter IP، حدود CPU/subrequests ومدة، وما يناسبش تحميل/دمج طويل.
  خطر BotCheck/حظر TikTok يبقى، بل IP مركز البيانات قد يكون أسوأ من VPS.
- القرار الحالي: **ما نلغوش VPS وما ننشروش Workers بلا قرار تقي**.
  أي تجربة لاحقة تكون استخراجًا تجريبيًا محدودًا مع قياس نجاح TikTok
  قبل أي اعتماد.

### SSRF والبورتات وأسماء الملفات

- extractors الخاصة أولًا: TikTok/Pinterest/Facebook/Instagram عبر HTTPS
  وبورت 443. بعدها GenericExtractor للمواقع العامة عبر http/https على
  البورت القياسي فقط (80/443)، بلا credentials. YouTube مرفوض من API الويب
  وما يرجعش عبر generic.
- Generic يقرأ `video/source` و`og:video` وJSON-LD `VideoObject` وروابط
  mp4/webm/m3u8 الواضحة. HTML حتى 2MB، timeout الاستخراج 15s، و3 redirects
  كحد أقصى. كل مرشح يُفحص بـRange صغير وContent-Type + magic bytes وسائط
  فقط قبل قبوله؛ octet-stream أو HTML أو ملف تنفيذي/أرشيف يترفض.
- كل redirect يُتحقق منه قبل طلبه، وresolver مخصص يرفض أي DNS يرجع
  IP محلي/خاص/link-local/CGNAT/reserved؛ العناوين المتحقق منها هي نفسها
  عناوين الاتصال.
- على VPS الاستماع `127.0.0.1:8787` فقط عبر Cloudflare Tunnel؛
  ما تعرضش 8787 مباشرة للإنترنت.
- أسماء الملفات تحافظ على العربية والإيموجي مع حذف التحكم/Bidi،
  والتنزيل يرسل `Content-Disposition` بـUTF-8 (`filename*`) وfallback ASCII.

### Zero-Disk Streaming pass-through

- `POST /api/stream-token`: تحقق URL + Turnstile عند تفعيله + استخراج
  مكاشي، ثم token HMAC-SHA256 صالح 10 دقائق. بيانات stream والheaders
  تبقى على السيرفر، ماشي داخل token.
- `GET /api/stream?token=...`: تمرير بايتات CDN للزائر مباشرة بلا قرص،
  Range مدعوم، سقف تمرير 10GB (`GETGO_STREAM_MAX_BYTES` يقدر ينقصو برك)،
  وستريمان متزامنان كحد أقصى. generic يعاود فحص Content-Type + magic
  قبل إرسال أول بايت. job على القرص يبقى داخل quota التخزين الحالية.
- ملف مباشر واحد فقط؛ HLS أو فيديو+صوت منفصلين يرجعو job+mux.
- **حد bandwidth صريح**: الـVPS يدفع تحميلًا من CDN ورفعًا للزائر معًا؛
  Zero-Disk يوفر قرصًا وانتظار mux، ما يوفرش bandwidth.
- سر HMAC من `GETGO_STREAM_SECRET` ‏(32+ حرف) أو ephemeral عند غيابه؛
  التوكنات تبطل عند إعادة تشغيل الخدمة في الحالة الثانية.

### Instagram PreviewOnly

- إذا أكد oEmbed الرسمي أن منشور Instagram عام بصح ما عطاش رابط وسائط،
  النتيجة `PreviewOnly` مخصصة: بطاقة معاينة (عنوان/مؤلف/صورة oEmbed) وزر
  **Open on Instagram**، بلا retries وبلا job تحميل.
- البطاقة تتكاشى 20 دقيقة في الرام بمفتاح المنشور بلا quality، فالطلبات
  المتكررة لنفس المنشور ما تضربش Instagram من جديد.
- بلا حسابات، بلا cookies، بلا تجاوز login-wall.
