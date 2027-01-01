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
