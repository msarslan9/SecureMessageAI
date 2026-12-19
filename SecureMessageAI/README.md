# 🛡️ SecureMessageAI

**Açıklanabilir yapay zekâ ile SMS, WhatsApp ve telefon dolandırıcılığını tespit eden, operatör uygulamalarına entegre edilebilir bir güvenlik platformu.**

[![CI](https://github.com/msarslan9/SecureMessageAI/actions/workflows/ci.yml/badge.svg)](https://github.com/msarslan9/SecureMessageAI/actions)
![Python](https://img.shields.io/badge/python-3.11%2B-blue) ![FastAPI](https://img.shields.io/badge/FastAPI-REST-009688) ![License](https://img.shields.io/badge/license-MIT-green)

> *English summary:* SecureMessageAI detects Turkish-language smishing, WhatsApp scams and fraudulent calls. It combines an explainable ML text model, social-engineering intent rules, static URL analysis, crowd-sourced number reputation and cross-channel campaign fingerprinting. It is designed to plug into a mobile operator's app, with a privacy-preserving **Family Security Circle**, a fraud-awareness game, community rewards and a two-tier **Green AI** architecture that clears harmless messages on the device.

<p align="center">
  <img src="docs/screenshots/1_analyze.png" width="32%" alt="Mesaj analizi">
  <img src="docs/screenshots/2_family.png" width="32%" alt="Aile güvenlik çemberi">
  <img src="docs/screenshots/3_call.png" width="32%" alt="Arama kontrolü">
</p>

---

## Neden?

- **Linksiz dolandırıcılık dönemi başladı.** BTK, 1 Nisan 2026'dan itibaren yurt dışı kaynaklı ve link içeren SMS'lerin abonelere iletilmesini engelledi. Bunun üzerine dolandırıcılar link yerine *"bugün bu numarayı aramazsanız haciz başlatılacak"* gibi mesajlara yöneliyor. Yalnızca linke bakan çözümler bu mesajları göremez.
- **Sahte dava/icra SMS'leri patladı.** Şikayetvar verilerine göre bu türdeki şikâyetler 2023'te 75 iken 2025'in ilk dokuz ayında 8.798'e çıktı.
- **Mevcut ürünlerde boşluk var.** Operatörlerin dijital güvenlik servisleri ağırlıkla zararlı siteleri ve şifre sızıntılarını hedefliyor. Mesajın *niyetini* (korkutma, kod isteme, yakın taklidi) Türkçe olarak analiz eden, aileyi birlikte koruyan bir tüketici ürünü yok. Kurumsal tarafta Lookout gibi şirketler 2026'da bu yöne geçti (Social Engineering Protection). SecureMessageAI aynı yaklaşımı **Türkçe ve bireysel/aile kullanıcıları** için getiriyor.

## Neler yapıyor?

| Özellik | Açıklama |
|---|---|
| 🧠 **Açıklanabilir risk skoru** | 0–100 skor, seviye (GÜVENLİ / ŞÜPHELİ / YÜKSEK / KRİTİK), dolandırıcılık türü ve **her puanın gerekçesi**. |
| 🔗 **Linksiz mesaj tespiti** | Kurum adına korkutup numara aratan kalıpları (LINKLESS_PATTERN) yakalar. |
| 🌐 **URL analizi** | Marka taklidi (`ptt-hgs-odeme.com`), harf oyunu (`turkcel-hediye.com`), punycode, IP adresi, link kısaltıcı, riskli uzantılar. Ağa çıkmadan çalışır. |
| 🔤 **Türkçe normalizasyon** | `ŞİFRE`/`sifre`, `e-d3vlet`, sıfır genişlikli karakterler ve Kiril harflerle yapılan gizleme girişimlerini çözer. |
| 📞 **Arama ön kontrolü** | Telefon çalmadan önce numara itibarı: doğrulanmış kurum numaraları, güven ağırlıklı topluluk bildirimleri, yurt dışı numara kontrolü. |
| 🧩 **Kampanya tespiti** | SimHash parmak iziyle link ve tutar değişse bile aynı kampanyayı SMS, WhatsApp ve e-posta arasında eşleştirir. |
| 👨‍👩‍👧 **Aile Güvenlik Çemberi** | Yöneticiler mesaj içeriğini **görmez**, yalnızca uyarı alır. Aynı kampanya iki aile üyesine ulaşınca tüm aile uyarılır. |
| 🧒 **Çocuk modu** | Ailenin onayladığı numaralar dışındaki aramalar engellenir. |
| 👵 **Yaşlı modu** | Tuşlu telefonlar için operatörün sesli uyarı anonsu metni üretilir. |
| 🎯 **Farkındalık oyunu** | "Bu mesaja güvenir miydin?" soruları, puan ve dijital güvenlik seviyesi. |
| ⭐ **Topluluk ödülleri** | Bildirimler **doğrulandıktan sonra** puana dönüşür (3 bağımsız bildiren ya da analist onayı). Böylece sistem kötüye kullanılamaz. |
| 🌱 **Green AI + karbon karnesi** | Masum mesajlar cihazda elenir ve buluta gitmez. Aylık "güvenlik ve karbon karnesi" gösterilir. |
| 🔁 **İnsan-döngüde öğrenme** | "Yanlış alarm / doğru tespit" geri bildirimi, belirsiz kararlar için uzman kuyruğu ve analist doğrulama API'si. |

## Mimari (kısa)

```mermaid
flowchart LR
    A[SMS / WhatsApp paylaş / Arama] --> B{Edge ön-filtre<br/>cihaz üzerinde}
    B -- güvenli --> Z[✔ Buluta gitmez]
    B -- şüpheli --> C[Derin analiz]
    C --> D[ML metin modeli]
    C --> E[Niyet sinyalleri]
    C --> F[URL analizi]
    C --> G[Gönderen + numara itibarı]
    C --> H[Kampanya parmak izi]
    D & E & F & G & H --> I[Risk füzyonu + gerekçeler]
    I --> J[Kullanıcı uyarısı + öneri]
    I --> K[Aile çemberi uyarısı]
    J --> L[Bildir / geri bildirim] --> M[Topluluk istihbaratı + ödül]
```

Ayrıntılar: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · Mobil entegrasyon: [docs/INTEGRATION.md](docs/INTEGRATION.md) · KVKK ve gizlilik: [docs/PRIVACY.md](docs/PRIVACY.md) · İş modeli ve yol haritası: [docs/BUSINESS.md](docs/BUSINESS.md)

## Hızlı başlangıç

```bash
git clone https://github.com/msarslan9/SecureMessageAI.git
cd SecureMessageAI
pip install -r requirements-dev.txt
python scripts/generate_dataset.py      # sentetik eğitim verisi
uvicorn app.main:app --reload           # http://localhost:8000  (demo)  ·  /docs (API)
```

Docker ile: `docker compose up --build`

Testler ve değerlendirme:

```bash
pytest -q                     # 33 test
python scripts/evaluate.py    # reports/evaluation.json
```

### Örnek istek

```bash
curl -X POST localhost:8000/api/v1/analyze -H "Content-Type: application/json" -d '{
  "text": "Adınıza icra dosyası açılmıştır. Bugün içinde 0850 304 12 77 numarasını aramazsanız haciz başlatılacaktır.",
  "sender": "+905321112233", "channel": "sms", "user_id": "melek"}'
```

```json
{
  "risk_score": 89, "level": "KRİTİK",
  "category_label": "Linksiz 'hemen arayın' dolandırıcılığı",
  "explanations": [
    {"source": "intent", "impact": 18, "message": "Dava, icra, haciz veya yakalama gibi hukuki tehdit içeriyor; resmi süreçler SMS ile yürütülmez."},
    {"source": "intent", "impact": 12, "message": "Kurum adına korkutup sizi bir numarayı aramaya yönlendiriyor: linksiz dolandırıcılığın tipik kalıbı."}
  ],
  "advice": ["Mesajdaki numarayı aramayın. Kurumu, resmi sitesinde yazan numaradan kendiniz arayın.", "..."],
  "tier": "cloud", "latency_ms": 3.4
}
```

## API

| Metot | Uç nokta | Açıklama |
|---|---|---|
| POST | `/api/v1/analyze` | Mesaj analizi (iki katmanlı) |
| POST | `/api/v1/analyze/url` | Tek bağlantı analizi |
| POST | `/api/v1/calls/precheck` | Gelen arama ön kontrolü (çocuk ve yaşlı modu dahil) |
| GET | `/api/v1/numbers/{number}` | Numara itibarı |
| POST | `/api/v1/report` | Numara, link veya mesaj bildirimi |
| POST | `/api/v1/admin/reports/{ref}/verify` | Analist doğrulaması (insan-döngüde) |
| POST | `/api/v1/feedback` | Yanlış alarm / doğru tespit |
| GET | `/api/v1/campaigns` | Aktif kampanyalar |
| POST/GET | `/api/v1/family/...` | Aile çemberi, üyeler, uyarılar |
| GET/POST | `/api/v1/awareness/...` | Trend kartları ve farkındalık oyunu |
| GET | `/api/v1/users/{id}/card` | Aylık güvenlik ve karbon karnesi |
| POST | `/api/v1/rewards/redeem` | Puan kullanımı |
| GET | `/api/v1/metrics` | Gecikme, edge oranı, geri bildirim ve offline metrikler |

## Değerlendirme

`python scripts/evaluate.py` ile üretilir (`reports/evaluation.json`):

| Ölçüm | Sonuç | Not |
|---|---|---|
| Yalnızca ML modeli, görülmemiş şablonlar (GroupKFold) | Precision 0.83 · Recall 0.96 · ROC-AUC 0.89 · **FPR 0.34** | Tek başına ML çok fazla yanlış alarm veriyor. |
| Tam motor, elle yazılmış 46 gerçekçi mesaj | Precision 1.00 · Recall 1.00 · FPR 0.00 | ML + kurallar + URL + gönderen füzyonu. |
| Derin analiz gecikmesi | p50 ≈ 2 ms · p95 ≈ 3,5 ms | CPU, GPU gerekmez. |

**Dürüst not:** Bu sayılar sentetik veri ve küçük bir test setinden geliyor; gerçek dünya başarısı değildir. Elle yazılan set kuralları yazan ekip tarafından hazırlandı, bu yüzden iyimser olabilir. Asıl gösterdiği şey, tek bir modelin değil **sinyal füzyonunun** yanlış alarmı düşürdüğüdür. Pilotta, KVKK uyumlu ve etiketli gerçek veriyle yeniden ölçülmelidir (bkz. [BUSINESS.md](docs/BUSINESS.md)).

## Proje yapısı

```
app/
  detection/   normalizer · signals · url_analyzer · ml_model · phone · campaign · engine
  services/    store (SQLite) · family · rewards
  data/        marka alan adları · doğrulanmış numaralar · quiz · trend kartları · dataset
  static/      mobil demo arayüzü
scripts/       generate_dataset.py · evaluate.py
tests/         33 birim + API testi · challenge_set.csv
docs/          mimari · entegrasyon · gizlilik · iş modeli
```

## Yol haritası

- [ ] Gerçek ve anonimleştirilmiş veriyle (KVKK uyumlu) yeniden eğitim; BERTurk tabanlı cihaz-içi küçük model
- [ ] WhatsApp ekran görüntüsü için OCR
- [ ] Android SDK (CallScreeningService + paylaş menüsü) ve iOS Message Filter Extension
- [ ] Belirsiz mesajlar için LLM destekli ikinci görüş (yalnızca kullanıcı onayıyla)
- [ ] Bankalar ve BTK ile tehdit istihbaratı paylaşımı (STIX/TAXII)

## Kaynaklar

- BTK linkli SMS düzenlemesi (1 Nisan 2026): [NTV](https://www.ntv.com.tr/turkiye/galeri-sms-dolandiriciligina-btk-ayari-1-nisandan-itibaren-linkli-smsler-engellenecek-1717540), [Yeni Asır](https://www.yeniasir.com.tr/yasam/2026/03/26/1-nisanda-yururluge-giriyor-btkdan-kritik-hamle)
- Dava/icra SMS şikâyetleri (Şikayetvar verisi): [Para Dergi](https://www.paradergi.com.tr/life-style/2025/09/30/hapis-ve-borc-tehdidiyle-sms-yagmuru)
- HGS/PTT sahte SMS operasyonu: [NTV](https://www.ntv.com.tr/turkiye/hgs-borcunuz-teslim-alinmamis-kargonuz-var-mesajlariyla-900-milyon-liralik-vurgun,nrxEvd_440-rtdeg0VP-MQ)
- Lookout Social Engineering Protection (Eylül 2026): [Help Net Security](https://helpnetsecurity.com/2026/09/23/lookout-unveils-social-engineering-protection)
- FTC metin mesajı dolandırıcılığı verisi: [FTC](https://www.ftc.gov/news-events/news/press-releases/2025/04/new-ftc-data-show-top-text-message-scams-2024-overall-losses-text-scams-hit-470-million)

## Lisans

MIT © 2026 Melek Arslan
