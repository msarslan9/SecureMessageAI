# Mimari

## 1. İki katmanlı (edge → cloud) analiz

```mermaid
sequenceDiagram
    participant U as Kullanıcı / Telefon
    participant E as Edge ön-filtre (cihaz)
    participant API as SecureMessageAI API
    participant DB as Topluluk istihbaratı
    U->>E: Yeni mesaj / paylaşılan mesaj
    alt Link yok, numara yok, riskli kelime yok
        E-->>U: GÜVENLİ (mesaj cihazdan çıkmaz)
    else Şüpheli
        E->>API: /api/v1/analyze
        API->>DB: Kampanya, numara itibarı, alan adı kara listesi
        API-->>U: Skor + gerekçeler + öneriler
        API-->>DB: Kampanya kaydı (yalnızca maskeli şablon)
        API-->>U: Aile çemberi uyarısı (içerik olmadan)
    end
```

**Edge ön-filtre** (`RiskEngine.edge_prefilter`) mikro saniyeler içinde çalışır. Mesajda link, telefon numarası ya da riskli bir kelime kökü (şifre, kod, ödeme, icra, kargo, IBAN…) yoksa mesaj cihazda güvenli sayılır. Böylece:

- Kişisel sohbetler hiç buluta gitmez (gizlilik).
- Gereksiz sunucu çağrısı yapılmaz (maliyet ve enerji, yani **Green AI**).

## 2. Risk füzyonu

| Bileşen | Modül | Ne yakalar |
|---|---|---|
| ML metin modeli | `ml_model.py` | Kelime + karakter n-gram TF-IDF ve lojistik regresyon. Yazım hatalarına dayanıklıdır, katkı sağlayan kelimeleri gösterir. |
| Niyet sinyalleri | `signals.py` | 19 açıklanabilir kural: aciliyet, hukuki tehdit, kurum taklidi, kod/şifre isteme, "yeni numaram", uzaktan erişim (AnyDesk), linksiz geri arama… Olumsuzlama ("kimseyle **paylaşmayınız**") ayrı ele alınır. |
| URL analizi | `url_analyzer.py` | Resmi alan adı listesi, marka taklidi, harf oyunu (SequenceMatcher), punycode, IP, kısaltıcı, riskli TLD, doğrulanmış kara liste. |
| Gönderen | `engine.sender_risk` | Kayıtlı alfanumerik başlık, bireysel numaradan kurum taklidi, yurt dışı numara, 0850 toplu SMS. |
| Numara itibarı | `phone.py` | Güven ağırlıklı ve zamanla sönümlenen topluluk bildirimleri. Tek kişinin bildirimi bir numarayı "dolandırıcı" yapmaya yetmez. |
| Kampanya | `campaign.py` | Maskeli metin üzerinde 64-bit SimHash. Link, tutar veya numara değişse de aynı hikâye aynı kampanyaya bağlanır. |

Füzyon formülü:

```
metin_riski = 0.55 · ML + 0.45 · niyet           (koruyucu OTP dili varsa ×0.5, tüm linkler resmi ise ×0.6)
risk        = 1 − Π (1 − bileşen_i)              (noisy-OR: metin, URL, gönderen, numara, doğrulanmış kampanya)
```

Noisy-OR, birbirinden bağımsız kanıtların birbirini güçlendirmesini sağlar. Tek bir bileşenin yanılması kararı tek başına belirlemez. ML ile kurallar çok farklı sonuç verirse sonuç **belirsiz** olarak işaretlenir ve uzman kuyruğuna gönderilir.

## 3. Topluluk istihbaratı ve kötüye kullanıma karşı önlemler

- Bir kullanıcı aynı numara için yalnızca bir kez oy kullanabilir.
- Bildirimler önce "beklemede" durumundadır. **3 bağımsız bildiren** veya **analist onayı** gelince puana dönüşür, bildirenlerin güven skoru artar. Yanlış bildirim güven skorunu düşürür.
- Doğrulanmış resmi numaralar kalabalık bildirimlerle "riskli" yapılamaz.

## 4. Hata modları

| Olası hata | Etkisi | Önlem |
|---|---|---|
| Masum mesajın riskli işaretlenmesi | Güven kaybı | Koruyucu OTP sinyali, resmi alan adı ve kayıtlı başlık indirimi, "Yanlış alarm" geri bildirimi |
| Dolandırıcılığın kaçırılması | Maddi kayıp | Çoklu sinyal füzyonu, kampanya artırımı, "missed_scam" geri bildirimi |
| Sunucu kesintisi | Analiz yapılamaz | Edge ön-filtre ve cihaz içi model (yol haritası) çevrimdışı temel koruma sağlar |
| Yeni dolandırıcılık türü | Başarı düşer | Kampanya tespiti yeni hikâyeleri modelden bağımsız yakalar; düzenli yeniden eğitim |
| Kötü niyetli toplu bildirim | Masum numara karalanır | Güven ağırlığı, tekil oy, doğrulanmış numara koruması |

## 5. Ölçümler

`GET /api/v1/metrics`: çalışma anındaki analiz sayısı, edge oranı, p50 ve p95 gecikme, geri bildirim dağılımı ve offline değerlendirme (precision, recall, FPR, ROC-AUC).
