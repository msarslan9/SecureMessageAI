# İş modeli, etki ve yol haritası

## Değer önerisi

| Paydaş | Kazanç |
|---|---|
| **Kullanıcı ve aile** | Linksiz mesajlar dahil dolandırıcılık uyarısı, gerekçeli öneri, aileyi birlikte koruma. |
| **Operatör** | Müşteri bağlılığı (aile paketleri), yeni dijital servis geliri, ağ seviyesinde kampanya istihbaratı, ESG ve sürdürülebilirlik hikâyesi. |
| **Bankalar ve kurumlar** | Taklit edilen marka uyarıları, doğrulanmış numara kaydı, daha az dolandırıcılık kaybı. |
| **Toplum** | Dijital güvenlik farkındalığı, yaşlı ve çocuk koruması. |

## Gelir modeli (öneri)

1. **Freemium:** Temel mesaj kontrolü ücretsiz. Aile çemberi, çocuk ve yaşlı modu aylık aile paketiyle.
2. **Operatör paketlerine dahil etme:** Mevcut dijital güvenlik servislerine ek modül.
3. **B2B tehdit istihbaratı:** Bankalara ve markalara kendi adlarına yürütülen kampanyaların anonim raporu.

## Başarı ölçütleri

| Ölçüm | Neden önemli? |
|---|---|
| Precision ve False Positive Rate | Yanlış alarm güveni bitirir. |
| Recall | Kaçırılan dolandırıcılık maddi zarardır. |
| Detection latency | Uyarı, kullanıcı tıklamadan önce gelmelidir. |
| Explanation quality | Kullanıcı uyarının nedenini anlıyor mu? (anket) |
| Safer Decision Rate | Uyarıdan sonra link açılmadı mı, numara aranmadı mı? (`link_blocked` olayı) |
| Activation, Retention, Conversion | Davet edilen aile üyelerinin katılımı ve ücretli pakete geçiş. |
| Digital Trust & Resilience Index | Erken tespit edilen girişimler, farkındalık artışı ve ulaşılan yaş grupları üzerinden toplumsal etki. |

Ödül modelleri (GB, fidan bağışı, toplu taşıma indirimi) A/B testiyle karşılaştırılmalıdır.

## Sürdürülebilirlik

- **Green AI:** Masum mesajlar cihazda elenir, derin analiz ise GPU gerektirmeyen ve milisaniyeler süren hafif bir modelle yapılır. Gerçek tasarruf oranı pilotta ölçülmelidir. Karbon katsayıları `app/services/rewards.py` içinde açıkça "varsayım" olarak işaretlendi ve operatörün enerji verisiyle güncellenmelidir.
- **Yeşil ödüller:** Puanlar fidan bağışına çevrilebilir: "Dolandırıcıyı engelle, ailen adına fidan dik."

## Yol haritası

| Aşama | İçerik |
|---|---|
| **0 – Prototip (bu repo)** | API, açıklanabilir motor, aile çemberi, oyun, kampanya tespiti, demo arayüz, testler |
| **1 – Pilot (3 ay)** | KVKK uyumlu gönüllü veri toplama, etiketleme, BERTurk ile cihaz-içi model, Android uygulaması |
| **2 – Operatör entegrasyonu** | Operatör uygulamasında modül, ağ tarafında kampanya parmak izi, ödül programı bağlantısı |
| **3 – Ekosistem** | Banka ve kurum doğrulanmış numara kaydı, BTK ve USOM ile istihbarat paylaşımı, OCR ve sesli arama analizi |

## Riskler

- Platform kısıtları (SMS okuma izinleri) → paylaş menüsü, iOS filtre uzantısı, operatör ağ tarafı.
- Yanlış alarm → çoklu sinyal, itiraz mekanizması, insan-döngüde doğrulama.
- Regülasyon → KVKK, BTK düzenlemeleri, hukuk görüşü.
