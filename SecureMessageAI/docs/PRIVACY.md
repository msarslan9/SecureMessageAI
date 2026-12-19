# Gizlilik ve KVKK yaklaşımı

SecureMessageAI, kişisel verileri en az düzeyde işleyecek şekilde tasarlandı (privacy by design).

| İlke | Uygulama |
|---|---|
| **Veri minimizasyonu** | Mesaj metni veritabanına **yazılmaz**. Analiz kaydında yalnızca skor, seviye, kategori, kanal ve süre tutulur. |
| **Cihazda işleme** | Edge ön-filtre, sıradan sohbetleri buluta göndermeden telefonda temizler. |
| **Maskeleme** | Kampanya takibi için yalnızca yüksek riskli mesajların *maskeli şablonu* saklanır: link, telefon, tutar, IBAN ve sayılar yer tutucuyla değiştirilir. |
| **Aile çemberinde içerik paylaşılmaz** | Yöneticiler yalnızca "X kişisi KRİTİK riskli bir girişimle karşılaştı (tür)" bilgisini görür. Paylaşım her üyenin kendi onayına (`share_alerts`) bağlıdır. |
| **Açık rıza** | Paylaş menüsü kullanıcının kendi eylemidir. SMS filtresi ve arama kontrolü platformun onay ekranlarından geçer. |
| **Saklama süresi** | Numara bildirimleri 30 günlük yarı ömürle etkisini kaybeder. Üretimde ham kayıtlar için de süre sınırı konulmalıdır. |
| **Şeffaflık** | Her uyarı gerekçesini gösterir. Kullanıcı itiraz edebilir ("Yanlış alarm"). |

Üretime geçmeden önce yapılması gerekenler: VERBİS kaydı, aydınlatma metni, veri işleme envanteri, yurt dışı aktarım değerlendirmesi ve bir hukuk uzmanının görüşü.
