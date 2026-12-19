# Mobil ve operatör entegrasyonu

SecureMessageAI bir REST API ve bir analiz motoru olarak tasarlandı. Bir operatörün mevcut mobil uygulamasına modül olarak eklenebilir. Aşağıdaki yollar platformların **resmi** API'lerine dayanır.

## Mesajlar

| Kanal | Yöntem | Not |
|---|---|---|
| WhatsApp, Telegram, her uygulama | **Paylaş menüsü** (Android `ACTION_SEND`, iOS Share Extension) | WhatsApp uçtan uca şifrelidir. Başka bir uygulama mesajları okuyamaz, bu yüzden kullanıcı şüpheli mesajı kendisi paylaşır. En gizlilik dostu yöntem budur. |
| SMS (iOS) | **Message Filter Extension** (`ILMessageFilterExtension`) | iOS, bilinmeyen gönderenlerden gelen SMS'leri kullanıcı onayıyla filtre uzantısına verir. |
| SMS (Android) | Varsayılan SMS uygulaması olmak veya kullanıcı onaylı bildirim dinleyici | Google Play, SMS okuma iznini kısıtlar. Uygulama politikasına uygun yol seçilmelidir. |
| Ağ tarafı (operatör) | SMSC'de link ve kampanya parmak izi kontrolü | İçeriği saklamadan, yalnızca SimHash ve alan adı üzerinden toplu kampanya tespiti yapılır. BTK düzenlemeleri ve KVKK ile birlikte değerlendirilmelidir. |
| Ekran görüntüsü | OCR → `/api/v1/analyze` | Yol haritasında. |

## Aramalar

| Platform | API | Akış |
|---|---|---|
| Android | `CallScreeningService` | Telefon çalmadan önce `/api/v1/calls/precheck` sorgulanır. `warn_high` gelirse uyarı gösterilir, `block_child_mode` gelirse çağrı reddedilir. |
| iOS | Call Directory Extension | Doğrulanmış kurum numaraları ve yüksek riskli numaralar periyodik olarak senkronize edilir. |
| Tuşlu telefon | Operatör IVR | `operator_announcement` metni, çağrı bağlanmadan önce sesli anons olarak okunabilir. |

## Örnek: Android paylaş menüsünden analiz (Kotlin, taslak)

```kotlin
class ShareReceiverActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val text = intent.getStringExtra(Intent.EXTRA_TEXT) ?: return finish()
        lifecycleScope.launch {
            val body = JSONObject(mapOf("text" to text, "channel" to "whatsapp", "user_id" to userId)).toString()
            val result = api.post("/api/v1/analyze", body)   // Retrofit / Ktor istemcisi
            showRiskSheet(result)                           // skor + gerekçeler + "Bildir" butonu
        }
    }
}
```

## Operatör ekosistemi ile bağlantı noktaları

- **Kimlik:** Operatör hesabı ile oturum (OAuth2). Demoda `user_id` düz metindir.
- **Ödüller:** Puanlar operatörün mevcut sadakat ve hediye programına, cüzdan kuponlarına veya fidan bağışı gibi sosyal sorumluluk projelerine bağlanabilir.
- **Bildirimler:** Aile uyarıları push bildirimi olarak gönderilir.
- **Mevcut dijital güvenlik servisleri:** Zararlı site engelleme servisleriyle alan adı kara listesi paylaşılabilir.
