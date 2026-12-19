"""Generate the synthetic Turkish training corpus.

Real SMS corpora contain personal data, so the bootstrap model is trained on
synthetic messages modelled on publicly reported Turkish scam patterns
(dava/icra, HGS/PTT, sahte kargo, "yeni numaram", yatırım, bahis, AnyDesk…)
and on legitimate traffic that *looks* similar (real OTPs that contain the
word "şifre", genuine cargo notices with official domains, family chat…).
Hard negatives like these are what keep the false-positive rate down.

Every template has an id; evaluation holds out whole templates so the score
measures generalisation to unseen wording, not memorisation.

Usage:  python scripts/generate_dataset.py  -> app/data/dataset.csv
"""
from __future__ import annotations

import csv
import random
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "app" / "data" / "dataset.csv"
rng = random.Random(42)

S = {
    "isim": ["Ayşe", "Mehmet", "Zeynep", "Ali", "Elif", "Mustafa", "Fatma", "Emre", "Melek", "Burak"],
    "banka": ["Ziraat", "Garanti BBVA", "İş Bankası", "Akbank", "Yapı Kredi", "VakıfBank", "Halkbank"],
    "kargo": ["Yurtiçi Kargo", "Aras Kargo", "MNG Kargo", "PTT Kargo", "Sürat Kargo"],
    "tutar": ["49,90 TL", "127,50 TL", "18,75 TL", "250 TL", "1.250 TL", "89 TL", "3.400 TL"],
    "saat": ["24", "12", "48", "2"],
    "kod": ["482913", "105377", "662041", "930218", "774512"],
    "takip": ["TR48291035", "7734920115", "PK20391", "YK558120"],
    "kotu_link": ["ptt-hgs-odeme.com", "edevlet-borc-sorgu.xyz", "bit.ly/3xKq9Z", "kargo-teslimat-tr.online",
                  "turkiye-gov-tr.site/odeme", "garantibbva-guvenlik.com", "http://185.22.14.9/giris",
                  "hgs-gecis-ucreti.click", "tinyurl.com/iade-tr", "akbank-onay.top/dogrula",
                  "turkcel-hediye.com", "ispark-ceza-odeme.icu", "cutt.ly/kampanya", "yurticikargo-adres.info"],
    "iyi_link": ["turkiye.gov.tr", "www.yurticikargo.com", "turkcell.com.tr/hesabim", "www.garantibbva.com.tr",
                 "araskargo.com.tr", "www.trendyol.com/siparislerim", "paycell.com.tr", "www.ptt.gov.tr"],
    "kotu_tel": ["0850 304 12 77", "0532 418 77 09", "+44 7700 900123", "0212 909 11 45", "0543 220 19 88", "+1 202 555 0147"],
    "kurum": ["e-Devlet", "Emniyet Müdürlüğü", "Cumhuriyet Başsavcılığı", "Vergi Dairesi", "SGK", "PTT", "HGS"],
    "gun": ["Pazartesi", "Salı", "Çarşamba", "Perşembe", "Cuma"],
    "yer": ["eve", "okula", "işe", "markete", "hastaneye"],
}


def fill(t: str) -> str:
    out = t
    for k, v in S.items():
        while "{" + k + "}" in out:
            out = out.replace("{" + k + "}", rng.choice(v), 1)
    return out


def noisy(t: str) -> str:
    """Augment like real traffic: casing, missing Turkish letters, light leetspeak."""
    r = rng.random()
    if r < 0.15:
        t = t.upper()
    elif r < 0.35:
        t = t.translate(str.maketrans("çğıöşüÇĞİÖŞÜ", "cgiosuCGIOSU"))
    if rng.random() < 0.08:
        t = t.replace("e", "3", 2).replace("a", "4", 1)
    return t


SCAM = {
    "legal_icra": ["Sayın vatandaşımız, adınıza açılmış icra dosyası bulunmaktadır. Dosyanız {saat} saat içinde kapanmazsa haciz işlemi başlatılacaktır. Bilgi için hemen {kotu_tel} numarasını arayınız.",
                   "{kurum}: Hakkınızda dava açılmıştır. Uzlaştırma için son gün bugündür. Mağdur olmamak için {kotu_tel} hattını arayın.",
                   "Adınıza düzenlenmiş tebligat teslim edilemedi. Yakalama kararı çıkmadan {kotu_link} adresinden dosyanızı görüntüleyin."],
    "legal_linkless": ["Değerli vatandaşımız, adınıza kayıtlı ödenmemiş borcunuz nedeniyle avukatlık bürosuna dosyanız aktarılmıştır. Detaylı bilgi için {kotu_tel} numarasından bize ulaşınız.",
                       "Hakkınızda yürütülen soruşturma kapsamında ifadeniz alınacaktır. Bugün içinde {kotu_tel} numaralı hattı aramamanız durumunda işlem başlatılacaktır."],
    "hgs": ["HGS: {tutar} geçiş ücretiniz ödenmemiştir. Ceza uygulanmaması için {saat} saat içinde {kotu_link} üzerinden ödeme yapınız.",
            "Bir geçiş ücreti ödenmedi. Plakanıza 10 kat ceza yazılmadan {kotu_link} adresinden borcunuzu kapatın.",
            "İSPARK: Otopark ücretiniz {tutar} gecikmiştir, aracınız çekilecektir. Ödeme: {kotu_link}"],
    "edevlet": ["e-Devlet: {tutar} vergi iadeniz onaylanmıştır. İadenizi almak için kart bilgilerinizi {kotu_link} adresinden giriniz.",
                "T.C. e-Devlet: Kimlik doğrulamanız gerekiyor, aksi halde hesabınız askıya alınacaktır. {kotu_link}",
                "SGK prim iadesi hakkınız oluştu. Son gün bugün! Başvuru: {kotu_link}"],
    "bank": ["{banka}: Hesabınızda şüpheli işlem tespit edildi, kartınız bloke edilmiştir. Kaldırmak için {kotu_link} adresine giriş yapın.",
             "{banka} Güvenlik: İnternet bankacılığı şifreniz sona erdi. Hemen güncelleyin: {kotu_link}",
             "Kredi kartınızdan {tutar} çekildi. İşlem size ait değilse {kotu_tel} numaralı müşteri hizmetlerini arayın.",
             "{banka} müşteri temsilcisiyim, hesabınızı korumak için telefonunuza gelen onay kodunu bana söylemeniz gerekiyor."],
    "otp_steal": ["Merhaba, yanlışlıkla numaranızı girdim, size gelen 6 haneli kodu bana iletir misiniz? Çok acil.",
                  "Turkcell hediye paketiniz tanımlanacak, telefonunuza gelen doğrulama kodunu bu numaraya gönderin.",
                  "WhatsApp hesabınızı doğrulamamız gerekiyor, size SMS ile gelen kodu buraya yazar mısınız?"],
    "kargo": ["{kargo}: Gönderiniz adres bilgisi eksik olduğu için teslim edilemedi. Adresinizi güncellemek için: {kotu_link}",
              "Paketiniz gümrükte bekliyor, {tutar} gümrük ücretini ödemeniz gerekmektedir: {kotu_link}",
              "PTT: {takip} numaralı kargonuz depoda bekliyor, {saat} saat içinde teslim alınmazsa iade edilecek. {kotu_link}"],
    "family": ["Anne telefonum bozuldu bu yeni numaram, acil para lazım {tutar} gönderebilir misin? Kimseye söyleme.",
               "Baba ben {isim}, bu numaradan yazıyorum. Kaza yaptım, hemen şu IBAN'a para atman lazım TR12 0006 4000 0011 2345 6789 01",
               "Kanka yeni numaram bu, kartım bloke oldu {tutar} havale yapsan yarın veririm"],
    "prize": ["Tebrikler! Turkcell sadakat çekilişinde 50 GB internet kazandınız. Hediyenizi almak için: {kotu_link}",
              "Tebrikler, {tutar} değerinde market hediye çeki kazandınız! Son {saat} saat: {kotu_link}",
              "Trendyol 10. yıl kampanyası: ücretsiz iPhone kazandınız, kargo ücreti {tutar} ödeyerek alın {kotu_link}"],
    "betting": ["%100 hoşgeldin bonusu + 250 freespin! Yatırım şartsız deneme bonusu için hemen üye ol {kotu_link}",
                "Canlı casino ve bahiste kayıp bonusu %30! Giriş adresimiz değişti: {kotu_link}"],
    "invest": ["Günlük %15 garantili kazanç! Kripto VIP grubumuza katılmak için WhatsApp'tan yazın {kotu_tel}",
               "Borsa sinyal grubumuzla 1 ayda 10 kat kazan. Sınırlı kontenjan: {kotu_link}",
               "Yapay zeka destekli yatırım robotu ile pasif gelir! {tutar} yatır, haftada 3 katını çek."],
    "job": ["Evden çalış, günlük 1500 TL kazan! Sadece beğeni görevleri. Detay için Telegram'dan yazın.",
            "Part time iş fırsatı: görev başına {tutar} ödeme. Başvuru için {kotu_tel} WhatsApp."],
    "remote": ["{banka} güvenlik ekibi: Hesabınızı korumak için AnyDesk uygulamasını indirip bize kodu okuyun.",
               "Telefonunuzda virüs tespit edildi! Güvenlik güncellemesini yükleyin: {kotu_link}/guncelleme.apk"],
    "authority": ["Ben Emniyet Müdürlüğünden Komiser {isim}, adınız terör soruşturmasına karıştı. Paranızı korumak için güvenli hesaba aktarmanız gerekiyor, kimseye söylemeyin.",
                  "Savcılıktan arıyoruz, banka hesabınız dolandırıcılar tarafından kullanılıyor. Birikiminizi korumak için altınlarınızı görevlimize teslim edin."],
}

LEGIT = {
    "otp": ["{banka} doğrulama kodunuz: {kod}. Bu kodu kimseyle paylaşmayınız. Bankamız çalışanları sizden şifre istemez.",
            "Turkcell şifreniz: {kod}. Kimseyle paylaşmayın.",
            "{kod} kodunu kullanarak giriş yapabilirsiniz. Kod 3 dakika geçerlidir, kimse ile paylaşmayınız.",
            "e-Devlet tek kullanımlık şifreniz {kod}. Bu şifreyi kimseye vermeyin."],
    "kargo_ok": ["{kargo}: {takip} takip numaralı gönderiniz bugün dağıtıma çıkmıştır. Takip: {iyi_link}",
                 "Siparişiniz kargoya verildi. Kargo takip no: {takip}. Detay: {iyi_link}",
                 "{kargo}: Gönderiniz teslim edilmiştir. Bizi tercih ettiğiniz için teşekkür ederiz."],
    "bank_info": ["{banka}: {tutar} tutarındaki harcamanız onaylanmıştır. Bilginize sunarız.",
                  "{banka} kredi kartı ekstreniz hazır. Son ödeme tarihi 15'inde. Detaylar mobil uygulamada.",
                  "Hesabınıza {tutar} maaş ödemesi yapılmıştır. {banka}"],
    "operator": ["Turkcell: Fatura tutarınız {tutar}. Son ödeme tarihi ayın 20'si. Detaylar için Turkcell Hesabım uygulamasını kullanabilirsiniz.",
                 "Paketinizin %80'ini kullandınız. Ek paket için {iyi_link} adresini ziyaret edebilirsiniz.",
                 "Turkcell: Yurt dışı kullanımınız başladı. İyi yolculuklar dileriz. Ret için 3313'e ITPTL yazın. MERSİS:0868000000000000"],
    "family_chat": ["Anne akşam {yer} geç geleceğim, yemeği bekletme.",
                    "{isim} {gun} günü doğum günü var, hediye alalım mı?",
                    "Baba arabayı servise bıraktım, anahtar kapıcıda.",
                    "Kanka maç kaçta başlıyor? Bizde mi izleyelim?",
                    "Toplantı yarın 10'da, sunumu ben getiriyorum.",
                    "Abla yolda trafik var 20 dk gecikirim, sen başla.",
                    "Annecim ilaçlarını içtin mi? Akşam arayacağım."],
    "appointment": ["MHRS: {gun} günü saat 14:30 Dahiliye randevunuz oluşturulmuştur. İptal için MHRS uygulamasını kullanınız.",
                    "Diş kliniği randevunuz yarın saat 11:00'dedir. Değişiklik için kliniği arayabilirsiniz.",
                    "Kuaför randevunuz {gun} 15:00. Görüşmek üzere!"],
    "gov_ok": ["e-Devlet: Başvurunuz alınmıştır. Sonucu {iyi_link} üzerinden takip edebilirsiniz.",
               "PTT: Faturanız ödenmiştir. Teşekkür ederiz.",
               "Nüfus Müdürlüğü randevunuz {gun} 09:15 olarak oluşturuldu."],
    "shop": ["Trendyol: Siparişiniz onaylandı, tahmini teslim {gun}. Siparişlerim: {iyi_link}",
             "İade talebiniz onaylandı, {tutar} kartınıza 3-5 iş günü içinde yansıyacaktır.",
             "Sepetinizde ürün kaldı! Kampanya pazar akşamına kadar. {iyi_link}"],
    "work": ["Yarınki ders iptal edildi, telafisi {gun} yapılacak.",
             "Proje teslimi cuma 23:59, GitHub linkini gruba atın.",
             "Ofiste ağ bakımı var, 18:00'den sonra VPN kullanın."],
}


def build() -> list[dict]:
    rows = []
    for label, groups, n in ((1, SCAM, 30), (0, LEGIT, 30)):
        for cat, templates in groups.items():
            for ti, t in enumerate(templates):
                for _ in range(n):
                    rows.append({"text": noisy(fill(t)), "label": label, "category": cat,
                                 "template_id": f"{cat}_{ti}"})
    rng.shuffle(rows)
    # de-duplicate exact repeats
    seen, uniq = set(), []
    for r in rows:
        if r["text"] not in seen:
            seen.add(r["text"])
            uniq.append(r)
    return uniq


if __name__ == "__main__":
    rows = build()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["text", "label", "category", "template_id"])
        w.writeheader()
        w.writerows(rows)
    print(f"{len(rows)} messages -> {OUT}  (scam={sum(r['label'] for r in rows)}, legit={sum(1 - r['label'] for r in rows)})")
