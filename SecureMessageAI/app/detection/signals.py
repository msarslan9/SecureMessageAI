"""Explainable social-engineering intent signals for Turkish messages.

Each signal is a small, human-readable rule with a weight and a Turkish
explanation. Signals catch *intent* (fear, urgency, credential requests,
call-back lures) so the engine still works when a message has no link —
which matters since BTK started blocking link-carrying SMS from abroad in
April 2026 and scams are moving to "just call this number" messages.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, field

from .normalizer import AMOUNT_RE, IBAN_RE, canonical, extract_phones, extract_urls


@dataclass(frozen=True)
class Signal:
    code: str
    weight: float  # negative = reassuring (legitimate) evidence
    explanation: str
    patterns: tuple[str, ...]
    category: str | None = None  # scam type this signal points at


@dataclass
class SignalHit:
    code: str
    weight: float
    explanation: str
    evidence: str
    category: str | None = None


@dataclass
class SignalReport:
    hits: list[SignalHit] = field(default_factory=list)
    score: float = 0.0  # 0..1
    categories: dict[str, float] = field(default_factory=dict)

    def has(self, code: str) -> bool:
        return any(h.code == code for h in self.hits)


SIGNALS: tuple[Signal, ...] = (
    Signal("URGENCY", 0.55, "Sizi acele ettirmeye çalışıyor; dolandırıcılar düşünme süresi bırakmak istemez.",
           (r"\bhemen\b", r"\bacil\b", r"son gun", r"son \d+ saat", r"\d+ saat icinde", r"derhal",
            r"aksi (halde|takdirde)", r"son uyari", r"bugun icinde", r"magdur olmamak", r"gecikme(den)?",
            r"suresi dol(uyor|du)", r"iptal edilecek", r"kapatilacak")),
    Signal("LEGAL_THREAT", 0.9, "Dava, icra, haciz veya yakalama gibi hukuki tehdit içeriyor; resmi süreçler SMS ile yürütülmez.",
           (r"\bicra\b", r"\bdava\b", r"dava dosya", r"haciz", r"yakalama karari", r"savcilik", r"uzlastirma",
            r"tebligat", r"mahkeme", r"hapis", r"gozalti", r"sorusturma", r"suc duyurusu", r"adli"),
           "legal_threat"),
    Signal("GOV_IMPERSONATION", 0.6, "Bir kamu kurumu adına konuşuyor; e-Devlet, PTT, GİB gibi kurumlar SMS ile ödeme istemez.",
           (r"edevlet", r"turkiye\.gov", r"\bgib\b", r"vergi dairesi", r"\bsgk\b", r"emniyet", r"\bpolis\b",
            r"jandarma", r"\bbtk\b", r"\bbddk\b", r"\bmasak\b", r"\bptt\b", r"\bhgs\b", r"\bogs\b", r"ispark",
            r"trafik ceza", r"gumruk"),
           "gov_impersonation"),
    Signal("BANK_IMPERSONATION", 0.5, "Banka hesabınız veya kartınızla ilgili sorun bildiriyor.",
           (r"hesabiniz", r"kartiniz", r"\bbloke\b", r"askiya alin", r"kredi karti", r"musteri numara",
            r"internet bankacilig", r"mobil bankacilig", r"limitiniz", r"supheli islem"),
           "bank_impersonation"),
    Signal("CREDENTIAL_REQUEST", 1.2, "Şifre, doğrulama kodu veya kart bilgisi istiyor. Hiçbir kurum bu bilgileri mesajla istemez.",
           (r"(sifre|parola|kod|cvv|cvc|kart numara|kart bilgi)\w*\W+(\w+\W+){0,4}(gonder|ilet|paylas|yaz|bildir|soyle|girin|giriniz|oku)(?!m[ae]y)",
            r"(gonder|ilet|paylas|bildir|soyle|oku)(?!m[ae]y)\w*\W+(\w+\W+){0,3}(sifre|kod|cvv|kart bilgi)",
            r"gelen (\d+ haneli )?(dogrulama |onay )?kod\w*\W+(\w+\W+){0,3}(bana|bize|buraya|bu numaraya)",
            r"(bilgilerinizi|kart bilgilerinizi) (guncelle|dogrula|giriniz|girin)"),
           "credential_theft"),
    Signal("PAYMENT_REQUEST", 0.6, "Para, ödeme veya borç talep ediyor.",
           (r"odeme(nizi|yi)? (yap|tamamla)", r"\bborc", r"ucret(i)? odenme", r"odenmemis", r"tahsil", r"havale",
            r"\beft\b", r"yatir(in|iniz|man)", r"gecis ucreti", r"ceza(nizi|si) ode", r"\bteminat\b")),
    Signal("IBAN_PRESENT", 0.8, "Mesajda IBAN var; tanımadığınız birine para göndermeniz isteniyor olabilir.", (), "payment_fraud"),
    Signal("PRIZE_LURE", 0.7, "Ödül, hediye ya da çekiliş vaadiyle cezbetmeye çalışıyor.",
           (r"kazandiniz", r"kazandin", r"\btebrikler\b", r"hediyeniz", r"hediye (puan|ceki|paket)", r"\bodul", r"cekilis", r"bedava", r"ucretsiz \d+ ?gb",
            r"\bbonus\b", r"freespin", r"free spin", r"hosgeldin bonusu", r"deneme bonusu", r"iade hakk"),
           "prize_scam"),
    Signal("BETTING", 0.9, "Yasa dışı bahis/kumar reklamı izlenimi veriyor.",
           (r"\bbahis\b", r"\bcasino\b", r"\bslot\b", r"freespin", r"deneme bonusu", r"yatirim sart(i|siz)",
            r"kayip bonusu", r"canli casino"),
           "illegal_betting"),
    Signal("DELIVERY", 0.4, "Kargo/teslimat bahanesi kullanıyor; sahte kargo mesajları en yaygın yöntemlerden biri.",
           (r"kargo", r"teslim (edilemedi|alinamadi|edilmedi)", r"teslimat", r"adres(iniz)? (eksik|hatali|guncel)",
            r"gonderiniz", r"paketiniz", r"dagitim")),
    Signal("FAMILY_EMERGENCY", 1.0, "'Yeni numaram, acil para lazım' kalıbı; yakınınızı taklit eden dolandırıcılığın tipik dili.",
           (r"telefonum (bozuldu|kirildi|kayboldu|calindi)", r"yeni numaram", r"bu numaradan yaz", r"bu numaraya yaz",
            r"(anne|baba|abla|abi)\W+(\w+\W+){0,6}(acil|para|lazim)", r"acil para lazim", r"kimseye (soyleme|soylemeyin)"),
           "family_impersonation"),
    Signal("INVESTMENT", 0.9, "Garantili/yüksek kazanç vadeden yatırım teklifi; gerçek yatırımlar getiri garantisi vermez.",
           (r"kripto", r"bitcoin", r"\busdt\b", r"borsa (sinyal|grubu)", r"vip grup", r"kazanc garantili", r"garantili kazanc",
            r"gunluk %? ?\d+ ?(kazanc|getiri)", r"pasif gelir", r"yatirim (firsati|danisman)", r"\d+ kat kazan"),
           "investment_scam"),
    Signal("JOB_SCAM", 0.8, "Kolay para kazandıran iş teklifi; 'beğeni/görev' işleri sıklıkla dolandırıcılıktır.",
           (r"evden calis", r"gunluk \d+ ?tl kazan", r"begeni (yap|gorev)", r"gorev basina", r"part ?time is",
            r"ek gelir firsati", r"is ilani.*(whatsapp|telegram)"),
           "job_scam"),
    Signal("CALLBACK_LURE", 0.8, "Sizi belirtilen bir numarayı aramaya yönlendiriyor (linksiz dolandırıcılık).",
           (r"(hemen |acilen |lutfen )?(ar(a|i)y?in(iz)?|arayiniz|arayabilirsiniz)", r"aramaz(sa|san)",
            r"(numara|hat)\w* (ara|arama)", r"bize ulas", r"geri donus yap", r"irtibata gec",
            r"(whatsapp|telegram)('?(tan|dan))? (yazin|ulasin|iletisime)", r"numarali hatti")),
    Signal("REMOTE_ACCESS", 1.3, "Uzaktan erişim uygulaması (AnyDesk vb.) veya APK kurdurmaya çalışıyor; telefonunuz ele geçirilebilir.",
           (r"anydesk", r"teamviewer", r"rustdesk", r"\bapk\b", r"uygulamay?i? (indir|yukle|kur)", r"guncelleme(yi)? (indir|yukle)",
            r"ekran paylas"),
           "remote_access"),
    Signal("SECRECY", 0.6, "Gizlilik/kimseye söylememe telkini var; bu bir manipülasyon işaretidir.",
           (r"kimseye (soyle|bahset|anlat)m", r"gizli tut", r"aranizda kalsin", r"bankaya (soyleme|gitme)")),
    Signal("AUTHORITY_CALL", 0.7, "Kendini polis/savcı gibi tanıtıp para veya bilgi istiyor; gerçek görevliler telefonda para istemez.",
           (r"(polis|savci|hakim|komiser|jandarma|masak)\w*\W+(\w+\W+){0,6}(para|hesap|altin|kart|sifre)",
            r"(paranizi|birikiminizi) (koru|guvenli hesap)", r"guvenli hesaba"),
           "authority_impersonation"),
    # ---- reassuring evidence -------------------------------------------------
    Signal("PROTECTIVE_OTP", -1.3, "Kodun kimseyle paylaşılmamasını söylüyor; gerçek doğrulama mesajlarının tipik ifadesi.",
           (r"kimseyle paylasma", r"kimse ile paylasma", r"kimseye vermeyin", r"(sifre|kod)\w* (istemez|sormaz)",
            r"paylasmayiniz", r"paylasmayin", r"(iletmeyin|vermeyiniz|soylemeyin)", r"calisanlarimiz (sizden )?(sifre|kod)")),
    Signal("COMMERCIAL_FOOTER", -0.35, "Ticari ileti kalıbı (MERSİS / ret kodu) içeriyor.",
           (r"mersis", r"ret icin", r"iptal icin \w+ yaz", r"\bb\d{3}\b")),
)

_COMPILED = [(s, [re.compile(p) for p in s.patterns]) for s in SIGNALS]


def analyse(text: str) -> SignalReport:
    canon = canonical(text)
    report = SignalReport()
    for sig, patterns in _COMPILED:
        for pat in patterns:
            m = pat.search(canon)
            if m:
                report.hits.append(SignalHit(sig.code, sig.weight, sig.explanation, m.group(0)[:60], sig.category))
                break

    if IBAN_RE.search(text):
        sig = next(s for s in SIGNALS if s.code == "IBAN_PRESENT")
        report.hits.append(SignalHit(sig.code, sig.weight, sig.explanation, "IBAN", sig.category))

    # The call-back lure only matters when the message actually gives a number to call.
    if report.has("CALLBACK_LURE") and not extract_phones(text):
        report.hits = [h for h in report.hits if h.code != "CALLBACK_LURE"]
    if report.has("CALLBACK_LURE") and (report.has("LEGAL_THREAT") or report.has("BANK_IMPERSONATION")
                                        or report.has("GOV_IMPERSONATION")):
        report.hits.append(SignalHit("LINKLESS_PATTERN", 0.6,
                                     "Kurum adına korkutup sizi bir numarayı aramaya yönlendiriyor: linksiz dolandırıcılığın tipik kalıbı.",
                                     "kurum + ara", "linkless_callback"))
    if AMOUNT_RE.search(text) and report.has("PAYMENT_REQUEST"):
        report.hits.append(SignalHit("AMOUNT", 0.2, "Belirli bir tutar ödemenizi istiyor.", AMOUNT_RE.search(text).group(0)))

    total = sum(h.weight for h in report.hits)
    # Saturating transform: many weak signals -> high, reassuring signals pull down.
    report.score = round(1 - math.exp(-max(total, 0.0) / 1.6), 4)

    for h in report.hits:
        if h.category and h.weight > 0:
            report.categories[h.category] = report.categories.get(h.category, 0) + h.weight
    if extract_urls(text) and report.has("DELIVERY"):
        report.categories["fake_delivery"] = report.categories.get("fake_delivery", 0) + 0.8
    return report
