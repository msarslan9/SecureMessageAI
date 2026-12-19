"""Risk fusion engine with a two-tier (edge → cloud) "Green AI" design.

Tier 1 (edge pre-filter) runs on the phone in microseconds: a message with no
link, no phone number, no money/credential/threat vocabulary from a known
contact is cleared immediately and never leaves the device.

Tier 2 (deep analysis) combines four independent evidence sources and
explains every point of the score:

    ML text model · intent signals · URL analysis · sender/number reputation
    (+ a boost when the message belongs to an already-confirmed campaign)

Combining several signals means one fooled detector does not decide alone,
and disagreement between them is reported as uncertainty instead of being
hidden.
"""
from __future__ import annotations

import re
import time
from dataclasses import asdict, dataclass, field

from . import signals as sig
from .ml_model import TextModel
from .normalizer import canonical, extract_phones, extract_urls
from .url_analyzer import UrlReport, analyse_url

LEVELS = ((80, "KRİTİK"), (60, "YÜKSEK"), (35, "ŞÜPHELİ"), (0, "GÜVENLİ"))

CATEGORY_LABELS = {
    "legal_threat": "Sahte dava / icra tehdidi",
    "linkless_callback": "Linksiz 'hemen arayın' dolandırıcılığı",
    "gov_impersonation": "Kamu kurumu taklidi (e-Devlet, PTT, HGS…)",
    "bank_impersonation": "Banka taklidi",
    "credential_theft": "Şifre / doğrulama kodu hırsızlığı",
    "payment_fraud": "IBAN'a para gönderme tuzağı",
    "prize_scam": "Sahte ödül / çekiliş",
    "illegal_betting": "Yasa dışı bahis reklamı",
    "fake_delivery": "Sahte kargo bildirimi",
    "family_impersonation": "Yakın taklidi ('yeni numaram')",
    "investment_scam": "Sahte yatırım / kripto",
    "job_scam": "Sahte iş teklifi",
    "remote_access": "Uzaktan erişim / zararlı uygulama",
    "authority_impersonation": "Sahte polis / savcı",
    "phishing_link": "Oltalama bağlantısı",
}

ADVICE = {
    "legal_threat": "Gerçek dava ve icra bildirimleri e-Devlet ve UYAP üzerinden gelir. Mesajdaki numarayı aramayın; durumunuzu turkiye.gov.tr'ye kendiniz girerek kontrol edin.",
    "linkless_callback": "Mesajdaki numarayı aramayın. Kurumu, resmi sitesinde yazan numaradan kendiniz arayın.",
    "gov_impersonation": "Kamu kurumları SMS ile ödeme ya da kart bilgisi istemez. Adresi tarayıcıya kendiniz yazarak giriş yapın.",
    "bank_impersonation": "Bankanızın mobil uygulamasını kendiniz açın veya kartınızın arkasındaki numarayı arayın.",
    "credential_theft": "Doğrulama kodunu ve şifrenizi kimseyle, banka çalışanı da olsa paylaşmayın.",
    "payment_fraud": "Para göndermeden önce kişiyi bildiğiniz eski numarasından arayıp sesli olarak doğrulayın.",
    "prize_scam": "Katılmadığınız bir çekilişi kazanamazsınız. Kampanyaları markanın resmi uygulamasından kontrol edin.",
    "illegal_betting": "Yasa dışı bahis siteleri hem kanuna aykırıdır hem de kart bilgilerinizi çalabilir. Mesajı bildirip silin.",
    "fake_delivery": "Kargonuzu, takip numarasını kargo firmasının resmi uygulamasına kendiniz girerek sorgulayın.",
    "family_impersonation": "Yakınınızı bildiğiniz eski numarasından arayın. Ailenizle bir 'güvenlik kelimesi' belirleyin.",
    "investment_scam": "Garantili kazanç vaadi dolandırıcılık işaretidir. SPK lisansını spk.gov.tr'den kontrol edin.",
    "job_scam": "Önce para ya da kişisel bilgi isteyen iş teklifleri sahtedir.",
    "remote_access": "AnyDesk vb. uygulamaları ve bilinmeyen APK'ları kurmayın. Kurduysanız interneti kapatıp bankanızı arayın.",
    "authority_impersonation": "Polis, savcı ya da jandarma telefonda para, altın veya hesap bilgisi istemez. 155'i arayarak doğrulayın.",
    "phishing_link": "Bağlantıya tıklamayın. Tıkladıysanız bilgi girmeyin, girdiyseniz şifrenizi değiştirip bankanızı arayın.",
}

# Words that make the edge filter escalate to deep analysis.
_ESCALATE = re.compile(
    r"(sifre|kod|odeme|borc|icra|dava|haciz|banka|hesab|kart|iban|havale|eft|kazandin|hediye|bonus|kargo|teslim|"
    r"edevlet|ptt|hgs|ispark|vergi|acil|hemen|ceza|kripto|yatirim|para|apk|anydesk|polis|savci|bloke|dogrula|tl\b)"
)


@dataclass
class Explanation:
    source: str      # text | intent | url | sender | campaign | ml
    impact: float    # 0..100 contribution, negative = reassuring
    message: str


@dataclass
class AnalysisResult:
    risk_score: int
    level: str
    category: str | None
    category_label: str | None
    tier: str
    uncertain: bool
    explanations: list[Explanation] = field(default_factory=list)
    advice: list[str] = field(default_factory=list)
    components: dict = field(default_factory=dict)
    urls: list[dict] = field(default_factory=list)
    phones_in_text: list[str] = field(default_factory=list)
    latency_ms: float = 0.0

    def to_dict(self) -> dict:
        return asdict(self)


def level_for(score: float) -> str:
    return next(name for threshold, name in LEVELS if score >= threshold)


def _noisy_or(values: list[float]) -> float:
    p = 1.0
    for v in values:
        p *= 1 - max(0.0, min(1.0, v))
    return 1 - p


def sender_risk(sender: str | None, channel: str, claims_institution: bool) -> tuple[float, list[str]]:
    """Context from the sender id. Alphanumeric headers (e.g. 'TURKCELL') are registered with BTK."""
    from .phone import normalize, verified_entry

    if not sender:
        return 0.0, []
    s = sender.strip()
    reasons = []
    if re.fullmatch(r"[A-Za-zÇĞİÖŞÜçğıöşü][A-Za-z0-9ÇĞİÖŞÜçğıöşü .\-]{1,10}", s):
        return -0.15, [f"Gönderen '{s}' kayıtlı bir SMS başlığı (alfanumerik başlıklar BTK kaydına tabidir)."]
    if verified_entry(s):
        return -0.2, ["Gönderen doğrulanmış bir kurum numarası."]
    info = normalize(s)
    risk = 0.0
    if info.kind == "international":
        risk += 0.35
        reasons.append("Mesaj yurt dışı numarasından geliyor.")
    if claims_institution and info.kind == "mobile_tr":
        risk += 0.45
        reasons.append("Kurum adına yazıyor ama bireysel bir cep numarasından gönderilmiş; gerçek kurumlar kayıtlı başlık kullanır.")
    if claims_institution and channel == "whatsapp":
        risk += 0.15
        reasons.append("Kurumlar ödeme/borç bildirimlerini WhatsApp'tan bireysel numarayla göndermez.")
    if info.kind == "corporate_850" and channel == "sms":
        risk += 0.2
        reasons.append("0850'li numaralardan toplu SMS gönderimi BTK düzenlemesiyle kısıtlandı.")
    return min(risk, 0.9), reasons


class RiskEngine:
    def __init__(self, model: TextModel | None = None) -> None:
        self.model = model or TextModel()

    # ---------------- Tier 1 -------------------------------------------------
    def edge_prefilter(self, text: str, sender_known: bool = False) -> bool:
        """Return True if the message can be cleared on-device without deep analysis."""
        if extract_urls(text) or extract_phones(text):
            return False
        if _ESCALATE.search(canonical(text)):
            return False
        return sender_known or len(text) < 400

    # ---------------- Tier 2 -------------------------------------------------
    def analyse(self, text: str, sender: str | None = None, channel: str = "sms",
                sender_known: bool = False, blocklist: set[str] | None = None,
                campaign_confirmed: bool = False, number_risk: float = 0.0,
                force_deep: bool = False) -> AnalysisResult:
        t0 = time.perf_counter()
        if not force_deep and self.edge_prefilter(text, sender_known):
            res = AnalysisResult(
                risk_score=3, level="GÜVENLİ", category=None, category_label=None, tier="edge", uncertain=False,
                explanations=[Explanation("edge", 0, "Bağlantı, numara veya riskli ifade yok: mesaj cihaz üzerinde güvenli sayıldı ve buluta gönderilmedi.")],
                advice=[], components={"edge_cleared": True})
            res.latency_ms = round((time.perf_counter() - t0) * 1000, 3)
            return res

        rep = sig.analyse(text)
        ml = self.model.predict(text)
        urls = [analyse_url(u, blocklist) for u in extract_urls(text)]
        url_risk = max((u.risk for u in urls), default=0.0)
        all_official = bool(urls) and all(u.verdict == "official" for u in urls)

        claims_inst = any(h.code in ("GOV_IMPERSONATION", "BANK_IMPERSONATION", "AUTHORITY_CALL") for h in rep.hits)
        s_risk, s_reasons = sender_risk(sender, channel, claims_inst)

        # Text evidence: ML and rules are blended so neither decides alone.
        text_risk = 0.55 * ml.probability + 0.45 * rep.score
        if rep.has("PROTECTIVE_OTP") and not rep.has("CREDENTIAL_REQUEST"):
            text_risk *= 0.5
        if all_official:
            text_risk *= 0.6

        parts = [text_risk, url_risk, max(s_risk, 0.0), number_risk]
        if campaign_confirmed:
            parts.append(0.6)
        risk = _noisy_or(parts)
        if s_risk < 0:
            risk = max(0.0, risk + s_risk * (1 - url_risk))  # trusted header lowers risk unless a bad link is present
        score = round(risk * 100)

        disagreement = abs(ml.probability - rep.score)
        uncertain = 35 <= score <= 65 and disagreement > 0.45

        # -------- explanations ------------------------------------------------
        ex: list[Explanation] = []
        for h in sorted(rep.hits, key=lambda h: -abs(h.weight)):
            ex.append(Explanation("intent", round(h.weight * 20, 1), h.explanation))
        for u in urls:
            for f in u.findings:
                ex.append(Explanation("url", round(f.weight * 20, 1), f"{u.host}: {f.explanation}"))
        for r in s_reasons:
            ex.append(Explanation("sender", round(s_risk * 100, 1), r))
        if campaign_confirmed:
            ex.append(Explanation("campaign", 60, "Bu mesaj, birçok kullanıcıya ulaşmış ve doğrulanmış bir dolandırıcılık kampanyasıyla neredeyse aynı."))
        if number_risk >= 0.35:
            ex.append(Explanation("number", round(number_risk * 100, 1), "Mesajdaki telefon numarası topluluk tarafından şüpheli olarak bildirilmiş."))
        if ml.top_terms:
            words = ", ".join(f"'{t}'" for t, c in ml.top_terms if c > 0)
            if words:
                ex.append(Explanation("ml", round(ml.probability * 100, 1), f"Yapay zekâ modeli dolandırıcılık mesajlarına benzeyen ifadeler buldu: {words}."))

        # -------- category ----------------------------------------------------
        cats = dict(rep.categories)
        if url_risk >= 0.5:
            cats["phishing_link"] = cats.get("phishing_link", 0) + url_risk * 1.5
        category = max(cats, key=cats.get) if cats and score >= 35 else None
        if "linkless_callback" in cats and score >= 35 and not urls:
            category = "linkless_callback"

        advice: list[str] = []
        if category:
            advice.append(ADVICE[category])
            for extra in sorted(cats, key=cats.get, reverse=True):
                if extra != category and ADVICE.get(extra) and len(advice) < 3 and cats[extra] >= 0.8:
                    advice.append(ADVICE[extra])
        if score >= 35:
            advice.append("Emin değilseniz uygulamadaki 'Bildir' butonuyla mesajı bildirin; bildiriminiz diğer kullanıcıları da korur.")
        if uncertain:
            advice.append("Sinyaller çelişkili: bu mesaj insan uzman incelemesine gönderildi. Bu arada bağlantıya tıklamayın.")

        res = AnalysisResult(
            risk_score=score,
            level=level_for(score),
            category=category,
            category_label=CATEGORY_LABELS.get(category) if category else None,
            tier="cloud",
            uncertain=uncertain,
            explanations=ex[:10],
            advice=advice,
            components={
                "ml_probability": ml.probability,
                "intent_score": rep.score,
                "url_risk": url_risk,
                "sender_risk": s_risk,
                "number_risk": number_risk,
                "campaign_confirmed": campaign_confirmed,
            },
            urls=[_url_dict(u) for u in urls],
            phones_in_text=extract_phones(text),
        )
        res.latency_ms = round((time.perf_counter() - t0) * 1000, 3)
        return res


def _url_dict(u: UrlReport) -> dict:
    return {"url": u.url, "host": u.host, "risk": u.risk, "verdict": u.verdict,
            "impersonated_brand": u.impersonated_brand,
            "findings": [f.explanation for f in u.findings]}
