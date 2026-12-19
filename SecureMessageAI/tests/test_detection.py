import pytest

from app.detection import phone
from app.detection.campaign import hamming, simhash
from app.detection.engine import RiskEngine
from app.detection.normalizer import canonical, extract_phones, extract_urls, mask
from app.detection.url_analyzer import analyse_url
from app.services.store import Store


@pytest.fixture(scope="module")
def engine():
    return RiskEngine()


# ---------------------------------------------------------------- normaliser
def test_canonical_undoes_obfuscation():
    assert "edevlet" in canonical("E-D3VLET üzerinden")
    assert "sifre" in canonical("ŞİFRENİZİ")
    assert "kod" in canonical("k\u200bod")  # zero-width char removed


def test_mask_replaces_volatile_parts():
    m = mask("Borcunuz 127,50 TL. Ödeme: ptt-hgs-odeme.com veya 0850 304 12 77")
    assert "amounttoken" in m and "urltoken" in m and "phonetoken" in m


def test_extractors():
    assert extract_urls("Giriş: bit.ly/abc ve https://turkiye.gov.tr.") == ["bit.ly/abc", "https://turkiye.gov.tr"]
    assert extract_phones("Arayın 0532 418 77 09") == ["0532 418 77 09"]


# ---------------------------------------------------------------- URL analysis
@pytest.mark.parametrize("url,verdict", [
    ("https://www.turkiye.gov.tr/odeme", "official"),
    ("www.yurticikargo.com", "official"),
    ("ptt-hgs-odeme.com", "malicious"),
    ("turkcel-hediye.com", "malicious"),
    ("http://185.22.14.9/giris", "malicious"),
])
def test_url_verdicts(url, verdict):
    assert analyse_url(url).verdict == verdict


def test_punycode_is_flagged():
    codes = {f.code for f in analyse_url("https://xn--garanti-9za.com").findings}
    assert "HOMOGRAPH" in codes


def test_lookalike_subdomain_trick():
    # official name used as a subdomain of an attacker domain
    r = analyse_url("turkiye.gov.tr.giris-dogrula.site")
    assert r.verdict != "official" and r.risk >= 0.5


# ---------------------------------------------------------------- engine
def test_linkless_callback_scam_is_detected(engine):
    r = engine.analyse("Adınıza icra dosyası açılmıştır. Bugün içinde 0850 304 12 77 numarasını aramazsanız haciz başlatılacaktır.",
                       "+905321112233")
    assert r.risk_score >= 60
    assert r.category in {"linkless_callback", "legal_threat"}
    assert r.advice


def test_real_otp_is_safe_even_though_it_mentions_password(engine):
    r = engine.analyse("Garanti BBVA doğrulama kodunuz: 552190. Bu kodu kimseyle paylaşmayınız.", "GARANTIBBVA")
    assert r.level == "GÜVENLİ"


def test_otp_theft_is_detected(engine):
    r = engine.analyse("Yanlışlıkla numaranızı girdim, size gelen 6 haneli kodu bana iletir misiniz?", "+905551112233", "whatsapp")
    assert r.risk_score >= 60 and r.category == "credential_theft"


def test_family_impersonation(engine):
    r = engine.analyse("Anne telefonum bozuldu bu yeni numaram, acil 2.000 TL lazım", "+905449998877", "whatsapp")
    assert r.risk_score >= 60 and r.category == "family_impersonation"


def test_everyday_chat_is_cleared_on_device(engine):
    r = engine.analyse("Akşam yemeğe geliyor musun?", "+905551112233", "whatsapp")
    assert r.tier == "edge" and r.level == "GÜVENLİ"


def test_every_risky_result_is_explained(engine):
    r = engine.analyse("HGS geçiş ücretiniz ödenmedi, ceza yemeden ptt-hgs-odeme.com adresinden ödeyin", "+905551234567")
    assert r.level == "KRİTİK"
    assert any(e.source == "url" for e in r.explanations)
    assert r.urls and r.urls[0]["impersonated_brand"] == "PTT"


def test_confirmed_campaign_raises_risk(engine):
    text = "Paketiniz depoda, teslim için bilgilerinizi güncelleyin."
    base = engine.analyse(text, force_deep=True).risk_score
    boosted = engine.analyse(text, force_deep=True, campaign_confirmed=True).risk_score
    assert boosted > base


# ---------------------------------------------------------------- campaign + phone
def test_simhash_groups_campaign_variants():
    a = simhash("HGS: 127,50 TL geçiş ücretiniz ödenmedi. Ödeme: ptt-hgs-odeme.com")
    b = simhash("HGS: 49,90 TL geçiş ücretiniz ödenmedi. Ödeme: hgs-borc.click")
    c = simhash("Akşam maça gidiyoruz, sen de gel")
    assert hamming(a, b) <= 10 < hamming(a, c)


@pytest.mark.parametrize("raw,norm,kind", [
    ("0532 418 77 09", "+905324187709", "mobile_tr"),
    ("+90 (850) 220 00 00", "+908502200000", "corporate_850"),
    ("444 0 333", "4440333", "corporate_444"),
    ("+44 7700 900123", "+447700900123", "international"),
])
def test_phone_normalisation(raw, norm, kind):
    info = phone.normalize(raw)
    assert (info.normalized, info.kind) == (norm, kind)


def test_single_reporter_cannot_brand_a_number():
    store = Store()
    phone.add_report(store, "0532 000 00 01", "u1")
    phone.add_report(store, "0532 000 00 01", "u1")  # duplicate vote ignored
    assert phone.reputation(store, "05320000001").risk < 0.35
    for u in ("u2", "u3", "u4"):
        phone.add_report(store, "0532 000 00 01", u)
    assert phone.reputation(store, "05320000001").risk >= 0.6


def test_verified_number_is_trusted():
    rep = phone.reputation(Store(), "444 0 333")
    assert rep.level == "verified" and rep.verified_name
