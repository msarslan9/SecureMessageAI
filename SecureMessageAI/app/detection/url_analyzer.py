"""Static URL risk analysis (no network calls, so it is fast and private).

Detects brand impersonation (``ptt-hgs-odeme.com``), typosquatting
(``turkcel.com.tr``), homograph/punycode domains, link shorteners, raw IP
hosts, risky TLDs and community-reported domains.
"""
from __future__ import annotations

import ipaddress
import json
import math
import re
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from .normalizer import fold

DATA = Path(__file__).resolve().parent.parent / "data" / "brands.json"


@lru_cache(maxsize=1)
def _brands() -> dict:
    return json.loads(DATA.read_text(encoding="utf-8"))


@dataclass
class UrlFinding:
    code: str
    weight: float
    explanation: str


@dataclass
class UrlReport:
    url: str
    host: str
    registered_domain: str
    risk: float = 0.0
    verdict: str = "unknown"  # official | suspicious | malicious | unknown
    impersonated_brand: str | None = None
    findings: list[UrlFinding] = field(default_factory=list)


def registered_domain(host: str) -> str:
    parts = host.split(".")
    suffixes = _brands()["multi_part_suffixes"]
    for suf in suffixes:
        if host.endswith("." + suf):
            n = len(suf.split(".")) + 1
            return ".".join(parts[-n:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _official_domains() -> dict[str, str]:
    return {d: b["name"] for b in _brands()["brands"] for d in b["domains"]}


def _is_official(host: str) -> str | None:
    for dom, name in _official_domains().items():
        if host == dom or host.endswith("." + dom):
            return name
    return None


def _similarity(a: str, b: str) -> float:
    return SequenceMatcher(None, a, b).ratio()


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    probs = [s.count(c) / len(s) for c in set(s)]
    return -sum(p * math.log2(p) for p in probs)


def analyse_url(raw: str, blocklist: set[str] | None = None) -> UrlReport:
    url = raw if re.match(r"(?i)^https?://", raw) else "http://" + raw
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower().rstrip(".")
    except ValueError:
        host, parts = "", None
    report = UrlReport(url=raw, host=host, registered_domain=registered_domain(host) if host else "")
    add = report.findings.append

    if not host:
        add(UrlFinding("UNPARSEABLE", 0.5, "Bağlantı adresi çözümlenemedi."))
        report.risk, report.verdict = 0.4, "suspicious"
        return report

    if blocklist and (host in blocklist or report.registered_domain in blocklist):
        add(UrlFinding("COMMUNITY_BLOCKLIST", 2.5, "Bu alan adı daha önce dolandırıcılık olarak doğrulanmış (topluluk + uzman onayı)."))

    official = _is_official(host)
    if official:
        report.verdict = "official"
        report.impersonated_brand = None
        add(UrlFinding("OFFICIAL_DOMAIN", -2.0, f"{official} kurumunun resmi alan adı."))
    else:
        # IP host
        try:
            ipaddress.ip_address(host)
            add(UrlFinding("IP_HOST", 1.2, "Alan adı yerine doğrudan IP adresi kullanılıyor."))
        except ValueError:
            pass

        if host.startswith("xn--") or ".xn--" in host or any(ord(c) > 127 for c in host):
            add(UrlFinding("HOMOGRAPH", 1.5, "Alan adında görünüşü benzer yabancı harfler (punycode) var; sahte site olabilir."))

        if report.registered_domain in _brands()["shorteners"]:
            add(UrlFinding("SHORTENER", 0.8, "Kısaltılmış bağlantı gerçek adresi gizliyor."))

        tld = host.rsplit(".", 1)[-1]
        if tld in _brands()["suspicious_tlds"]:
            add(UrlFinding("RISKY_TLD", 0.6, f"'.{tld}' uzantısı dolandırıcılık sitelerinde sık kullanılıyor."))

        folded_host = fold(host)
        flat = re.sub(r"[^a-z0-9]", "", folded_host)
        reg_label = report.registered_domain.split(".")[0]
        for brand in _brands()["brands"]:
            hit_kw = next((kw for kw in brand["keywords"] if re.sub(r"[^a-z0-9]", "", kw) in flat), None)
            labels = [reg_label] + [tok for tok in re.split(r"[-.]", folded_host) if len(tok) >= 4]
            close = max((_similarity(lab, d.split(".")[0]) for d in brand["domains"] for lab in labels), default=0)
            if hit_kw and len(re.sub(r"[^a-z0-9]", "", hit_kw)) >= 3:
                report.impersonated_brand = brand["name"]
                add(UrlFinding("BRAND_IMPERSONATION", 1.8,
                               f"Adreste '{brand['name']}' geçiyor ama resmi alan adı değil; kurum taklidi olabilir."))
                break
            if close >= 0.85 and reg_label not in [d.split(".")[0] for d in brand["domains"]]:
                report.impersonated_brand = brand["name"]
                add(UrlFinding("TYPOSQUAT", 1.8,
                               f"'{brand['name']}' resmi adresine çok benzeyen ama farklı bir alan adı (harf oyunu)."))
                break

        if host.count("-") >= 2:
            add(UrlFinding("MANY_HYPHENS", 0.4, "Alan adında çok sayıda tire var (ör. kurum-odeme-dogrula)."))
        if host.count(".") >= 4:
            add(UrlFinding("DEEP_SUBDOMAIN", 0.4, "Çok katmanlı alt alan adı; gerçek adresi gizlemek için kullanılabilir."))
        if _entropy(reg_label) > 3.6 and len(reg_label) > 12:
            add(UrlFinding("RANDOM_LOOKING", 0.4, "Alan adı rastgele üretilmiş gibi görünüyor."))

    if parts is not None:
        if "@" in (parts.netloc or ""):
            add(UrlFinding("AT_SIGN", 1.0, "Adreste '@' işareti var; tarayıcı sizi başka bir siteye götürebilir."))
        path = fold(parts.path + "?" + (parts.query or ""))
        if not official and re.search(r"(odeme|dogrula|giris|login|guncelle|iade|kampanya|hediye|ceza|borc|takip)", path):
            add(UrlFinding("LURE_PATH", 0.3, "Adres yolu ödeme/giriş/iade gibi yem kelimeler içeriyor."))
        if parts.scheme == "http" and re.match(r"(?i)^http://", raw) and not official:
            add(UrlFinding("NO_HTTPS", 0.2, "Bağlantı şifreli (https) değil."))

    total = sum(f.weight for f in report.findings)
    report.risk = round(1 - math.exp(-max(total, 0) / 1.4), 4) if total > 0 else 0.0
    if report.verdict != "official":
        report.verdict = "malicious" if report.risk >= 0.7 else "suspicious" if report.risk >= 0.3 else "unknown"
    return report
