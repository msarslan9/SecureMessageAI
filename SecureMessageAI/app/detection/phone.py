"""Phone number normalisation and crowd-sourced reputation.

Reputation is not a plain report count (that is easy to abuse — a rival
could mass-report an honest number). Each report is weighted by the
reporter's trust score (earned through reports later confirmed) and decays
over time, and verified institution numbers are never marked risky by
crowd reports alone.
"""
from __future__ import annotations

import json
import math
import re
import time
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from ..services.store import Store

DATA = Path(__file__).resolve().parent.parent / "data" / "verified_numbers.json"
HALF_LIFE_DAYS = 30.0


@dataclass
class NumberInfo:
    raw: str
    normalized: str
    kind: str  # mobile_tr | landline_tr | corporate_850 | corporate_444 | short | international | invalid
    country_code: str | None


@dataclass
class Reputation:
    number: NumberInfo
    risk: float
    level: str
    verified_name: str | None = None
    report_count: int = 0
    unique_reporters: int = 0
    weighted_reports: float = 0.0
    reasons: list[str] = field(default_factory=list)


def normalize(raw: str) -> NumberInfo:
    s = raw.strip()
    digits = re.sub(r"\D", "", s)
    plus = s.startswith("+") or s.startswith("00")
    if s.startswith("00"):
        digits = digits[2:]

    if not digits:
        return NumberInfo(raw, "", "invalid", None)
    if len(digits) <= 4:
        return NumberInfo(raw, digits, "short", "90")
    if len(digits) == 7 and digits.startswith("444"):
        return NumberInfo(raw, digits, "corporate_444", "90")

    if plus and not digits.startswith("90"):
        return NumberInfo(raw, "+" + digits, "international", digits[:3])
    if digits.startswith("90") and len(digits) == 12:
        digits = digits[2:]
    elif digits.startswith("0") and len(digits) == 11:
        digits = digits[1:]
    if len(digits) != 10:
        return NumberInfo(raw, digits, "invalid", None)

    norm = "+90" + digits
    if digits.startswith("5"):
        kind = "mobile_tr"
    elif digits.startswith("850"):
        kind = "corporate_850"
    elif digits.startswith(("2", "3", "4")):
        kind = "landline_tr"
    else:
        kind = "invalid"
    return NumberInfo(raw, norm, kind, "90")


@lru_cache(maxsize=1)
def _verified() -> dict[str, dict]:
    entries = json.loads(DATA.read_text(encoding="utf-8"))["numbers"]
    return {normalize(e["number"]).normalized: e for e in entries}


def verified_entry(number: str) -> dict | None:
    return _verified().get(normalize(number).normalized)


def reputation(store: Store, raw: str, claimed_institution: bool = False) -> Reputation:
    info = normalize(raw)
    rep = Reputation(number=info, risk=0.0, level="unknown")
    entry = _verified().get(info.normalized)

    if info.kind == "invalid":
        rep.reasons.append("Numara biçimi geçersiz; numara gizlenmiş veya sahte olabilir.")
        rep.risk = 0.35

    rows = store.query(
        "SELECT r.reporter_id, r.created_at, COALESCE(p.trust, 0.5) AS trust "
        "FROM number_reports r LEFT JOIN reporters p ON p.user_id = r.reporter_id WHERE r.number = ?",
        (info.normalized,),
    )
    now = time.time()
    weighted = 0.0
    for row in rows:
        age_days = (now - row["created_at"]) / 86400
        weighted += row["trust"] * math.pow(0.5, age_days / HALF_LIFE_DAYS)
    rep.report_count = len(rows)
    rep.unique_reporters = len({r["reporter_id"] for r in rows})
    rep.weighted_reports = round(weighted, 3)

    if entry:
        rep.verified_name = entry["name"]
        rep.level = "verified"
        rep.reasons.append(f"Doğrulanmış kurum numarası: {entry['name']}.")
        rep.reasons.append("Not: Arayan numara taklit edilebilir. Kurumlar telefonda şifre/kod istemez.")
        rep.risk = 0.05
        return rep

    crowd = 1 - math.exp(-weighted / 1.5)
    if rep.unique_reporters < 2:
        crowd *= 0.6  # a single reporter is never enough to brand a number as fraud
    risk = max(rep.risk, crowd)
    if rows:
        rep.reasons.append(f"{rep.unique_reporters} farklı kullanıcı tarafından {rep.report_count} kez şüpheli olarak bildirildi.")

    if info.kind == "international":
        risk = 1 - (1 - risk) * (1 - 0.35)
        rep.reasons.append("Yurt dışı numarası; Türkiye'deki kurumlar sizi yabancı numaradan aramaz.")
    if claimed_institution and info.kind == "mobile_tr":
        risk = 1 - (1 - risk) * (1 - 0.55)
        rep.reasons.append("Kurum adına konuşuyor ama bireysel bir cep numarasından geliyor.")

    rep.risk = round(risk, 4)
    rep.level = "high" if risk >= 0.7 else "suspicious" if risk >= 0.35 else "low" if rows or info.kind != "invalid" else "unknown"
    if not rows and not rep.reasons:
        rep.reasons.append("Bu numara hakkında henüz bildirim yok.")
    return rep


def add_report(store: Store, raw: str, reporter_id: str, category: str = "fraud", channel: str = "call") -> NumberInfo:
    info = normalize(raw)
    store.execute("INSERT OR IGNORE INTO reporters(user_id) VALUES (?)", (reporter_id,))
    dup = store.one("SELECT 1 FROM number_reports WHERE number=? AND reporter_id=?", (info.normalized, reporter_id))
    if not dup:  # one vote per reporter per number
        store.execute(
            "INSERT INTO number_reports(number, reporter_id, category, channel, created_at) VALUES (?,?,?,?,?)",
            (info.normalized, reporter_id, category, channel, time.time()),
        )
    return info
