"""Community rewards, reporter trust and the monthly Security & Carbon card.

Points are only *credited* when a report is confirmed (the campaign reached
several independent reporters, or the message scored ≥ 80). That makes the
reward system hard to game and turns every honest user into a sensor.
Points can be redeemed for operator rewards or green actions (sapling
donation) — the catalogue below is illustrative.
"""
from __future__ import annotations

import time

from .store import Store

REPORT_POINTS = 10
QUIZ_POINTS = 2

CATALOG = {
    "data_1gb": {"cost": 100, "label": "1 GB internet (operatör ödül programı)"},
    "sapling": {"cost": 250, "label": "Aileniz adına 1 fidan bağışı"},
    "transit": {"cost": 150, "label": "Toplu taşıma indirimi (cüzdan kuponu)"},
}

# Carbon accounting assumptions — illustrative and configurable, NOT measured values.
# Replace with figures from the operator's own data-centre / network energy reports.
CO2_G_PER_CLOUD_CALL_AVOIDED = 0.3   # grams CO2e saved when the edge tier avoids a deep cloud analysis
CO2_G_PER_SPAM_DELETED = 0.02        # grams CO2e for storing/syncing one SMS-sized message
CO2_G_PER_PHONE_CHARGE = 8.0         # rough grams CO2e for one smartphone charge, for a relatable comparison


def ensure_reporter(store: Store, user_id: str) -> None:
    store.execute("INSERT OR IGNORE INTO reporters(user_id) VALUES (?)", (user_id,))


def add_pending(store: Store, user_id: str, reason: str, ref: str) -> None:
    ensure_reporter(store, user_id)
    if not store.one("SELECT 1 FROM points WHERE user_id=? AND ref=?", (user_id, ref)):
        store.execute("INSERT INTO points VALUES (?,?,?,?,?,?)", (user_id, REPORT_POINTS, reason, "pending", ref, time.time()))


def confirm(store: Store, ref: str) -> int:
    """Credit every pending report with this ref and raise those reporters' trust."""
    rows = store.query("SELECT user_id FROM points WHERE ref=? AND status='pending'", (ref,))
    for r in rows:
        store.execute("UPDATE reporters SET confirmed = confirmed + 1, trust = MIN(1.0, trust + 0.05) WHERE user_id=?",
                      (r["user_id"],))
    store.execute("UPDATE points SET status='credited' WHERE ref=? AND status='pending'", (ref,))
    return len(rows)


def reject(store: Store, ref: str) -> None:
    rows = store.query("SELECT user_id FROM points WHERE ref=? AND status='pending'", (ref,))
    for r in rows:
        store.execute("UPDATE reporters SET rejected = rejected + 1, trust = MAX(0.05, trust - 0.15) WHERE user_id=?",
                      (r["user_id"],))
    store.execute("UPDATE points SET status='rejected' WHERE ref=? AND status='pending'", (ref,))


def credit(store: Store, user_id: str, delta: int, reason: str) -> None:
    store.execute("INSERT INTO points VALUES (?,?,?,?,?,?)", (user_id, delta, reason, "credited", None, time.time()))


def balance(store: Store, user_id: str) -> dict:
    row = store.one(
        "SELECT COALESCE(SUM(CASE WHEN status='credited' THEN delta END),0) AS credited, "
        "COALESCE(SUM(CASE WHEN status='pending' THEN delta END),0) AS pending FROM points WHERE user_id=?",
        (user_id,))
    trust = store.one("SELECT trust FROM reporters WHERE user_id=?", (user_id,))
    return {"points": row["credited"], "pending": row["pending"], "trust": round(trust["trust"], 2) if trust else 0.5}


def redeem(store: Store, user_id: str, item: str) -> dict:
    if item not in CATALOG:
        raise KeyError("unknown reward")
    cost = CATALOG[item]["cost"]
    if balance(store, user_id)["points"] < cost:
        raise ValueError("insufficient points")
    credit(store, user_id, -cost, f"redeem:{item}")
    return {"item": item, "label": CATALOG[item]["label"], "voucher": f"SMAI-{int(time.time()) % 10**8:08d}"}


def security_card(store: Store, user_id: str, since_days: int = 30) -> dict:
    since = time.time() - since_days * 86400
    counts = {r["kind"]: r["n"] for r in store.query(
        "SELECT kind, COUNT(*) AS n FROM user_events WHERE user_id=? AND created_at>=? GROUP BY kind", (user_id, since))}
    analysed = store.one("SELECT COUNT(*) AS n, SUM(tier='edge') AS edge, SUM(risk>=0.6) AS risky "
                         "FROM analyses WHERE user_id=? AND created_at>=?", (user_id, since))
    edge = analysed["edge"] or 0
    spam_deleted = counts.get("spam_deleted", 0)
    co2 = edge * CO2_G_PER_CLOUD_CALL_AVOIDED + spam_deleted * CO2_G_PER_SPAM_DELETED
    quiz = store.one("SELECT COUNT(*) AS n, COALESCE(SUM(correct),0) AS ok FROM quiz_answers WHERE user_id=?", (user_id,))
    return {
        "period_days": since_days,
        "messages_checked": analysed["n"],
        "threats_detected": analysed["risky"] or 0,
        "links_blocked": counts.get("link_blocked", 0),
        "reports_made": counts.get("report", 0),
        "spam_deleted": spam_deleted,
        "checked_on_device": edge,
        "co2_saved_grams": round(co2, 2),
        "co2_equivalent": f"≈ {co2 / CO2_G_PER_PHONE_CHARGE:.1f} telefon şarjı",
        "co2_note": "Tahmini değer; varsayımlar app/services/rewards.py içinde, operatör enerji verisiyle güncellenmeli.",
        "awareness": {"answered": quiz["n"], "correct": quiz["ok"],
                      "level": awareness_level(quiz["n"], quiz["ok"])},
        "rewards": balance(store, user_id),
    }


def awareness_level(answered: int, correct: int) -> str:
    if answered < 3:
        return "Başlangıç"
    ratio = correct / answered
    return "Dijital Kalkan" if ratio >= 0.85 else "Dikkatli" if ratio >= 0.6 else "Gelişiyor"
