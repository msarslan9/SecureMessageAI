"""Family Security Circle.

Members protect each other without watching each other: guardians receive
*that* a risky message or call happened (risk level + scam type), never the
message content. Every member chooses whether to share alerts. Children can
be put on an allowlist of numbers (Child mode), and elderly members can get
operator-side voice announcements on feature phones.
"""
from __future__ import annotations

import json
import time

from ..detection.phone import normalize
from .store import Store

ROLES = {"guardian", "member", "elder", "child"}


def create_circle(store: Store, name: str) -> int:
    return store.execute("INSERT INTO circles(name, created_at) VALUES (?,?)", (name, time.time()))


def add_member(store: Store, circle_id: int, user_id: str, display_name: str, role: str = "member",
               share_alerts: bool = True, allowlist: list[str] | None = None) -> dict:
    if role not in ROLES:
        raise ValueError(f"role must be one of {sorted(ROLES)}")
    if not store.one("SELECT 1 FROM circles WHERE id=?", (circle_id,)):
        raise KeyError("circle not found")
    allow = [normalize(n).normalized for n in (allowlist or [])]
    store.execute(
        "INSERT OR REPLACE INTO members(circle_id, user_id, display_name, role, share_alerts, allowlist) VALUES (?,?,?,?,?,?)",
        (circle_id, user_id, display_name, role, int(share_alerts), json.dumps(allow)))
    return {"circle_id": circle_id, "user_id": user_id, "display_name": display_name, "role": role,
            "share_alerts": share_alerts, "allowlist": allow}


def members(store: Store, circle_id: int) -> list[dict]:
    rows = store.query("SELECT * FROM members WHERE circle_id=?", (circle_id,))
    for r in rows:
        r["allowlist"] = json.loads(r["allowlist"])
        r["share_alerts"] = bool(r["share_alerts"])
    return rows


def circles_of(store: Store, user_id: str) -> list[dict]:
    return store.query("SELECT m.*, c.name FROM members m JOIN circles c ON c.id = m.circle_id WHERE m.user_id=?",
                       (user_id,))


def notify_threat(store: Store, user_id: str, level: str, category_label: str | None, channel: str,
                  campaign_id: int | None = None) -> list[int]:
    """Send a privacy-preserving alert to the guardians of every circle the user belongs to."""
    alert_ids: list[int] = []
    for m in circles_of(store, user_id):
        if not m["share_alerts"]:
            continue
        what = category_label or "şüpheli bir mesaj"
        text = (f"{m['display_name']} {channel.upper()} üzerinden {level} riskli bir girişimle karşılaştı ({what}). "
                "İçerik paylaşılmaz. Kendisini arayıp destek olmak ister misiniz?")
        recipients = [r for r in members(store, m["circle_id"]) if r["user_id"] != user_id and r["role"] == "guardian"]
        for r in recipients:
            alert_ids.append(store.execute(
                "INSERT INTO alerts(circle_id, recipient_id, subject_user_id, kind, message, created_at) VALUES (?,?,?,?,?,?)",
                (m["circle_id"], r["user_id"], user_id, "threat", text, time.time())))

        # Cross-member campaign detection: is the same scam hitting several relatives?
        if campaign_id is not None:
            relatives = [r["user_id"] for r in members(store, m["circle_id"])]
            placeholders = ",".join("?" * len(relatives))
            hit = store.one(
                f"SELECT COUNT(DISTINCT user_id) AS n FROM campaign_hits WHERE campaign_id=? AND user_id IN ({placeholders})",
                (campaign_id, *relatives))
            already = store.one("SELECT 1 FROM alerts WHERE circle_id=? AND kind='family_campaign' AND message LIKE ?",
                                (m["circle_id"], f"%#{campaign_id}%"))
            if hit and hit["n"] >= 2 and not already:
                msg = (f"Aynı dolandırıcılık kampanyası (#{campaign_id}) ailenizde {hit['n']} kişiye ulaştı. "
                       "Ailenizi hedef alan bir saldırı olabilir; tüm üyeler uyarıldı.")
                for r in members(store, m["circle_id"]):
                    alert_ids.append(store.execute(
                        "INSERT INTO alerts(circle_id, recipient_id, subject_user_id, kind, message, created_at) VALUES (?,?,?,?,?,?)",
                        (m["circle_id"], r["user_id"], user_id, "family_campaign", msg, time.time())))
    return alert_ids


def alerts_for(store: Store, user_id: str) -> list[dict]:
    return store.query("SELECT * FROM alerts WHERE recipient_id=? ORDER BY created_at DESC LIMIT 50", (user_id,))


def child_call_allowed(store: Store, user_id: str, caller: str) -> tuple[bool, str | None]:
    """Child mode: only allowlisted numbers may call a child (parents approve the list)."""
    for m in circles_of(store, user_id):
        if m["role"] == "child":
            allow = json.loads(m["allowlist"])
            if normalize(caller).normalized not in allow:
                return False, "Çocuk modu: bu numara ailenin onayladığı listede değil."
    return True, None


def is_elder(store: Store, user_id: str) -> bool:
    return any(m["role"] == "elder" for m in circles_of(store, user_id))
