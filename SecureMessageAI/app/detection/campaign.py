"""Cross-channel campaign correlation with SimHash fingerprints.

Scam campaigns send the *same story* to thousands of people while rotating
links, amounts and numbers. We fingerprint the masked text (placeholders
instead of volatile parts) so near-identical messages map to one campaign,
whether they arrived by SMS, WhatsApp or e-mail. When one campaign reaches
several members of the same family, the family circle is warned.
"""
from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass

from ..services.store import Store
from .normalizer import mask

BITS = 64
MAX_DISTANCE = 10          # Hamming distance treated as "same campaign"
CONFIRM_REPORTERS = 3      # distinct users that must hit/report before a campaign is "confirmed"


def simhash(text: str) -> int:
    tokens = mask(text).split()
    shingles = [" ".join(tokens[i:i + 3]) for i in range(max(len(tokens) - 2, 1))] or [""]
    vec = [0] * BITS
    for sh in shingles:
        h = int.from_bytes(hashlib.blake2b(sh.encode(), digest_size=8).digest(), "big")
        for i in range(BITS):
            vec[i] += 1 if (h >> i) & 1 else -1
    return sum(1 << i for i in range(BITS) if vec[i] > 0)


def hamming(a: int, b: int) -> int:
    return bin(a ^ b).count("1")


@dataclass
class CampaignMatch:
    campaign_id: int
    hits: int
    distinct_users: int
    channels: list[str]
    confirmed: bool
    category: str | None
    is_new: bool


def find(store: Store, fp: int) -> dict | None:
    best, best_d = None, MAX_DISTANCE + 1
    for row in store.query("SELECT * FROM campaigns"):
        d = hamming(fp, int(row["fingerprint"], 16))
        if d < best_d:
            best, best_d = row, d
    return best


def record(store: Store, text: str, user_id: str | None, channel: str, category: str | None,
           create: bool) -> CampaignMatch | None:
    """Attach this message to a known campaign, or open a new one if `create`."""
    fp = simhash(text)
    now = time.time()
    row = find(store, fp)
    is_new = False
    if row is None:
        if not create:
            return None
        cid = store.execute(
            "INSERT INTO campaigns(fingerprint, template, category, first_seen, last_seen, hits) VALUES (?,?,?,?,?,0)",
            (f"{fp:016x}", mask(text)[:240], category, now, now),
        )
        is_new = True
    else:
        cid = row["id"]
    store.execute("UPDATE campaigns SET hits = hits + 1, last_seen = ? WHERE id = ?", (now, cid))
    store.execute("INSERT INTO campaign_hits(campaign_id, user_id, channel, created_at) VALUES (?,?,?,?)",
                  (cid, user_id or "anon", channel, now))

    stats = store.one(
        "SELECT COUNT(*) AS hits, COUNT(DISTINCT user_id) AS users, GROUP_CONCAT(DISTINCT channel) AS channels "
        "FROM campaign_hits WHERE campaign_id = ?", (cid,))
    confirmed = stats["users"] >= CONFIRM_REPORTERS
    if confirmed:
        store.execute("UPDATE campaigns SET confirmed = 1 WHERE id = ?", (cid,))
    current = store.one("SELECT category, confirmed FROM campaigns WHERE id = ?", (cid,))
    return CampaignMatch(cid, stats["hits"], stats["users"], sorted((stats["channels"] or "").split(",")),
                         bool(current["confirmed"]), current["category"], is_new)


def trending(store: Store, limit: int = 10) -> list[dict]:
    rows = store.query(
        "SELECT c.id, c.template, c.category, c.first_seen, c.last_seen, c.confirmed, "
        "COUNT(h.user_id) AS hits, COUNT(DISTINCT h.user_id) AS users, GROUP_CONCAT(DISTINCT h.channel) AS channels "
        "FROM campaigns c JOIN campaign_hits h ON h.campaign_id = c.id GROUP BY c.id ORDER BY hits DESC LIMIT ?",
        (limit,))
    for r in rows:
        r["channels"] = sorted((r["channels"] or "").split(","))
        r["confirmed"] = bool(r["confirmed"])
    return rows
