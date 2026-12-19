"""SecureMessageAI — REST API.

Run:  uvicorn app.main:app --reload   then open http://localhost:8000
API docs: http://localhost:8000/docs
"""
from __future__ import annotations

import json
import os
import random
import statistics
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from . import schemas
from .detection import campaign as camp
from .detection import phone
from .detection.engine import RiskEngine
from .detection.normalizer import extract_phones, extract_urls
from .detection.url_analyzer import analyse_url, registered_domain
from .services import family, rewards
from .services.store import Store

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
EVAL_REPORT = ROOT.parent / "reports" / "evaluation.json"

ALERT_THRESHOLD = 60      # score at which family guardians are notified
AUTO_CONFIRM_SCORE = 80   # reports on messages this risky are credited immediately


def create_app(db_path: str | None = None) -> FastAPI:
    store = Store(db_path or os.getenv("SMAI_DB", ":memory:"))
    engine = RiskEngine()
    quiz = json.loads((DATA / "quiz.json").read_text(encoding="utf-8"))["questions"]
    trends = json.loads((DATA / "trends.json").read_text(encoding="utf-8"))["cards"]

    app = FastAPI(
        title="SecureMessageAI",
        version="1.0.0",
        description="Açıklanabilir yapay zekâ ile SMS, WhatsApp ve arama dolandırıcılığı tespiti; "
                    "aile güvenlik çemberi, topluluk istihbaratı ve Green AI mimarisi.",
    )
    app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
    app.state.store = store
    app.state.engine = engine

    def blocklist() -> set[str]:
        return {r["domain"] for r in store.query("SELECT domain FROM domain_blocklist")}

    # ------------------------------------------------------------------ core
    @app.get("/health")
    def health() -> dict:
        return {"status": "ok"}

    @app.post("/api/v1/analyze")
    def analyze(req: schemas.AnalyzeRequest) -> dict:
        existing = camp.find(store, camp.simhash(req.text))
        confirmed = bool(existing and existing["confirmed"])

        number_risk = 0.0
        for p in extract_phones(req.text):
            number_risk = max(number_risk, phone.reputation(store, p).risk)

        result = engine.analyse(req.text, req.sender, req.channel, req.sender_in_contacts, blocklist(),
                                campaign_confirmed=confirmed, number_risk=number_risk, force_deep=req.deep)

        campaign_info = None
        if result.tier == "cloud" and (result.risk_score >= ALERT_THRESHOLD or existing):
            match = camp.record(store, req.text, req.user_id, req.channel, result.category,
                                create=result.risk_score >= ALERT_THRESHOLD)
            if match:
                if match.confirmed:
                    rewards.confirm(store, f"campaign:{match.campaign_id}")
                campaign_info = {"id": match.campaign_id, "hits": match.hits, "distinct_users": match.distinct_users,
                                 "channels": match.channels, "confirmed": match.confirmed, "new": match.is_new}

        analysis_id = store.execute(
            "INSERT INTO analyses(user_id, channel, risk, level, category, tier, latency_ms, campaign_id, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (req.user_id, req.channel, result.risk_score / 100, result.level, result.category, result.tier,
             result.latency_ms, campaign_info["id"] if campaign_info else None, time.time()))

        alerts: list[int] = []
        if req.user_id and result.risk_score >= ALERT_THRESHOLD:
            alerts = family.notify_threat(store, req.user_id, result.level, result.category_label, req.channel,
                                          campaign_info["id"] if campaign_info else None)

        out = result.to_dict()
        out.update({"analysis_id": analysis_id, "campaign": campaign_info, "family_alerts_sent": len(alerts)})
        return out

    @app.post("/api/v1/analyze/url")
    def analyze_url(req: schemas.UrlRequest) -> dict:
        r = analyse_url(req.url, blocklist())
        return {"url": r.url, "host": r.host, "registered_domain": r.registered_domain, "risk": r.risk,
                "verdict": r.verdict, "impersonated_brand": r.impersonated_brand,
                "findings": [{"code": f.code, "explanation": f.explanation} for f in r.findings]}

    # -------------------------------------------------- community intelligence
    @app.post("/api/v1/report")
    def report(req: schemas.ReportRequest) -> dict:
        refs = []
        store.event(req.user_id, "report")
        if req.number:
            info = phone.add_report(store, req.number, req.user_id, req.category, req.channel)
            refs.append(f"number:{info.normalized}")
        urls = ([req.url] if req.url else []) + (extract_urls(req.text) if req.text else [])
        for u in urls:
            host = analyse_url(u).host
            if host:
                refs.append(f"domain:{registered_domain(host)}")
        auto = False
        if req.text:
            match = camp.record(store, req.text, req.user_id, req.channel, req.category, create=True)
            store.execute("UPDATE campaign_hits SET reported = 1 WHERE campaign_id=? AND user_id=?",
                          (match.campaign_id, req.user_id))
            refs.append(f"campaign:{match.campaign_id}")
            auto = match.confirmed
        if req.analysis_id:
            row = store.one("SELECT risk FROM analyses WHERE id=?", (req.analysis_id,))
            auto = auto or bool(row and row["risk"] * 100 >= AUTO_CONFIRM_SCORE)
        if not refs:
            raise HTTPException(400, "Bildirim için numara, bağlantı veya mesaj metni gerekli.")
        for ref in refs:
            rewards.add_pending(store, req.user_id, "Dolandırıcılık bildirimi", ref)
        if auto:
            for ref in refs:
                rewards.confirm(store, ref)
        return {"accepted": True, "refs": refs, "status": "credited" if auto else "pending_review",
                "message": "Teşekkürler! Bildiriminiz doğrulandığında puanınız hesabınıza geçecek."
                if not auto else "Teşekkürler! Bildiriminiz doğrulandı, puanınız hesabınıza eklendi.",
                "rewards": rewards.balance(store, req.user_id)}

    @app.get("/api/v1/admin/reports")
    def pending_reports() -> list[dict]:
        return store.query("SELECT ref, COUNT(DISTINCT user_id) AS reporters, MIN(created_at) AS first_report "
                           "FROM points WHERE status='pending' GROUP BY ref ORDER BY reporters DESC")

    @app.post("/api/v1/admin/reports/{ref}/verify")
    def verify_report(ref: str, req: schemas.VerifyRequest) -> dict:
        """Human-in-the-loop: an analyst confirms or rejects a crowd report."""
        if req.valid:
            n = rewards.confirm(store, ref)
            if ref.startswith("domain:"):
                store.execute("INSERT OR IGNORE INTO domain_blocklist VALUES (?,?,?)",
                              (ref.split(":", 1)[1], f"verified_by:{req.reviewer}", time.time()))
            if ref.startswith("campaign:"):
                store.execute("UPDATE campaigns SET confirmed=1 WHERE id=?", (int(ref.split(":", 1)[1]),))
            return {"ref": ref, "credited_reporters": n}
        rewards.reject(store, ref)
        return {"ref": ref, "rejected": True}

    @app.post("/api/v1/feedback")
    def feedback(req: schemas.FeedbackRequest) -> dict:
        if not store.one("SELECT 1 FROM analyses WHERE id=?", (req.analysis_id,)):
            raise HTTPException(404, "analysis not found")
        store.execute("INSERT INTO feedback VALUES (?,?,?,?)", (req.analysis_id, req.user_id, req.verdict, time.time()))
        return {"recorded": True, "message": "Geri bildiriminiz model iyileştirme kuyruğuna eklendi."}

    @app.get("/api/v1/campaigns")
    def campaigns(limit: int = 10) -> list[dict]:
        return camp.trending(store, limit)

    # ------------------------------------------------------------- calls
    @app.get("/api/v1/numbers/{number}")
    def number_reputation(number: str) -> dict:
        r = phone.reputation(store, number)
        return {"number": r.number.normalized, "kind": r.number.kind, "risk": r.risk, "level": r.level,
                "verified_name": r.verified_name, "reports": r.report_count, "unique_reporters": r.unique_reporters,
                "reasons": r.reasons}

    @app.post("/api/v1/calls/precheck")
    def call_precheck(req: schemas.CallPrecheckRequest) -> dict:
        """Called by the dialer (Android CallScreeningService / iOS Call Directory) before the phone rings."""
        r = phone.reputation(store, req.caller)
        action = "allow"
        reasons = list(r.reasons)
        if r.risk >= 0.7:
            action = "warn_high"
        elif r.risk >= 0.35:
            action = "warn"
        if req.user_id:
            allowed, why = family.child_call_allowed(store, req.user_id, req.caller)
            if not allowed:
                action, reasons = "block_child_mode", reasons + [why]
        announcement = None
        if req.user_id and family.is_elder(store, req.user_id) and action.startswith("warn"):
            announcement = ("Dikkat. Sizi arayan numara dolandırıcılık şüphesiyle bildirilmiştir. "
                            "Kimseye şifre, kod veya para vermeyin.")
        return {"number": r.number.normalized, "risk": r.risk, "level": r.level, "action": action,
                "verified_name": r.verified_name, "reasons": reasons, "operator_announcement": announcement}

    # ------------------------------------------------------------- family
    @app.post("/api/v1/family/circles")
    def new_circle(req: schemas.CircleRequest) -> dict:
        return {"circle_id": family.create_circle(store, req.name), "name": req.name}

    @app.post("/api/v1/family/circles/{circle_id}/members")
    def add_member(circle_id: int, req: schemas.MemberRequest) -> dict:
        try:
            return family.add_member(store, circle_id, req.user_id, req.display_name, req.role,
                                     req.share_alerts, req.allowlist)
        except KeyError:
            raise HTTPException(404, "circle not found")

    @app.get("/api/v1/family/circles/{circle_id}")
    def get_circle(circle_id: int) -> dict:
        circle = store.one("SELECT * FROM circles WHERE id=?", (circle_id,))
        if not circle:
            raise HTTPException(404, "circle not found")
        circle["members"] = family.members(store, circle_id)
        return circle

    @app.get("/api/v1/family/alerts/{user_id}")
    def get_alerts(user_id: str) -> list[dict]:
        return family.alerts_for(store, user_id)

    # ------------------------------------------------------- awareness & rewards
    @app.get("/api/v1/awareness/trends")
    def get_trends() -> list[dict]:
        return trends

    @app.get("/api/v1/awareness/quiz")
    def get_quiz(n: int = 5) -> list[dict]:
        picked = random.sample(quiz, k=min(max(n, 1), len(quiz)))
        return [{k: q[k] for k in ("id", "channel", "sender", "text")} for q in picked]

    @app.post("/api/v1/awareness/answer")
    def answer(req: schemas.QuizAnswer) -> dict:
        q = next((q for q in quiz if q["id"] == req.question_id), None)
        if not q:
            raise HTTPException(404, "question not found")
        correct = req.answer_is_scam == q["is_scam"]
        store.execute("INSERT INTO quiz_answers VALUES (?,?,?,?)", (req.user_id, q["id"], int(correct), time.time()))
        if correct:
            rewards.credit(store, req.user_id, rewards.QUIZ_POINTS, f"quiz:{q['id']}")
        return {"correct": correct, "is_scam": q["is_scam"], "explanation": q["explanation"],
                "points_awarded": rewards.QUIZ_POINTS if correct else 0}

    @app.post("/api/v1/actions")
    def action(req: schemas.ActionRequest) -> dict:
        store.event(req.user_id, req.kind)
        return {"recorded": True}

    @app.get("/api/v1/users/{user_id}/card")
    def card(user_id: str, days: int = 30) -> dict:
        return rewards.security_card(store, user_id, days)

    @app.get("/api/v1/rewards/catalog")
    def catalog() -> dict:
        return rewards.CATALOG

    @app.post("/api/v1/rewards/redeem")
    def redeem(req: schemas.RedeemRequest) -> dict:
        try:
            return rewards.redeem(store, req.user_id, req.item)
        except KeyError:
            raise HTTPException(404, "unknown reward")
        except ValueError:
            raise HTTPException(400, "Yetersiz puan")

    # ------------------------------------------------------------- metrics
    @app.get("/api/v1/metrics")
    def metrics() -> dict:
        rows = store.query("SELECT tier, latency_ms, risk FROM analyses")
        lat = sorted(r["latency_ms"] for r in rows if r["tier"] == "cloud")
        fb = store.query("SELECT verdict, COUNT(*) AS n FROM feedback GROUP BY verdict")
        total = len(rows)
        edge = sum(r["tier"] == "edge" for r in rows)
        offline = json.loads(EVAL_REPORT.read_text()) if EVAL_REPORT.exists() else None
        return {
            "runtime": {
                "analyses": total,
                "edge_cleared_ratio": round(edge / total, 3) if total else None,
                "cloud_latency_ms_p50": round(statistics.median(lat), 2) if lat else None,
                "cloud_latency_ms_p95": round(lat[int(0.95 * (len(lat) - 1))], 2) if lat else None,
                "feedback": {r["verdict"]: r["n"] for r in fb},
                "campaigns_tracked": store.one("SELECT COUNT(*) AS n FROM campaigns")["n"],
            },
            "offline_evaluation": offline,
        }

    # ------------------------------------------------------------- demo UI
    static = ROOT / "static"
    app.mount("/static", StaticFiles(directory=static), name="static")

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(static / "index.html")

    return app


app = create_app()
