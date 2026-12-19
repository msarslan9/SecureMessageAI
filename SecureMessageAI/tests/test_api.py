import pytest
from fastapi.testclient import TestClient

from app.main import create_app

SCAM = "HGS: 127,50 TL geçiş ücretiniz ödenmedi. Ceza yemeden ptt-hgs-odeme.com adresinden ödeyin."


@pytest.fixture()
def client():
    return TestClient(create_app(":memory:"))


def test_analyze_endpoint(client):
    r = client.post("/api/v1/analyze", json={"text": SCAM, "sender": "+905551234567", "user_id": "ayse"})
    body = r.json()
    assert r.status_code == 200
    assert body["level"] == "KRİTİK" and body["analysis_id"] and body["campaign"]["new"]


def test_family_circle_gets_privacy_preserving_alert(client):
    cid = client.post("/api/v1/family/circles", json={"name": "Yılmaz Ailesi"}).json()["circle_id"]
    client.post(f"/api/v1/family/circles/{cid}/members", json={"user_id": "babaanne", "display_name": "Babaanne", "role": "elder"})
    client.post(f"/api/v1/family/circles/{cid}/members", json={"user_id": "melek", "display_name": "Melek", "role": "guardian"})
    client.post("/api/v1/analyze", json={"text": SCAM, "sender": "+905551234567", "user_id": "babaanne"})
    alerts = client.get("/api/v1/family/alerts/melek").json()
    assert alerts and "Babaanne" in alerts[0]["message"]
    assert "ptt-hgs" not in alerts[0]["message"]  # message content is never shared


def test_same_campaign_on_two_relatives_triggers_family_campaign_alert(client):
    cid = client.post("/api/v1/family/circles", json={"name": "Aile"}).json()["circle_id"]
    for uid, role in (("anne", "guardian"), ("baba", "member"), ("dede", "elder")):
        client.post(f"/api/v1/family/circles/{cid}/members", json={"user_id": uid, "display_name": uid, "role": role})
    client.post("/api/v1/analyze", json={"text": SCAM, "sender": "+905551234567", "user_id": "baba"})
    client.post("/api/v1/analyze", json={"text": SCAM.replace("127,50", "49,90"), "sender": "+905559876543",
                                         "channel": "whatsapp", "user_id": "dede"})
    kinds = {a["kind"] for a in client.get("/api/v1/family/alerts/anne").json()}
    assert "family_campaign" in kinds


def test_reports_are_credited_only_after_confirmation(client):
    text = "Kampanya: 20 GB hediye internet için kodunuzu bu numaraya gönderin"
    r = client.post("/api/v1/report", json={"user_id": "u1", "text": text}).json()
    assert r["status"] == "pending_review" and r["rewards"]["points"] == 0
    client.post("/api/v1/report", json={"user_id": "u2", "text": text})
    client.post("/api/v1/report", json={"user_id": "u3", "text": text})  # 3rd independent reporter confirms
    assert client.get("/api/v1/users/u1/card").json()["rewards"]["points"] == 10


def test_analyst_verification_adds_domain_to_blocklist(client):
    client.post("/api/v1/report", json={"user_id": "u9", "url": "https://yeni-tuzak.com/giris"})
    client.post("/api/v1/admin/reports/domain:yeni-tuzak.com/verify", json={"valid": True})
    r = client.post("/api/v1/analyze/url", json={"url": "yeni-tuzak.com"}).json()
    assert r["verdict"] == "malicious"


def test_call_precheck_child_mode_and_elder_announcement(client):
    cid = client.post("/api/v1/family/circles", json={"name": "Aile"}).json()["circle_id"]
    client.post(f"/api/v1/family/circles/{cid}/members",
                json={"user_id": "cocuk", "display_name": "Ece", "role": "child", "allowlist": ["0532 111 22 33"]})
    client.post(f"/api/v1/family/circles/{cid}/members", json={"user_id": "dede", "display_name": "Dede", "role": "elder"})
    assert client.post("/api/v1/calls/precheck", json={"caller": "05321112233", "user_id": "cocuk"}).json()["action"] == "allow"
    assert client.post("/api/v1/calls/precheck", json={"caller": "05329999999", "user_id": "cocuk"}).json()["action"] == "block_child_mode"
    for u in ("a", "b", "c", "d"):
        client.post("/api/v1/report", json={"user_id": u, "number": "+44 7700 900123"})
    res = client.post("/api/v1/calls/precheck", json={"caller": "+447700900123", "user_id": "dede"}).json()
    assert res["action"] == "warn_high" and res["operator_announcement"]


def test_quiz_and_security_card(client):
    q = client.get("/api/v1/awareness/quiz?n=3").json()
    assert len(q) == 3 and "is_scam" not in q[0]
    r = client.post("/api/v1/awareness/answer", json={"user_id": "z", "question_id": "q1", "answer_is_scam": True}).json()
    assert r["correct"] and r["points_awarded"] == 2
    client.post("/api/v1/analyze", json={"text": "Akşam görüşürüz", "user_id": "z"})
    client.post("/api/v1/actions", json={"user_id": "z", "kind": "spam_deleted"})
    card = client.get("/api/v1/users/z/card").json()
    assert card["checked_on_device"] == 1 and card["spam_deleted"] == 1 and card["co2_saved_grams"] > 0


def test_feedback_and_metrics(client):
    aid = client.post("/api/v1/analyze", json={"text": SCAM}).json()["analysis_id"]
    assert client.post("/api/v1/feedback", json={"analysis_id": aid, "verdict": "correct"}).status_code == 200
    m = client.get("/api/v1/metrics").json()["runtime"]
    assert m["analyses"] == 1 and m["feedback"] == {"correct": 1}


def test_demo_page_served(client):
    assert client.get("/").status_code == 200
