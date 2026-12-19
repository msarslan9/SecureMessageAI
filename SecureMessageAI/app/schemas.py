from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

Channel = Literal["sms", "whatsapp", "email", "call", "other"]


class AnalyzeRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=5000, examples=["HGS geçiş ücretiniz ödenmedi: ptt-hgs-odeme.com"])
    sender: str | None = Field(None, examples=["+905321234567", "TURKCELL"])
    channel: Channel = "sms"
    user_id: str | None = None
    sender_in_contacts: bool = False
    deep: bool = Field(False, description="Skip the edge pre-filter and always run the full analysis.")


class UrlRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2000)


class ReportRequest(BaseModel):
    user_id: str
    channel: Channel = "sms"
    analysis_id: int | None = None
    text: str | None = Field(None, max_length=5000)
    number: str | None = None
    url: str | None = None
    category: str = "fraud"


class VerifyRequest(BaseModel):
    valid: bool
    reviewer: str = "analyst"


class FeedbackRequest(BaseModel):
    analysis_id: int
    user_id: str | None = None
    verdict: Literal["correct", "false_positive", "missed_scam"]


class CallPrecheckRequest(BaseModel):
    caller: str
    user_id: str | None = None


class ActionRequest(BaseModel):
    user_id: str
    kind: Literal["link_blocked", "spam_deleted", "message_ignored"]


class CircleRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=80)


class MemberRequest(BaseModel):
    user_id: str
    display_name: str
    role: Literal["guardian", "member", "elder", "child"] = "member"
    share_alerts: bool = True
    allowlist: list[str] = []


class QuizAnswer(BaseModel):
    user_id: str
    question_id: str
    answer_is_scam: bool


class RedeemRequest(BaseModel):
    user_id: str
    item: str
