from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class NormalizedAlert(BaseModel):
    alert_id: str
    source: str  # e.g., "CrowdStrike", "Splunk", "Okta"
    title: str
    severity: Literal["low", "medium", "high", "critical"]
    user_email: str | None = None
    src_ip: str | None = None
    file_hash: str | None = None
    host_id: str | None = None
    user_id: str | None = None
    hostname: str | None = None
    raw_payload: dict

class TriageVerdict(BaseModel):
    verdict: Literal["true_positive", "benign_positive", "false_positive", "needs_investigation"]
    confidence: float = Field(..., ge=0.0, le=1.0)
    mitre_tactic: str| None = None
    reasoning: str
    recommended_action: Literal["close_alert", "isolate_host", "revoke_user_session", "escalate_to_tier2"]
    action_target: str | None = None
