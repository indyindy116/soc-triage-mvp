from pydantic import BaseModel, Field
from typing import List, Optional, Literal

class NormalizedAlert(BaseModel):
    alert_id: str
    source: str  # e.g., "CrowdStrike", "Splunk", "Okta"
    title: str
    severity: Literal["low", "medium", "high", "critical"]
    user_email: Optional[str] = None
    src_ip: Optional[str] = None
    file_hash: Optional[str] = None
    raw_payload: dict

class TriageVerdict(BaseModel):
    verdict: Literal["true_positive", "benign_positive", "false_positive", "needs_investigation"]
    confidence: float = Field(..., ge=0.0, le=1.0)
    mitre_tactic: Optional[str] = None
    reasoning: str
    recommended_action: Literal["close_alert", "isolate_host", "revoke_user_session", "escalate_to_tier2"]
    action_target: Optional[str] = None
