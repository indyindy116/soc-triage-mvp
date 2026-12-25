import uuid
from typing import Any

from soc_triage.schemas import NormalizedAlert


def _map_okta_severity(okta_severity: str | None) -> str:
    mapping = {
        "DEBUG": "low",
        "INFO": "low",
        "WARN": "medium",
        "ERROR": "high",
    }
    return mapping.get((okta_severity or "").upper(), "medium")

def parse_okta_webhook(payload: dict[str, Any]) -> NormalizedAlert:
    # Okta Event Hooks deliver events inside data.events[0]
    events = payload.get("data", {}).get("events", [])
    event = events[0] if events else payload

    actor = event.get("actor", {})
    client_info = event.get("client", {})
    outcome = event.get("outcome", {})

    actor_alt_id = actor.get("alternateId", "")
    user_email = actor_alt_id if "@" in actor_alt_id else None

    alert_id = event.get("uuid") or f"okta-{uuid.uuid4().hex[:12]}"
    event_type = event.get("eventType", "okta.security.event")
    display_msg = event.get("displayMessage") or event_type
    reason = outcome.get("reason")
    title = f"{display_msg} ({reason})" if reason else display_msg

    # Elevate severity if authentication/MFA failed or suspicious activity was flagged
    severity = _map_okta_severity(event.get("severity"))
    if "threat" in event_type.lower() or "suspicious" in event_type.lower():
        severity = "high"

    return NormalizedAlert(
        alert_id=str(alert_id),
        source="Okta",
        title=title,
        severity=severity,
        user_email=user_email,
        user_id=actor.get("id"),
        host_id=None,
        hostname=None,
        src_ip=client_info.get("ipAddress"),
        file_hash=None,
        raw_payload=payload,
    )
