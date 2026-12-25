import uuid
from typing import Any

from soc_triage.schemas import NormalizedAlert


def _map_cs_severity(severity_val: Any) -> str:
    if isinstance(severity_val, str):
        val = severity_val.lower()
        if val in {"low", "medium", "high", "critical"}:
            return val
    # CrowdStrike numeric severity typically ranges 0-100
    try:
        score = int(severity_val)
        if score >= 80:
            return "critical"
        if score >= 60:
            return "high"
        if score >= 40:
            return "medium"
    except (TypeError, ValueError):
        pass
    return "medium"

def parse_crowdstrike_webhook(payload: dict[str, Any]) -> NormalizedAlert:
    # Falcon workflows often wrap the event under "event" or send top-level fields
    event = payload.get("event", payload)
    device = event.get("device", {})

    alert_id = (
        event.get("composite_id")
        or event.get("detection_id")
        or f"cs-{uuid.uuid4().hex[:12]}"
    )

    return NormalizedAlert(
        alert_id=str(alert_id),
        source="CrowdStrike",
        title=event.get("name") or event.get("tactic") or "CrowdStrike Endpoint Detection",
        severity=_map_cs_severity(event.get("severity_name") or event.get("severity")),
        user_email=event.get("user_name") if "@" in str(event.get("user_name", "")) else None,
        user_id=event.get("user_id"),
        host_id=event.get("aid") or device.get("device_id"),
        hostname=event.get("hostname") or device.get("hostname"),
        src_ip=event.get("external_ip") or device.get("external_ip") or event.get("local_ip"),
        file_hash=event.get("sha256") or event.get("md5"),
        raw_payload=payload,
    )
