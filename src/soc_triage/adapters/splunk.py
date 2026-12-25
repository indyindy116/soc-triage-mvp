import uuid
from typing import Any

from soc_triage.schemas import NormalizedAlert


def _map_splunk_severity(urgency: str | None) -> str:
    val = (urgency or "").lower()
    if val in {"informational", "low"}:
        return "low"
    if val in {"medium", "high", "critical"}:
        return val
    return "medium"

def parse_splunk_webhook(payload: dict[str, Any]) -> NormalizedAlert:
    result = payload.get("result", payload)

    alert_id = (
        payload.get("sid")
        or result.get("event_id")
        or f"splunk-{uuid.uuid4().hex[:12]}"
    )

    user_val = result.get("user") or result.get("src_user") or result.get("user_email")
    user_email = user_val if user_val and "@" in str(user_val) else None

    return NormalizedAlert(
        alert_id=str(alert_id),
        source="Splunk",
        title=payload.get("search_name") or result.get("rule_name") or "Splunk Notable Alert",
        severity=_map_splunk_severity(result.get("urgency") or result.get("severity")),
        user_email=user_email,
        user_id=result.get("user_id"),
        host_id=result.get("host_id") or result.get("agent_id"),
        hostname=result.get("host") or result.get("dest") or result.get("dvc"),
        src_ip=result.get("src_ip") or result.get("src") or result.get("clientip"),
        file_hash=result.get("file_hash") or result.get("sha256") or result.get("md5"),
        raw_payload=payload,
    )
