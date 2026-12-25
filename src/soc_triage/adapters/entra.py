import uuid
from typing import Any

from soc_triage.schemas import NormalizedAlert


def _map_entra_severity(risk_level: str | None, status_code: Any) -> str:
    level = (risk_level or "").lower()
    if level == "high":
        return "high"
    if level == "medium":
        return "medium"
    if level == "low":
        return "low"
    # Non-zero Entra sign-in errorCode indicates a failed/blocked auth attempt
    if status_code not in (None, 0, "0"):
        return "medium"
    return "low"


def parse_entra_webhook(payload: dict[str, Any]) -> NormalizedAlert:
    # Azure Monitor / Event Hub often wraps log entries in "records"[0] or "properties"
    if isinstance(payload.get("records"), list) and payload["records"]:
        entry = payload["records"][0]
    else:
        entry = payload

    props = entry.get("properties", entry)
    status = props.get("status", {})
    device_detail = props.get("deviceDetail", {})

    upn = (
        props.get("userPrincipalName")
        or props.get("userDisplayName")
        or entry.get("identity")
        or ""
    )
    user_email = upn if "@" in upn else None

    operation = (
        entry.get("operationName")
        or props.get("activityDisplayName")
        or props.get("riskEventType")
        or "Entra ID Sign-in / Audit Event"
    )
    app_name = props.get("appDisplayName")
    failure_reason = status.get("failureReason")

    title = f"Entra ID: {operation}"
    if app_name:
        title += f" ({app_name})"
    if failure_reason and failure_reason != "Other.":
        title += f" - {failure_reason}"

    risk_level = props.get("riskLevelDuringSignIn") or props.get("riskLevelAggregated") or props.get("riskLevel")
    severity = _map_entra_severity(risk_level, status.get("errorCode"))

    alert_id = (
        props.get("id")
        or props.get("correlationId")
        or f"entra-{uuid.uuid4().hex[:12]}"
    )

    return NormalizedAlert(
        alert_id=str(alert_id),
        source="Microsoft Entra ID",
        title=title,
        severity=severity,
        user_email=user_email,
        user_id=props.get("userId"),
        host_id=device_detail.get("deviceId"),
        hostname=device_detail.get("displayName"),
        src_ip=props.get("ipAddress") or entry.get("callerIpAddress"),
        file_hash=None,
        raw_payload=payload,
    )
