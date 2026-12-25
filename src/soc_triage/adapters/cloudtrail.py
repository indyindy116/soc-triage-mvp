import uuid
from typing import Any

from soc_triage.schemas import NormalizedAlert

HIGH_RISK_EVENTS = {
    "StopLogging",
    "DeleteTrail",
    "UpdateTrail",
    "CreateAccessKey",
    "AttachUserPolicy",
    "AttachRolePolicy",
    "PutUserPolicy",
    "ConsoleLogin",
    "DeactivateMFADevice",
}


def parse_cloudtrail_webhook(payload: dict[str, Any]) -> NormalizedAlert:
    # EventBridge wraps CloudTrail logs inside "detail"; direct logs send fields at top level
    record = payload.get("detail", payload)

    user_identity = record.get("userIdentity", {})
    session_issuer = user_identity.get("sessionContext", {}).get("sessionIssuer", {})

    # Extract email or ARN/username for the acting principal
    principal = (
        user_identity.get("userName")
        or session_issuer.get("userName")
        or user_identity.get("principalId")
        or ""
    )
    arn = user_identity.get("arn", "")
    user_email = principal if "@" in principal else None

    event_name = record.get("eventName", "UnknownCloudTrailEvent")
    event_source = (record.get("eventSource") or "cloudtrail").split(".")[0]
    error_code = record.get("errorCode")

    title = f"AWS {event_source}: {event_name}"
    if error_code:
        title += f" (Failed: {error_code})"

    # Determine severity based on high-risk IAM/logging actions or root usage
    severity = "medium"
    if user_identity.get("type") == "Root" or event_name in HIGH_RISK_EVENTS:
        severity = "high"
    if record.get("readOnly") is True and severity != "high":
        severity = "low"

    alert_id = record.get("eventID") or payload.get("id") or f"ct-{uuid.uuid4().hex[:12]}"

    return NormalizedAlert(
        alert_id=str(alert_id),
        source="AWS CloudTrail",
        title=title,
        severity=severity,
        user_email=user_email,
        user_id=arn or user_identity.get("principalId"),
        host_id=None,
        hostname=record.get("recipientAccountId"),
        src_ip=record.get("sourceIPAddress"),
        file_hash=None,
        raw_payload=payload,
    )
