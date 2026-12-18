import hashlib
import hmac
import os
import time
from typing import Any, Dict

import httpx

from soc_triage.schemas import NormalizedAlert, TriageVerdict

SLACK_BOT_TOKEN = os.getenv("SLACK_BOT_TOKEN", "")
SLACK_CHANNEL_ID = os.getenv("SLACK_CHANNEL_ID", "")
SLACK_SIGNING_SECRET = os.getenv("SLACK_SIGNING_SECRET", "")


def verify_slack_signature(timestamp: str, signature: str, raw_body: bytes) -> bool:
    """Verify incoming Slack webhook requests using HMAC-SHA256 and replay protection."""
    if not SLACK_SIGNING_SECRET:
        # Allow local testing when signing secret is not configured
        return True

    try:
        req_ts = int(timestamp)
    except (TypeError, ValueError):
        return False

    # Reject requests older than 5 minutes to prevent replay attacks
    if abs(time.time() - req_ts) > 60 * 5:
        return False

    basestring = f"v0:{timestamp}:{raw_body.decode('utf-8')}".encode("utf-8")
    computed_sig = "v0=" + hmac.new(
        SLACK_SIGNING_SECRET.encode("utf-8"),
        basestring,
        hashlib.sha256,
    ).hexdigest()

    return hmac.compare_digest(computed_sig, signature)


def build_approval_blocks(alert: NormalizedAlert, verdict: TriageVerdict) -> list[Dict[str, Any]]:
    """Construct a structured Slack Block Kit interactive message for analyst review."""
    mitre_label = verdict.mitre_tactic or "Unmapped"
    target_label = verdict.action_target or "N/A"

    return [
        {
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": f"SOC Containment Approval: {alert.title}"[:150],
                "emoji": True,
            },
        },
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": f"*Alert ID:*\n`{alert.alert_id}`"},
                {
                    "type": "mrkdwn",
                    "text": f"*Source / Severity:*\n{alert.source} ({alert.severity.upper()})",
                },
                {
                    "type": "mrkdwn",
                    "text": f"*AI Verdict (Confidence):*\n`{verdict.verdict}` ({verdict.confidence:.0%})",
                },
                {
                    "type": "mrkdwn",
                    "text": f"*MITRE ATT&CK Tactic:*\n{mitre_label}",
                },
                {
                    "type": "mrkdwn",
                    "text": f"*Proposed Action:*\n`{verdict.recommended_action}`",
                },
                {
                    "type": "mrkdwn",
                    "text": f"*Action Target:*\n`{target_label}`",
                },
            ],
        },
        {"type": "divider"},
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": f"*AI Investigation Summary:*\n{verdict.reasoning}",
            },
        },
        {
            "type": "actions",
            "block_id": f"hitl_actions_{alert.alert_id}",
            "elements": [
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "Approve & Execute", "emoji": True},
                    "style": "danger",
                    "action_id": "approve_remediation",
                    "value": alert.alert_id,
                    "confirm": {
                        "title": {"type": "plain_text", "text": "Confirm Containment Action"},
                        "text": {
                            "type": "mrkdwn",
                            "text": (
                                f"Execute `{verdict.recommended_action}` on `{target_label}`? "
                                "This will take effect immediately."
                            ),
                        },
                        "confirm": {"type": "plain_text", "text": "Yes, Execute"},
                        "deny": {"type": "plain_text", "text": "Cancel"},
                    },
                },
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "Reject / Escalate", "emoji": True},
                    "action_id": "reject_remediation",
                    "value": alert.alert_id,
                },
            ],
        },
    ]


async def send_approval_card(alert: NormalizedAlert, verdict: TriageVerdict) -> dict:
    """Post an interactive HITL approval card to the configured SOC Slack channel."""
    if not SLACK_BOT_TOKEN or not SLACK_CHANNEL_ID:
        return {"status": "skipped", "reason": "SLACK_BOT_TOKEN or SLACK_CHANNEL_ID not configured"}

    blocks = build_approval_blocks(alert, verdict)

    async with httpx.AsyncClient(timeout=10.0) as client:
        try:
            resp = await client.post(
                "https://slack.com",
                headers={
                    "Authorization": f"Bearer {SLACK_BOT_TOKEN}",
                    "Content-Type": "application/json",
                },
                json={
                    "channel": SLACK_CHANNEL_ID,
                    "text": f"Approval required for alert {alert.alert_id}: {alert.title}",
                    "blocks": blocks,
                },
            )
            resp.raise_for_status()
            return resp.json()
        except httpx.HTTPError as exc:
            return {"status": "error", "detail": f"Failed to send Slack message: {str(exc)}"}


async def post_resolution_followup(channel_id: str, thread_ts: str, message: str) -> dict:
    """Post an audit trail reply in the original alert thread after analyst action."""
    if not SLACK_BOT_TOKEN or not channel_id or not thread_ts:
        return {"status": "skipped", "reason": "Missing Slack token or thread metadata"}

    async with httpx.AsyncClient(timeout=10.0) as client:
        try:
            resp = await client.post(
                "https://slack.com",
                headers={
                    "Authorization": f"Bearer {SLACK_BOT_TOKEN}",
                    "Content-Type": "application/json",
                },
                json={
                    "channel": channel_id,
                    "thread_ts": thread_ts,
                    "text": message,
                },
            )
            resp.raise_for_status()
            return resp.json()
        except httpx.HTTPError as exc:
            return {"status": "error", "detail": f"Failed to post Slack thread reply: {str(exc)}"}
