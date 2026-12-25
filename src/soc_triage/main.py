
from __future__ import annotations

import json
import sqlite3
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request

from soc_triage.adapters import normalize_vendor_payload
from soc_triage.agent import run_triage
from soc_triage.connectors import CrowdStrikeClient, OktaClient
from soc_triage.database import DB_PATH, init_db, save_alert_state
from soc_triage.enrichment import enrich_alert
from soc_triage.schemas import NormalizedAlert, TriageVerdict
from soc_triage.slack_bot import (
    post_resolution_followup,
    send_approval_card,
    verify_slack_signature,
)

okta_client = OktaClient()
cs_client = CrowdStrikeClient()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(title="AI SOC Triage & Response Engine", lifespan=lifespan)


async def execute_response_action(action: str, target: str | None) -> str:
    if action == "close_alert":
        return f"EXECUTED: Closed alert '{target}'"
    if not target:
        return f"SKIPPED: No target provided for '{action}'"
    if action == "revoke_user_session":
        return await okta_client.revoke_user_sessions(target)
    if action == "isolate_host":
        return await cs_client.contain_host(target)
    return f"EXECUTED: {action} on target '{target}'"


@app.get("/webhook/vendor/okta")
async def verify_okta_event_hook(x_okta_verification_challenge: str = Header(default="")):
    """Required one-time verification handshake when registering an Okta Event Hook."""
    return {"verification": x_okta_verification_challenge}

@app.post("/webhook/vendor/{vendor}")
async def ingest_vendor_webhook(vendor: str, request: Request) -> dict[str, Any]:
    """Ingest raw vendor JSON webhooks (crowdstrike, okta, splunk) and route through triage."""
    raw_payload = await request.json()
    try:
        normalized_alert = normalize_vendor_payload(vendor, raw_payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    # Reuse the exact same enrichment -> LLM triage -> HITL policy pipeline
    return await ingest_alert(normalized_alert)


@app.get("/health")
async def health_check() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/webhook/alert")
async def ingest_alert(alert: NormalizedAlert) -> dict[str, Any]:
    # 1. Deterministic enrichment (VirusTotal, Okta, CrowdStrike)
    enrichment = await enrich_alert(alert)

    # 2. Structured LLM triage reasoning (with PII/secret redaction)
    verdict: TriageVerdict = await run_triage(alert, enrichment)

    # 3. Policy Gate: Auto-execute low-risk actions; gate destructive containment
    if verdict.recommended_action == "close_alert" and verdict.confidence >= 0.90:
        status = "auto_closed"
        execution_result = await execute_response_action("close_alert", alert.alert_id)
    elif verdict.recommended_action in ["isolate_host", "revoke_user_session"]:
        status = "pending_approval"
        slack_resp = await send_approval_card(alert, verdict)
        if slack_resp.get("status") == "skipped":
            execution_result = "Pending human approval (Slack not configured; use /alerts/{id}/approve)."
        else:
            execution_result = "Slack Block Kit approval card dispatched."
    else:
        status = "escalated"
        execution_result = "Routed to Tier-2 analyst queue."

    # 4. Persist full audit trail
    save_alert_state(
        alert.alert_id,
        status,
        alert.model_dump(),
        enrichment,
        verdict.model_dump(),
    )

    return {
        "alert_id": alert.alert_id,
        "status": status,
        "verdict": verdict,
        "action_status": execution_result,
    }


@app.post("/alerts/{alert_id}/approve")
async def approve_alert_via_api(alert_id: str) -> dict[str, Any]:
    """Direct REST approval endpoint for local testing or internal UI integration."""
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute(
        "SELECT status, triage_verdict FROM alerts WHERE alert_id = ?", (alert_id,)
    ).fetchone()

    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail=f"Alert '{alert_id}' not found")
    if row[0] != "pending_approval":
        conn.close()
        raise HTTPException(
            status_code=400,
            detail=f"Alert '{alert_id}' is in '{row[0]}' state, not pending approval",
        )

    verdict = json.loads(row[1])
    result = await execute_response_action(
        verdict["recommended_action"], verdict.get("action_target")
    )

    conn.execute("UPDATE alerts SET status = 'remediated' WHERE alert_id = ?", (alert_id,))
    conn.commit()
    conn.close()

    return {
        "alert_id": alert_id,
        "status": "remediated",
        "execution_result": result,
    }


@app.post("/slack/interactions")
async def handle_slack_interaction(request: Request) -> dict[str, Any]:
    raw_body = await request.body()
    ts = request.headers.get("X-Slack-Request-Timestamp", "0")
    sig = request.headers.get("X-Slack-Signature", "")

    if not verify_slack_signature(ts, sig, raw_body):
        raise HTTPException(status_code=401, detail="Invalid Slack request signature")

    form_data = await request.form()
    payload = json.loads(form_data["payload"])
    action = payload["actions"][0]
    alert_id = action["value"]
    analyst = payload.get("user", {}).get("username", "unknown_analyst")
    channel_id = payload.get("channel", {}).get("id", "")
    message_ts = payload.get("message", {}).get("ts", "")

    conn = sqlite3.connect(DB_PATH)
    row = conn.execute(
        "SELECT status, triage_verdict FROM alerts WHERE alert_id = ?", (alert_id,)
    ).fetchone()

    if not row:
        conn.close()
        return {"text": f"Alert `{alert_id}` not found in audit database."}

    if row[0] != "pending_approval":
        conn.close()
        return {
            "replace_original": False,
            "text": f"Alert `{alert_id}` was already processed (current status: `{row[0]}`).",
        }

    if action["action_id"] == "approve_remediation":
        verdict = json.loads(row[1])
        result = await execute_response_action(
            verdict["recommended_action"], verdict.get("action_target")
        )
        conn.execute("UPDATE alerts SET status = 'remediated' WHERE alert_id = ?", (alert_id,))
        conn.commit()
        conn.close()

        summary = f"Approved by @{analyst}: {result}"
        await post_resolution_followup(channel_id, message_ts, summary)
        return {"replace_original": True, "text": summary}

    conn.execute(
        "UPDATE alerts SET status = 'rejected_escalated' WHERE alert_id = ?", (alert_id,)
    )
    conn.commit()
    conn.close()

    summary = f"Rejected by @{analyst}. Alert `{alert_id}` escalated to Tier-2."
    await post_resolution_followup(channel_id, message_ts, summary)
    return {"replace_original": True, "text": summary}

