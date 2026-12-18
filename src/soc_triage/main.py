from fastapi import FastAPI, HTTPException
from schemas import NormalizedAlert, TriageVerdict
from enrichment import enrich_alert
from agent import run_triage
from database import init_db, save_alert_state
import sqlite3, json

app = FastAPI(title="AI SOC Triage & Response Engine")

@app.on_event("startup")
def startup():
    init_db()

def execute_response_action(action: str, target: str | None) -> str:
    # Wire real CrowdStrike / Okta / Firewall containment APIs here
    return f"EXECUTED: {action} on target '{target}'"

@app.post("/webhook/alert")
async def ingest_alert(alert: NormalizedAlert):
    # 1. Enrich
    enrichment = await enrich_alert(alert)
    
    # 2. Triage with LLM
    verdict: TriageVerdict = await run_triage(alert, enrichment)

    # 3. Policy Gate: Auto-execute safe actions, gate destructive ones
    if verdict.recommended_action == "close_alert" and verdict.confidence >= 0.90:
        status = "auto_closed"
        execution_result = execute_response_action("close_alert", alert.alert_id)
    elif verdict.recommended_action in ["isolate_host", "revoke_user_session"]:
        status = "pending_approval"
        execution_result = "Awaiting human analyst approval (Slack/Teams notification sent)."
    else:
        status = "escalated"
        execution_result = "Routed to Tier-2 queue."

    # 4. Persist Audit Log
    save_alert_state(
        alert.alert_id,
        status,
        alert.model_dump(),
        enrichment,
        verdict.model_dump()
    )

    return {
        "alert_id": alert.alert_id,
        "status": status,
        "verdict": verdict,
        "action_status": execution_result
    }

@app.post("/alerts/{alert_id}/approve")
async def approve_action(alert_id: str):
    conn = sqlite3.connect("triage_audit.db")
    row = conn.execute("SELECT status, triage_verdict FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
    conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Alert not found")
    if row[0] != "pending_approval":
        raise HTTPException(status_code=400, detail=f"Alert is in '{row[0]}' state, not pending approval")

    verdict = json.loads(row[1])
    result = execute_response_action(verdict["recommended_action"], verdict["action_target"])
    
    conn = sqlite3.connect("triage_audit.db")
    conn.execute("UPDATE alerts SET status = 'remediated' WHERE alert_id = ?", (alert_id,))
    conn.commit()
    conn.close()

    return {"alert_id": alert_id, "status": "remediated", "execution_result": result}
