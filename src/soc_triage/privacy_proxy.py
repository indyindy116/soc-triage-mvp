import json
import os

import httpx
from fastapi import FastAPI, Request, Response

from soc_triage.redactor import EnterpriseRedactor

proxy_app = FastAPI(title="SOC Privacy & Redaction LLM Proxy")

UPSTREAM_LLM_URL = os.getenv("UPSTREAM_LLM_URL", "https://openai.com")
UPSTREAM_API_KEY = os.getenv("LLM_API_KEY", "")


@proxy_app.post("/v1/chat/completions")
async def proxy_chat_completions(request: Request):
    body = await request.json()
    redactor = EnterpriseRedactor(use_ner=False)

    # 1. Scrub every message in the outbound prompt
    if "messages" in body:
        body["messages"] = redactor.redact_payload(body["messages"])

    # 2. Forward sanitized payload to upstream LLM provider
    headers = {
        "Authorization": request.headers.get("Authorization", f"Bearer {UPSTREAM_API_KEY}"),
        "Content-Type": "application/json",
    }

    async with httpx.AsyncClient(timeout=60.0) as client:
        upstream_resp = await client.post(
            f"{UPSTREAM_LLM_URL}/chat/completions",
            headers=headers,
            json=body,
        )

    if upstream_resp.status_code != 200:
        return Response(
            content=upstream_resp.content,
            status_code=upstream_resp.status_code,
            media_type="application/json",
        )

    # 3. Re-hydrate placeholders in the LLM response locally
    resp_data = upstream_resp.json()
    for choice in resp_data.get("choices", []):
        msg = choice.get("message", {})
        if msg.get("content"):
            msg["content"] = redactor.rehydrate_text(msg["content"])

    # Attach non-sensitive redaction telemetry header for SOC audit logs
    audit = json.dumps(redactor.audit_summary())
    return Response(
        content=json.dumps(resp_data),
        status_code=200,
        media_type="application/json",
        headers={"X-Privacy-Redaction-Audit": audit},
    )
