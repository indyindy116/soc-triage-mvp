from __future__ import annotations

import json
import os

from openai import AsyncOpenAI

from soc_triage.schemas import NormalizedAlert, TriageVerdict

# Swap base_url and api_key for local vLLM/Ollama or hosted open-weight endpoints
client = AsyncOpenAI(
    api_key=os.getenv("LLM_API_KEY", "your-api-key"),
    base_url=os.getenv("LLM_BASE_URL", "https://openai.com")
)

SYSTEM_PROMPT = """
You are a Tier-2 SOC Analyst AI. Analyze the normalized security alert and deterministic enrichment data.
Rules:
1. Base your verdict strictly on the provided evidence.
2. Recommend 'close_alert' ONLY if confidence >= 0.90 and verdict is 'false_positive' or 'benign_positive'.
3. Recommend 'revoke_user_session' or 'isolate_host' for high-confidence true positives.
4. If evidence is ambiguous, choose 'needs_investigation' and 'escalate_to_tier2'.
"""

async def run_triage(alert: NormalizedAlert, enrichment: dict) -> TriageVerdict:
    user_content = json.dumps({
        "alert": alert.model_dump(exclude={"raw_payload"}),
        "enrichment": enrichment
    }, indent=2)

    response = await client.beta.chat.completions.parse(
        model=os.getenv("TRIAGE_MODEL", "gpt-4o-mini"),
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_content}
        ],
        response_format=TriageVerdict,
        temperature=0.0
    )
    return response.choices[0].message.parsed
