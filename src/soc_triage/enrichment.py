import httpx
from schemas import NormalizedAlert

async def enrich_alert(alert: NormalizedAlert) -> dict:
    enrichment = {"ip_intel": None, "user_context": None}

    # 1. Mock/Real IP Reputation Lookup (Replace with AbuseIPDB / VirusTotal API)
    if alert.src_ip:
        # Example: Flag known test malicious IP or query external API
        if alert.src_ip.startswith("185.220."):
            enrichment["ip_intel"] = {"ip": alert.src_ip, "reputation": "malicious", "abuse_score": 95, "tags": ["tor-exit-node"]}
        else:
            enrichment["ip_intel"] = {"ip": alert.src_ip, "reputation": "clean", "abuse_score": 0}

    # 2. Mock/Real Identity Context Lookup (Replace with Okta / Entra ID API)
    if alert.user_email:
        enrichment["user_context"] = {
            "email": alert.user_email,
            "department": "Engineering",
            "is_privileged": alert.user_email.startswith("admin"),
            "recent_impossible_travel": False
        }

    return enrichment
