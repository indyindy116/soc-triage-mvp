import os
import httpx


class VirusTotalClient:
    """Async client for VirusTotal v3 IP and file hash reputation lookups."""

    def __init__(self):
        self.api_key = os.getenv("VT_API_KEY", "")
        self.base_url = "https://virustotal.com"

    def _headers(self) -> dict:
        return {"x-apikey": self.api_key, "Accept": "application/json"}

    async def get_ip_report(self, ip: str) -> dict:
        if not self.api_key:
            return {"status": "skipped", "reason": "VT_API_KEY not set"}

        async with httpx.AsyncClient(timeout=10.0) as client:
            try:
                resp = await client.get(
                    f"{self.base_url}/ip_addresses/{ip}",
                    headers=self._headers(),
                )
                if resp.status_code == 404:
                    return {"ip": ip, "status": "not_found"}
                resp.raise_for_status()

                attrs = resp.json().get("data", {}).get("attributes", {})
                stats = attrs.get("last_analysis_stats", {})
                return {
                    "ip": ip,
                    "as_owner": attrs.get("as_owner"),
                    "country": attrs.get("country"),
                    "malicious_votes": stats.get("malicious", 0),
                    "suspicious_votes": stats.get("suspicious", 0),
                    "harmless_votes": stats.get("harmless", 0),
                }
            except httpx.HTTPError as exc:
                return {"ip": ip, "error": f"VirusTotal IP lookup failed: {str(exc)}"}

    async def get_file_report(self, file_hash: str) -> dict:
        if not self.api_key:
            return {"status": "skipped", "reason": "VT_API_KEY not set"}

        async with httpx.AsyncClient(timeout=10.0) as client:
            try:
                resp = await client.get(
                    f"{self.base_url}/files/{file_hash}",
                    headers=self._headers(),
                )
                if resp.status_code == 404:
                    return {"hash": file_hash, "status": "not_found"}
                resp.raise_for_status()

                attrs = resp.json().get("data", {}).get("attributes", {})
                stats = attrs.get("last_analysis_stats", {})
                return {
                    "hash": file_hash,
                    "meaningful_name": attrs.get("meaningful_name"),
                    "malicious_votes": stats.get("malicious", 0),
                    "suspicious_votes": stats.get("suspicious", 0),
                    "harmless_votes": stats.get("harmless", 0),
                }
            except httpx.HTTPError as exc:
                return {"hash": file_hash, "error": f"VirusTotal hash lookup failed: {str(exc)}"}


class OktaClient:
    """Async client for Okta user enrichment and session revocation."""

    def __init__(self):
        self.domain = os.getenv("OKTA_DOMAIN", "").rstrip("/")
        self.api_token = os.getenv("OKTA_API_TOKEN", "")

    def _headers(self) -> dict:
        return {
            "Authorization": f"SSWS {self.api_token}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    async def get_user_context(self, email_or_id: str) -> dict:
        if not self.domain or not self.api_token:
            return {"status": "skipped", "reason": "Okta credentials not configured"}

        async with httpx.AsyncClient(timeout=10.0) as client:
            try:
                resp = await client.get(
                    f"{self.domain}/api/v1/users/{email_or_id}",
                    headers=self._headers(),
                )
                if resp.status_code == 404:
                    return {"user": email_or_id, "status": "not_found"}
                resp.raise_for_status()

                data = resp.json()
                profile = data.get("profile", {})
                return {
                    "okta_user_id": data.get("id"),
                    "status": data.get("status"),
                    "email": profile.get("email"),
                    "department": profile.get("department"),
                    "title": profile.get("title"),
                    "manager": profile.get("manager"),
                }
            except httpx.HTTPError as exc:
                return {"user": email_or_id, "error": f"Okta user lookup failed: {str(exc)}"}

    async def revoke_user_sessions(self, okta_user_id: str) -> str:
        if not self.domain or not self.api_token:
            return f"DRY_RUN: Would revoke Okta sessions for {okta_user_id} (credentials missing)"

        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.delete(
                f"{self.domain}/api/v1/users/{okta_user_id}/sessions",
                headers=self._headers(),
            )
            resp.raise_for_status()
            return f"EXECUTED: Okta active sessions revoked for user {okta_user_id}"


class CrowdStrikeClient:
    """Async client for CrowdStrike Falcon OAuth2 auth, host context, and network containment."""

    def __init__(self):
        self.base_url = os.getenv("CS_BASE_URL", "https://crowdstrike.com").rstrip("/")
        self.client_id = os.getenv("CS_CLIENT_ID", "")
        self.client_secret = os.getenv("CS_CLIENT_SECRET", "")

    async def _get_token(self, client: httpx.AsyncClient) -> str:
        resp = await client.post(
            f"{self.base_url}/oauth2/token",
            data={
                "client_id": self.client_id,
                "client_secret": self.client_secret,
            },
        )
        resp.raise_for_status()
        return resp.json()["access_token"]

    async def get_device_details(self, device_id: str) -> dict:
        if not self.client_id or not self.client_secret:
            return {"status": "skipped", "reason": "CrowdStrike credentials not configured"}

        async with httpx.AsyncClient(timeout=15.0) as client:
            try:
                token = await self._get_token(client)
                resp = await client.post(
                    f"{self.base_url}/devices/entities/devices/v2",
                    headers={"Authorization": f"Bearer {token}"},
                    json={"ids": [device_id]},
                )
                resp.raise_for_status()
                resources = resp.json().get("resources", [])
                if not resources:
                    return {"device_id": device_id, "status": "not_found"}

                host = resources[0]
                return {
                    "device_id": device_id,
                    "hostname": host.get("hostname"),
                    "os_version": host.get("os_version"),
                    "platform_name": host.get("platform_name"),
                    "containment_status": host.get("status"),
                    "tags": host.get("tags", []),
                }
            except httpx.HTTPError as exc:
                return {"device_id": device_id, "error": f"CrowdStrike device lookup failed: {str(exc)}"}

    async def contain_host(self, device_id: str) -> str:
        if not self.client_id or not self.client_secret:
            return f"DRY_RUN: Would network-contain CrowdStrike host {device_id} (credentials missing)"

        async with httpx.AsyncClient(timeout=15.0) as client:
            token = await self._get_token(client)
            resp = await client.post(
                f"{self.base_url}/devices/entities/devices-actions/v2?action_name=contain",
                headers={"Authorization": f"Bearer {token}"},
                json={"ids": [device_id]},
            )
            resp.raise_for_status()
            return f"EXECUTED: CrowdStrike network containment triggered for host {device_id}"
