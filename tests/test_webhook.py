from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from soc_triage.main import app
from soc_triage.schemas import TriageVerdict

client = TestClient(app)

@patch("soc_triage.main.send_approval_card", new_callable=AsyncMock)
@patch("soc_triage.main.run_triage", new_callable=AsyncMock)
@patch("soc_triage.main.enrich_alert", new_callable=AsyncMock)
def test_high_risk_alert_triggers_hitl_gate(mock_enrich, mock_triage, mock_slack):
    mock_enrich.return_value = {"ip_intel": {"malicious_votes": 12}}
    mock_triage.return_value = TriageVerdict(
        verdict="true_positive",
        confidence=0.96,
        mitre_tactic="Initial Access",
        reasoning="Login from known malicious IP without MFA.",
        recommended_action="revoke_user_session",
        action_target="00u123456789"
    )

    with TestClient(app) as test_client:
        response = test_client.post(
            "/webhook/alert",
            json={
                "alert_id": "ALT-TEST-01",
                "source": "Okta",
                "title": "Suspicious Admin Login",
                "severity": "high",
                "user_email": "admin@company.com",
                "src_ip": "185.220.101.4",
                "raw_payload": {"mfa": False}
            }
        )

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "pending_approval"
    mock_slack.assert_awaited_once()
