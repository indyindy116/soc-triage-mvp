from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from soc_triage.adapters import normalize_vendor_payload
from soc_triage.main import app
from soc_triage.schemas import TriageVerdict


def test_crowdstrike_adapter():
    raw_payload = {
        "event": {
            "composite_id": "cs-det-1001",
            "name": "Suspicious PowerShell Encoded Command",
            "severity": 85,
            "user_name": "jdoe@company.com",
            "user_id": "u-991",
            "aid": "dev-abc-123",
            "hostname": "prod-win-01.internal",
            "external_ip": "185.220.101.4",
            "sha256": "a" * 64,
        }
    }

    alert = normalize_vendor_payload("crowdstrike", raw_payload)

    assert alert.alert_id == "cs-det-1001"
    assert alert.source == "CrowdStrike"
    assert alert.title == "Suspicious PowerShell Encoded Command"
    assert alert.severity == "critical"
    assert alert.user_email == "jdoe@company.com"
    assert alert.host_id == "dev-abc-123"
    assert alert.hostname == "prod-win-01.internal"
    assert alert.src_ip == "185.220.101.4"
    assert alert.file_hash == "a" * 64


def test_okta_adapter():
    raw_payload = {
        "data": {
            "events": [
                {
                    "uuid": "okta-evt-2002",
                    "eventType": "user.session.start",
                    "displayMessage": "User login to Okta",
                    "severity": "WARN",
                    "actor": {
                        "id": "00u123456789",
                        "alternateId": "admin.jane@company.com",
                    },
                    "client": {"ipAddress": "198.51.100.42"},
                    "outcome": {"reason": "INVALID_CREDENTIALS"},
                }
            ]
        }
    }

    alert = normalize_vendor_payload("okta", raw_payload)

    assert alert.alert_id == "okta-evt-2002"
    assert alert.source == "Okta"
    assert alert.title == "User login to Okta (INVALID_CREDENTIALS)"
    assert alert.severity == "medium"
    assert alert.user_email == "admin.jane@company.com"
    assert alert.user_id == "00u123456789"
    assert alert.src_ip == "198.51.100.42"


def test_splunk_adapter():
    raw_payload = {
        "sid": "scheduler__admin__search__RMD98765",
        "search_name": "Multiple Failed Logins Followed by Success",
        "result": {
            "urgency": "high",
            "user": "secops@company.com",
            "src_ip": "203.0.113.77",
            "dest": "corp-vpn-02.internal",
            "file_hash": "b" * 64,
        },
    }

    alert = normalize_vendor_payload("splunk", raw_payload)

    assert alert.alert_id == "scheduler__admin__search__RMD98765"
    assert alert.source == "Splunk"
    assert alert.title == "Multiple Failed Logins Followed by Success"
    assert alert.severity == "high"
    assert alert.user_email == "secops@company.com"
    assert alert.hostname == "corp-vpn-02.internal"
    assert alert.src_ip == "203.0.113.77"
    assert alert.file_hash == "b" * 64


def test_aws_cloudtrail_adapter():
    raw_payload = {
        "detail": {
            "eventID": "ct-evt-3003",
            "eventSource": "cloudtrail.amazonaws.com",
            "eventName": "StopLogging",
            "sourceIPAddress": "185.220.101.9",
            "recipientAccountId": "123456789012",
            "userIdentity": {
                "type": "IAMUser",
                "userName": "deploy-bot@company.com",
                "arn": "arn:aws:iam::123456789012:user/deploy-bot",
            },
        }
    }

    # Verify both primary key and alias ("aws") work
    alert = normalize_vendor_payload("cloudtrail", raw_payload)
    alias_alert = normalize_vendor_payload("aws", raw_payload)

    assert alert.alert_id == "ct-evt-3003"
    assert alert.source == "AWS CloudTrail"
    assert alert.title == "AWS cloudtrail: StopLogging"
    assert alert.severity == "high"
    assert alert.user_email == "deploy-bot@company.com"
    assert alert.user_id == "arn:aws:iam::123456789012:user/deploy-bot"
    assert alert.hostname == "123456789012"
    assert alert.src_ip == "185.220.101.9"
    assert alias_alert.alert_id == alert.alert_id


def test_microsoft_entra_adapter():
    raw_payload = {
        "records": [
            {
                "operationName": "Sign-in activity",
                "callerIpAddress": "192.0.2.55",
                "properties": {
                    "id": "entra-evt-4004",
                    "userPrincipalName": "alice@company.com",
                    "userId": "8a1b2c3d-4e5f-6789-abcd-ef0123456789",
                    "appDisplayName": "Azure Portal",
                    "riskLevelDuringSignIn": "high",
                    "deviceDetail": {
                        "deviceId": "dev-entra-77",
                        "displayName": "mac-alice-01",
                    },
                    "status": {"errorCode": 0},
                },
            }
        ]
    }

    # Verify both primary key and alias ("azuread") work
    alert = normalize_vendor_payload("entra", raw_payload)
    alias_alert = normalize_vendor_payload("azuread", raw_payload)

    assert alert.alert_id == "entra-evt-4004"
    assert alert.source == "Microsoft Entra ID"
    assert alert.title == "Entra ID: Sign-in activity (Azure Portal)"
    assert alert.severity == "high"
    assert alert.user_email == "alice@company.com"
    assert alert.user_id == "8a1b2c3d-4e5f-6789-abcd-ef0123456789"
    assert alert.host_id == "dev-entra-77"
    assert alert.hostname == "mac-alice-01"
    assert alert.src_ip == "192.0.2.55"
    assert alias_alert.alert_id == alert.alert_id


def test_unsupported_vendor_raises_value_error():
    with pytest.raises(ValueError, match="Unsupported webhook vendor"):
        normalize_vendor_payload("unknown_siem", {"foo": "bar"})


def test_okta_verification_challenge_endpoint():
    with TestClient(app) as client:
        resp = client.get(
            "/webhook/vendor/okta",
            headers={"X-Okta-Verification-Challenge": "test-challenge-token-123"},
        )
    assert resp.status_code == 200
    assert resp.json() == {"verification": "test-challenge-token-123"}


@patch("soc_triage.main.send_approval_card", new_callable=AsyncMock)
@patch("soc_triage.main.run_triage", new_callable=AsyncMock)
@patch("soc_triage.main.enrich_alert", new_callable=AsyncMock)
def test_vendor_webhook_end_to_end_routing(mock_enrich, mock_triage, mock_slack):
    mock_enrich.return_value = {"ip_intel": {"malicious_votes": 10}}
    mock_triage.return_value = TriageVerdict(
        verdict="true_positive",
        confidence=0.95,
        mitre_tactic="Defense Evasion",
        reasoning="CloudTrail logging disabled from malicious external IP.",
        recommended_action="escalate_to_tier2",
        action_target="123456789012",
    )

    with TestClient(app) as client:
        resp = client.post(
            "/webhook/vendor/cloudtrail",
            json={
                "detail": {
                    "eventID": "ct-e2e-5005",
                    "eventSource": "amazonaws.com",
                    "eventName": "StopLogging",
                    "sourceIPAddress": "185.220.101.9",
                    "recipientAccountId": "123456789012",
                    "userIdentity": {"type": "IAMUser", "userName": "admin@company.com"},
                }
            },
        )

    assert resp.status_code == 200
    body = resp.json()
    assert body["alert_id"] == "ct-e2e-5005"
    assert body["status"] == "escalated"
