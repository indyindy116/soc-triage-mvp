from soc_triage.redactor import ReversibleRedactor

def test_redact_and_rehydrate_roundtrip():
    redactor = ReversibleRedactor()
    sample = {
        "user": "admin.jane@company.com",
        "host": "prod-db-01.internal",
        "ip": "10.24.18.5",
        "token": "ghp_1234567890abcdefghijklmnopqrstuvwxyz"
    }

    scrubbed = redactor.redact_dict(sample)

    assert scrubbed["user"] == "[EMAIL_1]"
    assert scrubbed["host"] == "[HOSTNAME_1]"
    assert scrubbed["ip"] == "[INTERNAL_IP_1]"
    assert scrubbed["token"] == "[SECRET_1]"

    summary = f"Suspicious activity by {scrubbed['user']} on {scrubbed['host']} from {scrubbed['ip']}."
    restored = redactor.rehydrate_text(summary)

    assert "admin.jane@company.com" in restored
    assert "prod-db-01.internal" in restored
    assert "10.24.18.5" in restored
