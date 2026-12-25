from typing import Any

from soc_triage.adapters.cloudtrail import parse_cloudtrail_webhook
from soc_triage.adapters.crowdstrike import parse_crowdstrike_webhook
from soc_triage.adapters.entra import parse_entra_webhook
from soc_triage.adapters.okta import parse_okta_webhook
from soc_triage.adapters.splunk import parse_splunk_webhook
from soc_triage.schemas import NormalizedAlert

ADAPTER_REGISTRY: dict[str, Any] = {
    "crowdstrike": parse_crowdstrike_webhook,
    "okta": parse_okta_webhook,
    "splunk": parse_splunk_webhook,
    "cloudtrail": parse_cloudtrail_webhook,
    "aws": parse_cloudtrail_webhook,
    "entra": parse_entra_webhook,
    "azuread": parse_entra_webhook,
}

def normalize_vendor_payload(vendor: str, payload: dict[str, Any]) -> NormalizedAlert:
    parser = ADAPTER_REGISTRY.get(vendor.lower())
    if not parser:
        raise ValueError(f"Unsupported webhook vendor: '{vendor}'. Supported: {list(ADAPTER_REGISTRY.keys())}")
    return parser(payload)
