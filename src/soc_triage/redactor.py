from __future__ import annotations

import math
import re
from typing import Any

# Optional: Install `presidio-analyzer` + `spacy` (`en_core_web_sm`) for ML-based name/PII detection
try:
    from presidio_analyzer import AnalyzerEngine
    PRESIDIO_AVAILABLE = True
except ImportError:
    PRESIDIO_AVAILABLE = False


class EnterpriseRedactor:
    def __init__(self, use_ner: bool = False, entropy_threshold: float = 4.3):
        self.token_to_real: dict[str, str] = {}
        self.real_to_token: dict[str, str] = {}
        self.counters: dict[str, int] = {}
        self.entropy_threshold = entropy_threshold

        self.ner_engine = AnalyzerEngine() if (use_ner and PRESIDIO_AVAILABLE) else None

        # Ordered from highest specificity to lowest to prevent partial overlaps
        self.patterns: list[tuple[str, re.Pattern]] = [
            # 1. Cloud & SaaS API Keys / Tokens
            (
                "AWS_KEY",
                re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
            ),
            (
                "BEARER_OR_JWT",
                re.compile(
                    r"\b(?:ghp_[A-Za-z0-9]{36}|xox[baprs]-[A-Za-z0-9-]+|sk-[A-Za-z0-9_-]{20,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"
                ),
            ),
            # 2. Connection Strings & Passwords in CLI args (e.g., -p Secret123 or password=...)
            (
                "CREDENTIAL",
                re.compile(
                    r"(?i)(?:password|passwd|pwd|secret|api_key|token|connectionstring)\s*[:=]\s*['\"]?([^\s'\",;}{]+)['\"]?"
                ),
            ),
            # 3. Emails & Active Directory Domain Accounts (CORP\jsmith)
            (
                "EMAIL",
                re.compile(r"\b[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+\b"),
            ),
            (
                "AD_USER",
                re.compile(r"\b[A-Z0-9_-]{2,15}\\[a-zA-Z0-9._-]{2,32}\b"),
            ),
            # 4. Internal RFC1918 & Link-Local IPs (Public attacker IPs stay intact for threat intel)
            (
                "INTERNAL_IP",
                re.compile(
                    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3})\b"
                ),
            ),
            # 5. Internal Hostnames & FQDNs
            (
                "HOSTNAME",
                re.compile(
                    r"\b(?:prod|stg|dev|corp|srv|win|mac|lnx|db|app)-[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*\b",
                    re.IGNORECASE,
                ),
            ),
        ]

    @staticmethod
    def _shannon_entropy(data: str) -> float:
        if not data:
            return 0.0
        entropy = 0.0
        length = len(data)
        for char in set(data):
            p_x = data.count(char) / length
            entropy -= p_x * math.log2(p_x)
        return entropy

    def _register(self, category: str, real_value: str) -> str:
        if real_value in self.real_to_token:
            return self.real_to_token[real_value]
        idx = self.counters.get(category, 0) + 1
        self.counters[category] = idx
        token = f"<{category}_{idx}>"
        self.real_to_token[real_value] = token
        self.token_to_real[token] = real_value
        return token

    def _scrub_high_entropy_strings(self, text: str) -> str:
        # Catch long base64/hex secrets (24+ chars) without spaces or slashes
        def check_token(match: re.Match) -> str:
            candidate = match.group(0)
            # Skip known safe formats like SHA256 file hashes (exact 64 hex chars)
            if re.fullmatch(r"[a-fA-F0-9]{64}", candidate):
                return candidate
            if self._shannon_entropy(candidate) >= self.entropy_threshold:
                return self._register("HIGH_ENTROPY_SECRET", candidate)
            return candidate

        return re.sub(r"\b[A-Za-z0-9+/=_-]{24,}\b", check_token, text)

    def _scrub_ner(self, text: str) -> str:
        if not self.ner_engine:
            return text
        results = self.ner_engine.analyze(
            text=text, entities=["PERSON", "PHONE_NUMBER", "US_SSN"], language="en"
        )
        # Replace from end to start so character offsets stay valid
        for res in sorted(results, key=lambda r: r.start, reverse=True):
            if res.score >= 0.70:
                real_val = text[res.start : res.end]
                if not real_val.startswith("<"):
                    token = self._register(res.entity_type, real_val)
                    text = text[: res.start] + token + text[res.end :]
        return text

    def redact_text(self, text: str) -> str:
        if not isinstance(text, str):
            return self.redact_payload(text)
        redacted = text
        for category, pattern in self.patterns:
            if category == "CREDENTIAL":
                # Keep the key name (e.g., password=), redact only the captured secret group
                redacted = pattern.sub(
                    lambda m, category = category: m.group(0).replace(
                        m.group(1), self._register(category, m.group(1))
                    ),
                    redacted,
                )
            else:
                redacted = pattern.sub(
                    lambda m, category = category: self._register(category, m.group(0)), redacted
                )

        redacted = self._scrub_high_entropy_strings(redacted)
        redacted = self._scrub_ner(redacted)
        return redacted

    def redact_payload(self, payload: Any) -> Any:
        if isinstance(payload, str):
            return self.redact_text(payload)
        if isinstance(payload, dict):
            return {k: self.redact_payload(v) for k, v in payload.items()}
        if isinstance(payload, list):
            return [self.redact_payload(item) for item in payload]
        return payload

    def rehydrate_text(self, text: str | None) -> str | None:
        if not text:
            return text
        restored = text
        # Replace longest tokens first to avoid partial collisions (e.g., <EMAIL_1> vs <EMAIL_10>)
        for token in sorted(self.token_to_real.keys(), key=len, reverse=True):
            restored = restored.replace(token, self.token_to_real[token])
        return restored

    def audit_summary(self) -> dict:
        return {
            "total_entities_redacted": len(self.token_to_real),
            "counts_by_type": dict(self.counters),
        }
