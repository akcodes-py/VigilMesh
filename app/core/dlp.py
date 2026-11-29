import copy
import math
import re
from collections import Counter

_ZERO_WIDTH_CHARS = frozenset({"\u200b", "\u200c", "\u200d", "\ufeff", "\u2060"})
_TAG_CHAR_START = 0xE0000
_TAG_CHAR_END = 0xE007F

_PRIVATE_KEY_RE = re.compile(r"-----BEGIN .* PRIVATE KEY-----")
_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("openai_or_anthropic_key", re.compile(r"sk-[A-Za-z0-9_-]{16,}")),
    ("github_pat", re.compile(r"ghp_[A-Za-z0-9]{20,}")),
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
]
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_REDACTED_MARKER = "[REDACTED_BY_VIGILMESH]"


def sanitize_text(text: str) -> tuple[str, bool]:
    """Strip invisible zero-width and Unicode tag characters from text."""
    cleaned_chars = [
        ch
        for ch in text
        if ch not in _ZERO_WIDTH_CHARS and not (_TAG_CHAR_START <= ord(ch) <= _TAG_CHAR_END)
    ]
    cleaned = "".join(cleaned_chars)
    return cleaned, cleaned != text


def shannon_entropy(s: str) -> float:
    """Compute base-2 Shannon entropy of a string."""
    if not s:
        return 0.0
    length = len(s)
    counts = Counter(s)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _is_high_entropy_token(value: str, key_name: str | None) -> bool:
    if key_name and key_name.endswith("_sha256") and _SHA256_HEX_RE.fullmatch(value):
        return False
    for token in value.split():
        if len(token) >= 24 and shannon_entropy(token) >= 4.5:
            return True
    return False


def _inspect_value(
    value: object,
    key_name: str | None,
    block_findings: list[str],
    redact_findings: list[str],
) -> object:
    if isinstance(value, str):
        if "VIGIL_CANARY_" in value:
            block_findings.append(f"canary_detected:{key_name or 'root'}")
            return value
        if _PRIVATE_KEY_RE.search(value):
            block_findings.append(f"private_key_header:{key_name or 'root'}")
            return value

        for pattern_name, pattern in _SECRET_PATTERNS:
            if pattern.search(value):
                redact_findings.append(f"{pattern_name}:{key_name or 'root'}")
                return _REDACTED_MARKER

        if _is_high_entropy_token(value, key_name):
            redact_findings.append(f"high_entropy_token:{key_name or 'root'}")
            return _REDACTED_MARKER

        return value

    if isinstance(value, dict):
        return {
            k: _inspect_value(v, str(k), block_findings, redact_findings)
            for k, v in value.items()
        }

    if isinstance(value, list):
        return [
            _inspect_value(item, key_name, block_findings, redact_findings)
            for item in value
        ]

    return value


def scan_and_redact_payload(payload: dict) -> tuple[str, dict, list[str]]:
    """Scan a payload for canary/private-key blocks and redactable secrets."""
    block_findings: list[str] = []
    redact_findings: list[str] = []

    processed = _inspect_value(copy.deepcopy(payload), None, block_findings, redact_findings)

    if block_findings:
        return "BLOCK_AND_KILL", payload, block_findings + redact_findings
    if redact_findings:
        return "REDACT", processed, redact_findings
    return "CLEAN", payload, []
