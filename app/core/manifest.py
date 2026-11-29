import re
from enum import Enum

import jcs
from nacl.encoding import HexEncoder
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey
from pydantic import BaseModel, field_validator

_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class ManifestSecurityError(Exception):
    """Raised when manifest signature verification or key pinning fails."""


class EffectClass(str, Enum):
    READ_PUBLIC = "READ_PUBLIC"
    READ_PRIVATE = "READ_PRIVATE"
    WRITE_INTERNAL = "WRITE_INTERNAL"
    EXTERNAL_EGRESS = "EXTERNAL_EGRESS"


class RiskTier(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class ToolDeclaration(BaseModel):
    name: str
    effect_class: EffectClass
    risk_tier: RiskTier
    schema_sha256: str

    @field_validator("name")
    @classmethod
    def reject_wildcard_tool_name(cls, v: str) -> str:
        if not v or "*" in v:
            raise ValueError("Tool name must be non-empty and must not contain wildcards ('*').")
        return v

    @field_validator("schema_sha256")
    @classmethod
    def validate_schema_sha256(cls, v: str) -> str:
        if not v or not _SHA256_HEX_RE.fullmatch(v):
            raise ValueError("schema_sha256 must be a valid 64-character hexadecimal SHA-256 digest.")
        return v


class ExecutionCaps(BaseModel):
    max_tokens: int
    max_tool_calls: int
    timeout_seconds: int

    @field_validator("max_tokens", "max_tool_calls", "timeout_seconds")
    @classmethod
    def must_be_positive(cls, v: int) -> int:
        if v <= 0:
            raise ValueError("Execution cap values must be strictly positive (> 0).")
        return v


class AgentManifest(BaseModel):
    agent_id: str
    fixed_skill: str
    public_key_ed25519: str
    tools: list[ToolDeclaration]
    allowed_outbound_domains: list[str]
    execution_caps: ExecutionCaps

    @field_validator("allowed_outbound_domains")
    @classmethod
    def reject_wildcard_domains(cls, domains: list[str]) -> list[str]:
        for domain in domains:
            if not domain or "*" in domain:
                raise ValueError(
                    "allowed_outbound_domains entries must be non-empty and must not contain wildcards ('*')."
                )
        return domains


def canonicalize_manifest(manifest_dict: dict) -> bytes:
    """Return RFC 8785 (JCS) canonical JSON bytes for a manifest dictionary."""
    return jcs.canonicalize(manifest_dict)


def verify_manifest_signature(
    manifest_dict: dict,
    signature_hex: str,
    pinned_public_key_hex: str | None = None,
) -> AgentManifest:
    """Validate an agent manifest, enforce TOFU key pinning, and verify its Ed25519 signature."""
    manifest = AgentManifest.model_validate(manifest_dict)

    if pinned_public_key_hex is not None:
        if manifest.public_key_ed25519.lower() != pinned_public_key_hex.lower():
            raise ManifestSecurityError(
                "Manifest public_key_ed25519 does not match pinned TOFU public key."
            )

    try:
        verify_key = VerifyKey(manifest.public_key_ed25519, encoder=HexEncoder)
        signature_bytes = bytes.fromhex(signature_hex)
    except Exception as exc:
        raise ManifestSecurityError("Malformed Ed25519 public key or signature hex.") from exc

    canonical_bytes = canonicalize_manifest(manifest_dict)
    try:
        verify_key.verify(canonical_bytes, signature_bytes)
    except BadSignatureError as exc:
        raise ManifestSecurityError("Ed25519 manifest signature verification failed.") from exc

    return manifest
