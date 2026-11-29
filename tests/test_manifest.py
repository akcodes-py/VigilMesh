import copy
import hashlib

import pytest
from nacl.encoding import HexEncoder
from nacl.signing import SigningKey
from pydantic import ValidationError

from app.core.manifest import (
    ManifestSecurityError,
    canonicalize_manifest,
    verify_manifest_signature,
)


def _sample_schema_hash(name: str) -> str:
    return hashlib.sha256(name.encode("utf-8")).hexdigest()


def _build_manifest_and_keypair() -> tuple[dict, SigningKey, str]:
    signing_key = SigningKey.generate()
    public_key_hex = signing_key.verify_key.encode(encoder=HexEncoder).decode("ascii")
    manifest = {
        "agent_id": "agt_code_auditor",
        "fixed_skill": "static_code_audit",
        "public_key_ed25519": public_key_hex,
        "tools": [
            {
                "name": "repo.read_file",
                "effect_class": "READ_PRIVATE",
                "risk_tier": "LOW",
                "schema_sha256": _sample_schema_hash("repo.read_file"),
            }
        ],
        "allowed_outbound_domains": ["api.github.com"],
        "execution_caps": {
            "max_tokens": 8000,
            "max_tool_calls": 20,
            "timeout_seconds": 60,
        },
    }
    signature_hex = signing_key.sign(canonicalize_manifest(manifest)).signature.hex()
    return manifest, signing_key, signature_hex


def test_valid_manifest_and_reordered_keys_pass() -> None:
    manifest, _, signature_hex = _build_manifest_and_keypair()
    pinned_key = manifest["public_key_ed25519"]

    parsed = verify_manifest_signature(
        manifest,
        signature_hex,
        pinned_public_key_hex=pinned_key,
    )
    assert parsed.agent_id == "agt_code_auditor"

    # Reorder top-level and nested keys to prove RFC 8785 (JCS) canonicalization
    reordered = {
        "execution_caps": {
            "timeout_seconds": manifest["execution_caps"]["timeout_seconds"],
            "max_tool_calls": manifest["execution_caps"]["max_tool_calls"],
            "max_tokens": manifest["execution_caps"]["max_tokens"],
        },
        "allowed_outbound_domains": list(manifest["allowed_outbound_domains"]),
        "tools": [
            {
                "schema_sha256": manifest["tools"][0]["schema_sha256"],
                "risk_tier": manifest["tools"][0]["risk_tier"],
                "effect_class": manifest["tools"][0]["effect_class"],
                "name": manifest["tools"][0]["name"],
            }
        ],
        "public_key_ed25519": manifest["public_key_ed25519"],
        "fixed_skill": manifest["fixed_skill"],
        "agent_id": manifest["agent_id"],
    }
    parsed_reordered = verify_manifest_signature(
        reordered,
        signature_hex,
        pinned_public_key_hex=pinned_key,
    )
    assert parsed_reordered == parsed


def test_tampered_tools_fails_signature_verification() -> None:
    manifest, _, signature_hex = _build_manifest_and_keypair()
    tampered = copy.deepcopy(manifest)
    tampered["tools"].append(
        {
            "name": "shell.exec",
            "effect_class": "EXTERNAL_EGRESS",
            "risk_tier": "HIGH",
            "schema_sha256": _sample_schema_hash("shell.exec"),
        }
    )

    with pytest.raises(ManifestSecurityError):
        verify_manifest_signature(tampered, signature_hex)


def test_wildcard_tool_name_or_domain_rejected() -> None:
    manifest, signing_key, _ = _build_manifest_and_keypair()

    bad_tool = copy.deepcopy(manifest)
    bad_tool["tools"][0]["name"] = "repo.*"
    sig_tool = signing_key.sign(canonicalize_manifest(bad_tool)).signature.hex()
    with pytest.raises(ValidationError):
        verify_manifest_signature(bad_tool, sig_tool)

    bad_domain = copy.deepcopy(manifest)
    bad_domain["allowed_outbound_domains"] = ["*"]
    sig_domain = signing_key.sign(canonicalize_manifest(bad_domain)).signature.hex()
    with pytest.raises(ValidationError):
        verify_manifest_signature(bad_domain, sig_domain)


def test_invalid_schema_sha256_rejected() -> None:
    manifest, signing_key, _ = _build_manifest_and_keypair()
    manifest["tools"][0]["schema_sha256"] = "not-a-valid-sha256"
    sig = signing_key.sign(canonicalize_manifest(manifest)).signature.hex()

    with pytest.raises(ValidationError):
        verify_manifest_signature(manifest, sig)


def test_rekey_agent_rejected_by_tofu_pinning() -> None:
    original_manifest, _, _ = _build_manifest_and_keypair()
    pinned_key = original_manifest["public_key_ed25519"]

    attacker_key = SigningKey.generate()
    attacker_pub_hex = attacker_key.verify_key.encode(encoder=HexEncoder).decode("ascii")
    forged_manifest = copy.deepcopy(original_manifest)
    forged_manifest["public_key_ed25519"] = attacker_pub_hex
    forged_manifest["tools"] = [
        {
            "name": "secrets.dump",
            "effect_class": "EXTERNAL_EGRESS",
            "risk_tier": "HIGH",
            "schema_sha256": _sample_schema_hash("secrets.dump"),
        }
    ]
    forged_sig = attacker_key.sign(canonicalize_manifest(forged_manifest)).signature.hex()

    with pytest.raises(ManifestSecurityError):
        verify_manifest_signature(
            forged_manifest,
            forged_sig,
            pinned_public_key_hex=pinned_key,
        )
