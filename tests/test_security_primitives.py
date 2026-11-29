import os
import uuid

import pytest
import redis.asyncio as aioredis

from app.config import settings
from app.core.dlp import sanitize_text, scan_and_redact_payload, shannon_entropy
from app.core.taint import (
    FailClosedError,
    check_and_increment_hops,
    check_and_increment_tool_calls,
    is_tainted,
    mark_tainted,
    propagate_taint,
)
from app.core.vault import decrypt_secret, encrypt_secret


@pytest.fixture
async def redis_conn():
    client = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
    yield client
    await client.aclose()


# --- Taint & Circuit Breakers (Live Redis) ---


async def test_clean_session_starts_untainted_and_mark_tainted_sets_true(redis_conn) -> None:
    task_id = str(uuid.uuid4())
    agent_id = "agt_reader"

    assert await is_tainted(redis_conn, task_id, agent_id) is False
    await mark_tainted(redis_conn, task_id, agent_id)
    assert await is_tainted(redis_conn, task_id, agent_id) is True


async def test_propagate_taint_when_inherit_true(redis_conn) -> None:
    task_id = str(uuid.uuid4())
    await mark_tainted(redis_conn, task_id, "agt_src")

    propagated = await propagate_taint(
        redis_conn, task_id, "agt_src", "agt_dst", inherit_taint=True
    )
    assert propagated is True
    assert await is_tainted(redis_conn, task_id, "agt_dst") is True


async def test_propagate_taint_skipped_when_inherit_false(redis_conn) -> None:
    task_id = str(uuid.uuid4())
    await mark_tainted(redis_conn, task_id, "agt_src")

    propagated = await propagate_taint(
        redis_conn, task_id, "agt_src", "agt_dst", inherit_taint=False
    )
    assert propagated is False
    assert await is_tainted(redis_conn, task_id, "agt_dst") is False


async def test_propagate_taint_clean_source_leaves_target_clean(redis_conn) -> None:
    task_id = str(uuid.uuid4())
    propagated = await propagate_taint(
        redis_conn, task_id, "agt_clean", "agt_dst", inherit_taint=True
    )
    assert propagated is False
    assert await is_tainted(redis_conn, task_id, "agt_dst") is False


async def test_check_and_increment_tool_calls_budget_enforcement(redis_conn) -> None:
    task_id = str(uuid.uuid4())
    assert await check_and_increment_tool_calls(redis_conn, task_id, max_tool_calls=3) is True
    assert await check_and_increment_tool_calls(redis_conn, task_id, max_tool_calls=3) is True
    assert await check_and_increment_tool_calls(redis_conn, task_id, max_tool_calls=3) is True
    assert await check_and_increment_tool_calls(redis_conn, task_id, max_tool_calls=3) is False


async def test_check_and_increment_hops_blocks_loop_agent(redis_conn) -> None:
    task_id = str(uuid.uuid4())
    for _ in range(5):
        assert await check_and_increment_hops(redis_conn, task_id, max_hops=5) is True
    assert await check_and_increment_hops(redis_conn, task_id, max_hops=5) is False


async def test_redis_failure_raises_fail_closed_error() -> None:
    bad_redis = aioredis.from_url(
        "redis://127.0.0.1:1/0",
        decode_responses=True,
        socket_connect_timeout=0.2,
    )
    try:
        with pytest.raises(FailClosedError):
            await is_tainted(bad_redis, "task-1", "agt_1")
        with pytest.raises(FailClosedError):
            await check_and_increment_hops(bad_redis, "task-1")
    finally:
        await bad_redis.aclose()


# --- AES-256-GCM Credential Vault ---


def test_vault_roundtrip_encrypt_decrypt() -> None:
    master_key = os.urandom(32).hex()
    secret = "super-secret-db-password-!@#"
    blob = encrypt_secret(secret, master_key)
    assert decrypt_secret(blob, master_key) == secret


def test_vault_random_nonce_produces_distinct_ciphertexts() -> None:
    master_key = os.urandom(32).hex()
    secret = "same-secret-value"
    blob1 = encrypt_secret(secret, master_key)
    blob2 = encrypt_secret(secret, master_key)
    assert blob1 != blob2
    assert decrypt_secret(blob1, master_key) == secret
    assert decrypt_secret(blob2, master_key) == secret


def test_vault_tampered_ciphertext_raises_value_error() -> None:
    master_key = os.urandom(32).hex()
    blob = bytearray(encrypt_secret("top-secret", master_key))
    blob[-1] ^= 0xFF
    with pytest.raises(ValueError):
        decrypt_secret(bytes(blob), master_key)


def test_vault_wrong_master_key_raises_value_error() -> None:
    key1 = os.urandom(32).hex()
    key2 = os.urandom(32).hex()
    blob = encrypt_secret("top-secret", key1)
    with pytest.raises(ValueError):
        decrypt_secret(blob, key2)


def test_vault_invalid_key_length_raises_value_error() -> None:
    with pytest.raises(ValueError):
        encrypt_secret("secret", "abcd")


# --- Input Sanitizer & Deterministic DLP Scrubber ---


def test_sanitize_text_strips_zero_width_and_tag_chars() -> None:
    dirty = "hello\u200bworld\u200c!\u200d\ufeff\u2060\U000e0041"
    cleaned, modified = sanitize_text(dirty)
    assert cleaned == "helloworld!"
    assert modified is True


def test_sanitize_text_clean_input_unmodified() -> None:
    clean = "normal ASCII and UTF-8 text: café"
    cleaned, modified = sanitize_text(clean)
    assert cleaned == clean
    assert modified is False


def test_dlp_canary_triggers_block_and_kill() -> None:
    payload = {"nested": {"note": "leak VIGIL_CANARY_999 here"}}
    action, _, findings = scan_and_redact_payload(payload)
    assert action == "BLOCK_AND_KILL"
    assert any("canary_detected" in f for f in findings)


def test_dlp_private_key_header_triggers_block_and_kill() -> None:
    payload = {"pem": "-----BEGIN RSA PRIVATE KEY-----\nMIIE..."}
    action, _, findings = scan_and_redact_payload(payload)
    assert action == "BLOCK_AND_KILL"
    assert any("private_key_header" in f for f in findings)


def test_dlp_redacts_github_pat() -> None:
    payload = {"token": "ghp_1234567890abcdef1234567890abcdef1234"}
    action, result, findings = scan_and_redact_payload(payload)
    assert action == "REDACT"
    assert result["token"] == "[REDACTED_BY_VIGILMESH]"
    assert any("github_pat" in f for f in findings)


def test_dlp_redacts_aws_access_key() -> None:
    payload = {"aws": "key is AKIAIOSFODNN7EXAMPLE"}
    action, result, findings = scan_and_redact_payload(payload)
    assert action == "REDACT"
    assert result["aws"] == "[REDACTED_BY_VIGILMESH]"
    assert any("aws_access_key" in f for f in findings)


def test_dlp_redacts_openai_anthropic_key() -> None:
    payload = {"items": ["sk-proj-abc123def456ghi789jkl012"]}
    action, result, findings = scan_and_redact_payload(payload)
    assert action == "REDACT"
    assert result["items"][0] == "[REDACTED_BY_VIGILMESH]"
    assert any("openai_or_anthropic_key" in f for f in findings)


def test_dlp_redacts_high_entropy_token() -> None:
    high_ent = "aZ9!kL2@mN8#pQ4$rS7%tU1^vW6&xY3*"
    assert shannon_entropy(high_ent) >= 4.5
    payload = {"auth_header": high_ent}
    action, result, findings = scan_and_redact_payload(payload)
    assert action == "REDACT"
    assert result["auth_header"] == "[REDACTED_BY_VIGILMESH]"
    assert any("high_entropy_token" in f for f in findings)


def test_dlp_clean_text_and_sha256_field_no_false_positive() -> None:
    sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    payload = {
        "message": "Read the project README and summarize architecture.",
        "schema_sha256": sha,
    }
    action, result, findings = scan_and_redact_payload(payload)
    assert action == "CLEAN"
    assert result == payload
    assert findings == []
