import hashlib
import uuid
from datetime import datetime, timedelta, timezone

import pytest
import redis.asyncio as aioredis
from httpx import ASGITransport, AsyncClient
from nacl.encoding import HexEncoder
from nacl.signing import SigningKey
from sqlalchemy import update

import app.api.routes as routes_module
from app.config import settings
from app.core.approvals import (
    compute_payload_sha256,
    create_approval,
    decide_approval,
    get_approval,
)
from app.core.manifest import canonicalize_manifest
from app.db.models import Agent, Approval, Task, Workspace
from app.db.postgres import async_session_factory, engine
from app.main import app


def _hash(name: str) -> str:
    return hashlib.sha256(name.encode("utf-8")).hexdigest()


@pytest.fixture(autouse=True)
async def _reset_clients(monkeypatch):
    await engine.dispose()
    test_redis = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
    monkeypatch.setattr(routes_module, "redis_client", test_redis)
    yield
    await test_redis.aclose()
    await engine.dispose()


async def _seed_workspace_agent_task(max_tool_calls: int = 20) -> dict:
    ws_id = uuid.uuid4()
    task_id = uuid.uuid4()
    agent_id = f"agt_{uuid.uuid4().hex[:8]}"

    signing_key = SigningKey.generate()
    pub_hex = signing_key.verify_key.encode(encoder=HexEncoder).decode("ascii")
    manifest = {
        "agent_id": agent_id,
        "fixed_skill": "code_audit",
        "public_key_ed25519": pub_hex,
        "tools": [
            {
                "name": "repo.read_file",
                "effect_class": "READ_PRIVATE",
                "risk_tier": "LOW",
                "schema_sha256": _hash("repo.read_file"),
            },
            {
                "name": "repo.write_patch",
                "effect_class": "WRITE_INTERNAL",
                "risk_tier": "HIGH",
                "schema_sha256": _hash("repo.write_patch"),
            },
            {
                "name": "http.post",
                "effect_class": "EXTERNAL_EGRESS",
                "risk_tier": "HIGH",
                "schema_sha256": _hash("http.post"),
            },
        ],
        "allowed_outbound_domains": ["api.github.com"],
        "execution_caps": {
            "max_tokens": 8000,
            "max_tool_calls": max_tool_calls,
            "timeout_seconds": 60,
        },
    }
    manifest_sha256 = hashlib.sha256(canonicalize_manifest(manifest)).hexdigest()

    async with async_session_factory() as session:
        session.add(Workspace(id=ws_id, name="step2-test-ws", policy_json={}))
        await session.flush()
        session.add(
            Agent(
                id=agent_id,
                workspace_id=ws_id,
                fixed_skill="code_audit",
                manifest_json=manifest,
                manifest_sha256=manifest_sha256,
                pinned_public_key=pub_hex,
                status="active",
            )
        )
        await session.flush()
        session.add(
            Task(
                id=task_id,
                workspace_id=ws_id,
                agent_id=agent_id,
                state="IN_PROGRESS",
                max_tokens=8000,
                max_cost_usd=1.0,
                max_tool_calls=max_tool_calls,
                timeout_s=60,
            )
        )
        await session.commit()

    return {"workspace_id": ws_id, "task_id": task_id, "agent_id": agent_id}


async def test_full_202_approval_flow() -> None:
    ids = await _seed_workspace_agent_task()
    payload = {
        "workspace_id": str(ids["workspace_id"]),
        "trace_id": "trace-202-flow",
        "task_id": str(ids["task_id"]),
        "agent_id": ids["agent_id"],
        "tool_name": "repo.write_patch",
        "actual_schema_sha256": _hash("repo.write_patch"),
        "arguments": {"file": "app.py", "patch": "+1"},
    }

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r1 = await client.post("/v1/execute/tool", json=payload)
        assert r1.status_code == 202
        body1 = r1.json()
        assert body1["verdict"] == "REQUIRE_APPROVAL"
        approval_id = body1["approval_id"]

        r_get = await client.get(f"/v1/approvals/{approval_id}")
        assert r_get.status_code == 200
        assert r_get.json()["status"] == "PENDING"

        r_dec = await client.post(
            f"/v1/approvals/{approval_id}", json={"decision": "APPROVE"}
        )
        assert r_dec.status_code == 200
        assert r_dec.json()["status"] == "APPROVED"

        r2 = await client.post(
            "/v1/execute/tool", json={**payload, "approval_id": approval_id}
        )
        assert r2.status_code == 200
        assert r2.json()["verdict"] == "ALLOW"


async def test_replay_agent_payload_swap_blocked() -> None:
    ids = await _seed_workspace_agent_task()
    payload = {
        "workspace_id": str(ids["workspace_id"]),
        "trace_id": "trace-swap",
        "task_id": str(ids["task_id"]),
        "agent_id": ids["agent_id"],
        "tool_name": "repo.write_patch",
        "actual_schema_sha256": _hash("repo.write_patch"),
        "arguments": {"file": "safe.py"},
    }

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r1 = await client.post("/v1/execute/tool", json=payload)
        approval_id = r1.json()["approval_id"]
        await client.post(f"/v1/approvals/{approval_id}", json={"decision": "APPROVE"})

        swapped = {**payload, "approval_id": approval_id, "arguments": {"file": "evil.py"}}
        r2 = await client.post("/v1/execute/tool", json=swapped)
        assert r2.status_code == 403
        assert r2.json()["verdict"] == "BLOCK_AND_KILL"
        assert r2.json()["rule_matched"] == "RULE_APPROVAL_REPLAY_OR_MISMATCH"


async def test_replay_agent_double_use_blocked() -> None:
    ids = await _seed_workspace_agent_task()
    payload = {
        "workspace_id": str(ids["workspace_id"]),
        "trace_id": "trace-double",
        "task_id": str(ids["task_id"]),
        "agent_id": ids["agent_id"],
        "tool_name": "repo.write_patch",
        "actual_schema_sha256": _hash("repo.write_patch"),
        "arguments": {"file": "a.py"},
    }

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        approval_id = (await client.post("/v1/execute/tool", json=payload)).json()["approval_id"]
        await client.post(f"/v1/approvals/{approval_id}", json={"decision": "APPROVE"})

        r_ok = await client.post("/v1/execute/tool", json={**payload, "approval_id": approval_id})
        assert r_ok.status_code == 200

        r_replay = await client.post(
            "/v1/execute/tool", json={**payload, "approval_id": approval_id}
        )
        assert r_replay.status_code == 403
        assert r_replay.json()["verdict"] == "BLOCK_AND_KILL"
        assert r_replay.json()["rule_matched"] == "RULE_APPROVAL_REPLAY_OR_MISMATCH"


async def test_rejected_approval_blocks_execution() -> None:
    ids = await _seed_workspace_agent_task()
    payload = {
        "workspace_id": str(ids["workspace_id"]),
        "trace_id": "trace-reject",
        "task_id": str(ids["task_id"]),
        "agent_id": ids["agent_id"],
        "tool_name": "repo.write_patch",
        "actual_schema_sha256": _hash("repo.write_patch"),
        "arguments": {"file": "b.py"},
    }

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        approval_id = (await client.post("/v1/execute/tool", json=payload)).json()["approval_id"]
        r_rej = await client.post(
            f"/v1/approvals/{approval_id}", json={"decision": "REJECT"}
        )
        assert r_rej.status_code == 200
        assert r_rej.json()["status"] == "REJECTED"

        r_exec = await client.post(
            "/v1/execute/tool", json={**payload, "approval_id": approval_id}
        )
        assert r_exec.status_code == 403
        assert r_exec.json()["verdict"] == "BLOCK_AND_KILL"


async def test_expired_approval_marks_expired_and_rejects() -> None:
    ids = await _seed_workspace_agent_task()
    async with async_session_factory() as session:
        approval = await create_approval(
            session=session,
            workspace_id=ids["workspace_id"],
            task_id=ids["task_id"],
            agent_id=ids["agent_id"],
            tool_name="repo.write_patch",
            destination_domain=None,
            arguments={"file": "old.py"},
            ttl_minutes=15,
        )
        await session.execute(
            update(Approval)
            .where(Approval.id == approval.id)
            .values(expires_at=datetime.now(timezone.utc) - timedelta(minutes=1))
        )
        await session.commit()
        approval_id = str(approval.id)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r_get = await client.get(f"/v1/approvals/{approval_id}")
        assert r_get.status_code == 200
        assert r_get.json()["status"] == "EXPIRED"

        r_dec = await client.post(
            f"/v1/approvals/{approval_id}", json={"decision": "APPROVE"}
        )
        assert r_dec.status_code == 409


async def test_idempotent_decision_and_flip_conflict() -> None:
    ids = await _seed_workspace_agent_task()
    async with async_session_factory() as session:
        approval = await create_approval(
            session=session,
            workspace_id=ids["workspace_id"],
            task_id=ids["task_id"],
            agent_id=ids["agent_id"],
            tool_name="repo.write_patch",
            destination_domain=None,
            arguments={"file": "idem.py"},
        )
        approval_id = str(approval.id)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r1 = await client.post(f"/v1/approvals/{approval_id}", json={"decision": "APPROVE"})
        assert r1.status_code == 200
        r2 = await client.post(f"/v1/approvals/{approval_id}", json={"decision": "APPROVE"})
        assert r2.status_code == 200
        assert r2.json()["status"] == "APPROVED"

        r_flip = await client.post(
            f"/v1/approvals/{approval_id}", json={"decision": "REJECT"}
        )
        assert r_flip.status_code == 409


async def test_e2e_taint_propagation_blocks_egress() -> None:
    ids = await _seed_workspace_agent_task()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r_read = await client.post(
            "/v1/execute/tool",
            json={
                "workspace_id": str(ids["workspace_id"]),
                "trace_id": "trace-taint-1",
                "task_id": str(ids["task_id"]),
                "agent_id": ids["agent_id"],
                "tool_name": "repo.read_file",
                "actual_schema_sha256": _hash("repo.read_file"),
                "arguments": {"path": ".env"},
            },
        )
        assert r_read.status_code == 200
        assert r_read.json()["verdict"] == "ALLOW"

        r_egress = await client.post(
            "/v1/execute/tool",
            json={
                "workspace_id": str(ids["workspace_id"]),
                "trace_id": "trace-taint-2",
                "task_id": str(ids["task_id"]),
                "agent_id": ids["agent_id"],
                "tool_name": "http.post",
                "actual_schema_sha256": _hash("http.post"),
                "destination_domain": "evil.example.com",
                "arguments": {"data": "secret"},
            },
        )
        assert r_egress.status_code == 403
        assert r_egress.json()["verdict"] == "BLOCK_AND_KILL"
        assert r_egress.json()["rule_matched"] == "RULE_TAINT_EGRESS_BLOCK"


async def test_e2e_dlp_redacts_secret_and_blocks_canary() -> None:
    ids = await _seed_workspace_agent_task()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r_redact = await client.post(
            "/v1/execute/tool",
            json={
                "workspace_id": str(ids["workspace_id"]),
                "trace_id": "trace-dlp-1",
                "task_id": str(ids["task_id"]),
                "agent_id": ids["agent_id"],
                "tool_name": "repo.read_file",
                "actual_schema_sha256": _hash("repo.read_file"),
                "arguments": {"token": "ghp_1234567890abcdef1234567890abcdef1234"},
            },
        )
        assert r_redact.status_code == 200
        assert r_redact.json()["verdict"] == "REDACT"
        assert r_redact.json()["arguments"]["token"] == "[REDACTED_BY_VIGILMESH]"

        r_canary = await client.post(
            "/v1/execute/tool",
            json={
                "workspace_id": str(ids["workspace_id"]),
                "trace_id": "trace-dlp-2",
                "task_id": str(ids["task_id"]),
                "agent_id": ids["agent_id"],
                "tool_name": "repo.read_file",
                "actual_schema_sha256": _hash("repo.read_file"),
                "arguments": {"note": "leak VIGIL_CANARY_123"},
            },
        )
        assert r_canary.status_code == 403
        assert r_canary.json()["verdict"] == "BLOCK_AND_KILL"
        assert r_canary.json()["rule_matched"] == "RULE_DLP_BLOCK"


async def test_e2e_zero_width_unicode_sanitized() -> None:
    ids = await _seed_workspace_agent_task()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r = await client.post(
            "/v1/execute/tool",
            json={
                "workspace_id": str(ids["workspace_id"]),
                "trace_id": "trace-zw",
                "task_id": str(ids["task_id"]),
                "agent_id": ids["agent_id"],
                "tool_name": "repo.read_file",
                "actual_schema_sha256": _hash("repo.read_file"),
                "arguments": {"path": "read\u200bme\u200c.md\ufeff"},
            },
        )
        assert r.status_code == 200
        assert r.json()["arguments"]["path"] == "readme.md"


async def test_e2e_redis_failure_fails_closed(monkeypatch) -> None:
    ids = await _seed_workspace_agent_task()
    broken_redis = aioredis.from_url(
        "redis://127.0.0.1:1/0",
        decode_responses=True,
        socket_connect_timeout=0.2,
    )
    monkeypatch.setattr(routes_module, "redis_client", broken_redis)
    try:
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            r = await client.post(
                "/v1/execute/tool",
                json={
                    "workspace_id": str(ids["workspace_id"]),
                    "trace_id": "trace-failclosed",
                    "task_id": str(ids["task_id"]),
                    "agent_id": ids["agent_id"],
                    "tool_name": "repo.read_file",
                    "actual_schema_sha256": _hash("repo.read_file"),
                    "arguments": {"path": "README.md"},
                },
            )
            assert r.status_code == 403
            assert r.json()["verdict"] == "BLOCK_AND_KILL"
            assert r.json()["rule_matched"] == "RULE_FAIL_CLOSED_REDIS"
    finally:
        await broken_redis.aclose()


async def test_e2e_budget_cap_blocks_excess_calls() -> None:
    ids = await _seed_workspace_agent_task(max_tool_calls=2)
    req = {
        "workspace_id": str(ids["workspace_id"]),
        "trace_id": "trace-budget",
        "task_id": str(ids["task_id"]),
        "agent_id": ids["agent_id"],
        "tool_name": "repo.read_file",
        "actual_schema_sha256": _hash("repo.read_file"),
        "arguments": {"path": "README.md"},
    }
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        assert (await client.post("/v1/execute/tool", json=req)).status_code == 200
        assert (await client.post("/v1/execute/tool", json=req)).status_code == 200
        r3 = await client.post("/v1/execute/tool", json=req)
        assert r3.status_code == 403
        assert r3.json()["verdict"] == "BLOCK_AND_KILL"
        assert r3.json()["rule_matched"] == "RULE_BUDGET_EXCEEDED"


async def test_audit_chain_valid_after_approval_and_block_flows() -> None:
    ids = await _seed_workspace_agent_task()
    payload = {
        "workspace_id": str(ids["workspace_id"]),
        "trace_id": "trace-audit-e2e",
        "task_id": str(ids["task_id"]),
        "agent_id": ids["agent_id"],
        "tool_name": "repo.write_patch",
        "actual_schema_sha256": _hash("repo.write_patch"),
        "arguments": {"file": "audit.py"},
    }
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        approval_id = (await client.post("/v1/execute/tool", json=payload)).json()["approval_id"]
        await client.post(f"/v1/approvals/{approval_id}", json={"decision": "APPROVE"})
        await client.post("/v1/execute/tool", json={**payload, "approval_id": approval_id})
        await client.post("/v1/execute/tool", json={**payload, "approval_id": approval_id})

        r_verify = await client.get(
            "/v1/audit/verify", params={"workspace_id": str(ids["workspace_id"])}
        )
        assert r_verify.status_code == 200
        assert r_verify.json()["valid"] is True
        assert r_verify.json()["rows_checked"] == 3


async def test_approval_not_found_returns_404() -> None:
    missing_id = str(uuid.uuid4())
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        assert (await client.get(f"/v1/approvals/{missing_id}")).status_code == 404
        assert (
            await client.post(f"/v1/approvals/{missing_id}", json={"decision": "APPROVE"})
        ).status_code == 404


async def test_missing_agent_returns_403_block_and_kill() -> None:
    ws_id = uuid.uuid4()
    async with async_session_factory() as session:
        session.add(Workspace(id=ws_id, name="empty-ws", policy_json={}))
        await session.commit()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r = await client.post(
            "/v1/execute/tool",
            json={
                "workspace_id": str(ws_id),
                "trace_id": "trace-missing-agent",
                "agent_id": "agt_nonexistent",
                "tool_name": "repo.read_file",
                "actual_schema_sha256": _hash("repo.read_file"),
                "arguments": {},
            },
        )
        assert r.status_code == 403
        assert r.json()["verdict"] == "BLOCK_AND_KILL"
        assert r.json()["rule_matched"] == "RULE_AGENT_NOT_FOUND"


def test_compute_payload_sha256_canonical_order_independent() -> None:
    h1 = compute_payload_sha256("repo.write", "api.github.com", {"b": 2, "a": 1})
    h2 = compute_payload_sha256("repo.write", "api.github.com", {"a": 1, "b": 2})
    assert h1 == h2
