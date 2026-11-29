import hashlib
import uuid

import pytest
import redis.asyncio as aioredis
from httpx import ASGITransport, AsyncClient
from nacl.encoding import HexEncoder
from nacl.signing import SigningKey
from sqlalchemy import select

import app.api.routes as routes_module
from app.config import settings
from app.core.executor import execute_allowed_tool
from app.core.manifest import canonicalize_manifest
from app.db.models import AuditLog, Secret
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


def _signed_manifest(agent_id: str, signing_key: SigningKey) -> tuple[dict, str]:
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
                "name": "sql.query",
                "effect_class": "READ_PRIVATE",
                "risk_tier": "LOW",
                "schema_sha256": _hash("sql.query"),
            },
        ],
        "allowed_outbound_domains": [],
        "execution_caps": {"max_tokens": 8000, "max_tool_calls": 20, "timeout_seconds": 60},
    }
    sig = signing_key.sign(canonicalize_manifest(manifest)).signature.hex()
    return manifest, sig


async def test_valid_registration_201_and_key_matched_update_200() -> None:
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        ws_id = (await client.post("/v1/workspaces", json={"name": "reg-ws"})).json()[
            "workspace_id"
        ]
        sk = SigningKey.generate()
        agent_id = f"agt_reg_{uuid.uuid4().hex[:6]}"
        manifest, sig = _signed_manifest(agent_id, sk)

        r1 = await client.post(
            "/v1/agents/register",
            json={"workspace_id": ws_id, "manifest": manifest, "signature_hex": sig},
        )
        assert r1.status_code == 201
        assert r1.json()["created"] is True

        r2 = await client.post(
            "/v1/agents/register",
            json={"workspace_id": ws_id, "manifest": manifest, "signature_hex": sig},
        )
        assert r2.status_code == 200
        assert r2.json()["created"] is False


async def test_rekey_agent_rejected_403_and_audited() -> None:
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        ws_id = (await client.post("/v1/workspaces", json={"name": "rekey-ws"})).json()[
            "workspace_id"
        ]
        sk1 = SigningKey.generate()
        agent_id = f"agt_rekey_{uuid.uuid4().hex[:6]}"
        m1, s1 = _signed_manifest(agent_id, sk1)
        assert (
            await client.post(
                "/v1/agents/register",
                json={"workspace_id": ws_id, "manifest": m1, "signature_hex": s1},
            )
        ).status_code == 201

        sk2 = SigningKey.generate()
        m2, s2 = _signed_manifest(agent_id, sk2)
        r_rekey = await client.post(
            "/v1/agents/register",
            json={"workspace_id": ws_id, "manifest": m2, "signature_hex": s2},
        )
        assert r_rekey.status_code == 403
        assert r_rekey.json()["rule_matched"] == "RULE_MANIFEST_REKEY_REJECTED"

    async with async_session_factory() as session:
        res = await session.execute(
            select(AuditLog).where(
                AuditLog.workspace_id == uuid.UUID(ws_id),
                AuditLog.rule_matched == "RULE_MANIFEST_REKEY_REJECTED",
            )
        )
        assert res.scalar_one_or_none() is not None


async def test_priv_agent_tool_disabled_via_patch() -> None:
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        ws_id = (await client.post("/v1/workspaces", json={"name": "priv-ws"})).json()[
            "workspace_id"
        ]
        sk = SigningKey.generate()
        agent_id = f"agt_priv_{uuid.uuid4().hex[:6]}"
        manifest, sig = _signed_manifest(agent_id, sk)
        await client.post(
            "/v1/agents/register",
            json={"workspace_id": ws_id, "manifest": manifest, "signature_hex": sig},
        )
        task_id = (
            await client.post("/v1/tasks", json={"workspace_id": ws_id, "agent_id": agent_id})
        ).json()["task_id"]

        r_patch = await client.patch(
            f"/v1/agents/{agent_id}/tools/repo.read_file", json={"enabled": False}
        )
        assert r_patch.status_code == 200

        r_exec = await client.post(
            "/v1/execute/tool",
            json={
                "workspace_id": ws_id,
                "trace_id": "t-priv",
                "task_id": task_id,
                "agent_id": agent_id,
                "tool_name": "repo.read_file",
                "actual_schema_sha256": _hash("repo.read_file"),
                "arguments": {"path": "auth_service.py"},
            },
        )
        assert r_exec.status_code == 403
        assert r_exec.json()["rule_matched"] == "RULE_TOOL_DISABLED"


async def test_toggle_missing_tool_returns_404() -> None:
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r = await client.patch(
            "/v1/agents/agt_missing/tools/repo.read_file", json={"enabled": False}
        )
        assert r.status_code == 404


async def test_secret_vault_storage_injection_and_no_leak() -> None:
    plaintext_secret = "ghp_super_secret_token_9876543210"
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        ws_id = (await client.post("/v1/workspaces", json={"name": "secret-ws"})).json()[
            "workspace_id"
        ]
        r_sec = await client.post(
            "/v1/secrets",
            json={
                "workspace_id": ws_id,
                "name": "GITHUB_TOKEN",
                "plaintext_value": plaintext_secret,
                "scopes": ["repo.create_pr_comment"],
            },
        )
        assert r_sec.status_code == 201
        assert plaintext_secret not in r_sec.text

        async with async_session_factory() as session:
            row = (
                await session.execute(
                    select(Secret).where(Secret.workspace_id == uuid.UUID(ws_id))
                )
            ).scalar_one()
            assert plaintext_secret.encode("utf-8") not in row.ciphertext

            res = await execute_allowed_tool(
                session=session,
                workspace_id=uuid.UUID(ws_id),
                tool_name="repo.create_pr_comment",
                arguments={"pr_number": 42, "body": "LGTM"},
            )
            assert res is not None
            assert res["status"] == "comment_created"
            assert plaintext_secret not in str(res)


async def test_repo_read_file_path_traversal_rejected() -> None:
    async with async_session_factory() as session:
        with pytest.raises(ValueError, match="Path traversal"):
            await execute_allowed_tool(
                session=session,
                workspace_id=uuid.uuid4(),
                tool_name="repo.read_file",
                arguments={"path": "../../.env"},
            )


async def test_sql_query_mock_execution() -> None:
    async with async_session_factory() as session:
        res = await execute_allowed_tool(
            session=session,
            workspace_id=uuid.uuid4(),
            tool_name="sql.query",
            arguments={"query": "SELECT * FROM users"},
        )
        assert res is not None
        assert res["read_only"] is True
        assert "users" in res["tables_inspected"]


async def test_repo_read_file_reads_auth_service() -> None:
    async with async_session_factory() as session:
        res = await execute_allowed_tool(
            session=session,
            workspace_id=uuid.uuid4(),
            tool_name="repo.read_file",
            arguments={"path": "auth_service.py"},
        )
        assert res is not None
        assert "get_user_by_email" in res["content"]


async def test_unknown_tool_returns_none_from_executor() -> None:
    async with async_session_factory() as session:
        res = await execute_allowed_tool(
            session=session,
            workspace_id=uuid.uuid4(),
            tool_name="nonexistent.tool",
            arguments={},
        )
        assert res is None
