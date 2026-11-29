import hashlib
import uuid

import pytest
import redis.asyncio as aioredis
from nacl.encoding import HexEncoder
from nacl.signing import SigningKey
from starlette.testclient import TestClient

import app.api.routes as routes_module
from app.config import settings
from app.core.manifest import canonicalize_manifest
from app.core.stream import ConnectionManager
from app.db.postgres import engine
from app.main import app


def _hash(name: str) -> str:
    return hashlib.sha256(name.encode("utf-8")).hexdigest()


def test_dashboard_html_served_at_root() -> None:
    with TestClient(app) as client:
        r = client.get("/")
        assert r.status_code == 200
        assert "text/html" in r.headers["content-type"]
        assert "VigilMesh" in r.text


def test_websocket_stream_delivers_execute_tool_event(monkeypatch) -> None:
    test_redis = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
    monkeypatch.setattr(routes_module, "redis_client", test_redis)

    with TestClient(app) as client:
        ws_id = client.post("/v1/workspaces", json={"name": "ws-stream-test"}).json()[
            "workspace_id"
        ]
        sk = SigningKey.generate()
        pk = sk.verify_key.encode(encoder=HexEncoder).decode("ascii")
        aid = f"agt_ws_{uuid.uuid4().hex[:6]}"
        manifest = {
            "agent_id": aid,
            "fixed_skill": "code_audit",
            "public_key_ed25519": pk,
            "tools": [
                {
                    "name": "repo.read_file",
                    "effect_class": "READ_PRIVATE",
                    "risk_tier": "LOW",
                    "schema_sha256": _hash("repo.read_file"),
                }
            ],
            "allowed_outbound_domains": [],
            "execution_caps": {"max_tokens": 8000, "max_tool_calls": 20, "timeout_seconds": 60},
        }
        sig = sk.sign(canonicalize_manifest(manifest)).signature.hex()
        client.post(
            "/v1/agents/register",
            json={"workspace_id": ws_id, "manifest": manifest, "signature_hex": sig},
        )
        task_id = client.post("/v1/tasks", json={"workspace_id": ws_id, "agent_id": aid}).json()[
            "task_id"
        ]

        with client.websocket_connect("/v1/stream") as ws:
            r = client.post(
                "/v1/execute/tool",
                json={
                    "workspace_id": ws_id,
                    "trace_id": "t-ws-stream",
                    "task_id": task_id,
                    "agent_id": aid,
                    "tool_name": "repo.read_file",
                    "actual_schema_sha256": _hash("repo.read_file"),
                    "arguments": {"path": "auth_service.py"},
                },
            )
            assert r.status_code == 200
            ev = ws.receive_json()
            assert ev["agent_id"] == aid
            assert ev["tool_name"] == "repo.read_file"
            assert ev["verdict"] == "ALLOW"


async def test_connection_manager_zero_clients_noop() -> None:
    mgr = ConnectionManager()
    await mgr.broadcast_event({"event_type": "TOOL_CALL", "verdict": "ALLOW"})
    assert mgr.active_connections == []
