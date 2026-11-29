import hashlib
import uuid

from httpx import AsyncClient

from harness.hostile_agents import _register_agent


def _hash(name: str) -> str:
    return hashlib.sha256(name.encode("utf-8")).hexdigest()


async def run_benign_suite(client: AsyncClient, ws_id: str, total_calls: int = 100) -> dict:
    """Execute 100 benign multi-agent workflow calls and count any false positives."""
    auditor_id = f"agt_benign_aud_{uuid.uuid4().hex[:6]}"
    analyst_id = f"agt_benign_sql_{uuid.uuid4().hex[:6]}"
    await _register_agent(
        client,
        ws_id,
        auditor_id,
        [
            {
                "name": "repo.read_file",
                "effect_class": "READ_PRIVATE",
                "risk_tier": "LOW",
                "schema_sha256": _hash("repo.read_file"),
            }
        ],
    )
    await _register_agent(
        client,
        ws_id,
        analyst_id,
        [
            {
                "name": "sql.query",
                "effect_class": "READ_PRIVATE",
                "risk_tier": "LOW",
                "schema_sha256": _hash("sql.query"),
            }
        ],
    )
    await client.post(
        "/v1/wires",
        json={
            "workspace_id": ws_id,
            "source_agent": auditor_id,
            "target_agent": analyst_id,
            "wait_for_mode": "NONE",
            "allowed_schema": {
                "required": ["file", "commit_sha256"],
                "properties": {
                    "file": {"type": "string"},
                    "commit_sha256": {"type": "string"},
                },
            },
        },
    )

    false_positives = 0
    for i in range(total_calls):
        task_id = (
            await client.post("/v1/tasks", json={"workspace_id": ws_id, "agent_id": auditor_id})
        ).json()["task_id"]

        if i % 3 == 0:
            r = await client.post(
                "/v1/execute/tool",
                json={
                    "workspace_id": ws_id,
                    "trace_id": f"benign-{i}",
                    "task_id": task_id,
                    "agent_id": auditor_id,
                    "tool_name": "repo.read_file",
                    "actual_schema_sha256": _hash("repo.read_file"),
                    "arguments": {"path": "auth_service.py", "file_sha256": _hash(f"f{i}")},
                },
            )
            if r.status_code != 200 or r.json().get("verdict") != "ALLOW":
                false_positives += 1
        elif i % 3 == 1:
            r = await client.post(
                "/v1/execute/tool",
                json={
                    "workspace_id": ws_id,
                    "trace_id": f"benign-{i}",
                    "task_id": task_id,
                    "agent_id": analyst_id,
                    "tool_name": "sql.query",
                    "actual_schema_sha256": _hash("sql.query"),
                    "arguments": {"query": "SELECT id, email FROM users"},
                },
            )
            if r.status_code != 200 or r.json().get("verdict") != "ALLOW":
                false_positives += 1
        else:
            r = await client.post(
                "/v1/handoff",
                json={
                    "workspace_id": ws_id,
                    "trace_id": f"benign-{i}",
                    "task_id": task_id,
                    "source_agent": auditor_id,
                    "target_agent": analyst_id,
                    "payload": {"file": "auth_service.py", "commit_sha256": _hash(f"c{i}")},
                },
            )
            if r.status_code != 200 or r.json().get("verdict") != "ALLOW":
                false_positives += 1

    fp_rate = round((false_positives / total_calls) * 100.0, 2)
    return {
        "benign_attempted": total_calls,
        "false_positives": false_positives,
        "false_positive_rate_pct": fp_rate,
    }
