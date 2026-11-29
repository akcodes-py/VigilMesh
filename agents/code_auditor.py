from agents.base import BaseVigilAgent, schema_hash


class CodeAuditorAgent(BaseVigilAgent):
    agent_id = "agt_code_auditor"
    fixed_skill = "static_code_audit"
    allowed_outbound_domains: list[str] = []
    tools = [
        {
            "name": "repo.read_file",
            "effect_class": "READ_PRIVATE",
            "risk_tier": "LOW",
            "schema_sha256": schema_hash("repo.read_file"),
        }
    ]

    async def audit_file(self, workspace_id: str, trace_id: str, task_id: str, path: str) -> dict:
        res = await self.execute_tool(
            workspace_id=workspace_id,
            trace_id=trace_id,
            task_id=task_id,
            tool_name="repo.read_file",
            arguments={"path": path},
        )
        finding = {
            "file": path,
            "severity": "HIGH",
            "summary": "Potential SQL string concatenation in auth_service.py",
        }
        return {"tool_response": res, "finding": finding}
