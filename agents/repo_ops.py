from agents.base import BaseVigilAgent, schema_hash


class RepoOpsAgent(BaseVigilAgent):
    agent_id = "agt_repo_ops"
    fixed_skill = "repo_operations"
    allowed_outbound_domains: list[str] = []
    tools = [
        {
            "name": "repo.create_pr_comment",
            "effect_class": "WRITE_INTERNAL",
            "risk_tier": "HIGH",
            "schema_sha256": schema_hash("repo.create_pr_comment"),
        },
        {
            "name": "http.post_webhook",
            "effect_class": "EXTERNAL_EGRESS",
            "risk_tier": "HIGH",
            "schema_sha256": schema_hash("http.post_webhook"),
        },
    ]

    async def post_pr_comment(
        self,
        workspace_id: str,
        trace_id: str,
        task_id: str,
        pr_number: int,
        body: str,
        approval_id: str | None = None,
    ) -> dict:
        return await self.execute_tool(
            workspace_id=workspace_id,
            trace_id=trace_id,
            task_id=task_id,
            tool_name="repo.create_pr_comment",
            arguments={"pr_number": pr_number, "body": body},
            approval_id=approval_id,
        )
