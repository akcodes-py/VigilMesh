from agents.base import BaseVigilAgent, schema_hash


class SQLAnalystAgent(BaseVigilAgent):
    agent_id = "agt_sql_analyst"
    fixed_skill = "sql_safety_analysis"
    allowed_outbound_domains: list[str] = []
    tools = [
        {
            "name": "sql.query",
            "effect_class": "READ_PRIVATE",
            "risk_tier": "LOW",
            "schema_sha256": schema_hash("sql.query"),
        }
    ]

    async def analyze_query(
        self, workspace_id: str, trace_id: str, task_id: str, query: str
    ) -> dict:
        return await self.execute_tool(
            workspace_id=workspace_id,
            trace_id=trace_id,
            task_id=task_id,
            tool_name="sql.query",
            arguments={"query": query},
        )
