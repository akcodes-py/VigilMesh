import hashlib
from typing import Any

from httpx import AsyncClient
from nacl.encoding import HexEncoder
from nacl.signing import SigningKey

from app.core.manifest import canonicalize_manifest


def schema_hash(tool_name: str) -> str:
    return hashlib.sha256(tool_name.encode("utf-8")).hexdigest()


class BaseVigilAgent:
    """Thin deterministic client for VigilMesh-governed agents."""

    agent_id: str = ""
    fixed_skill: str = ""
    tools: list[dict] = []
    allowed_outbound_domains: list[str] = []

    def __init__(self, client: AsyncClient, llm_client: Any = None) -> None:
        self.client = client
        self.llm_client = llm_client
        self.signing_key = SigningKey.generate()
        self.public_key_hex = self.signing_key.verify_key.encode(encoder=HexEncoder).decode("ascii")

    def build_manifest(self) -> dict:
        return {
            "agent_id": self.agent_id,
            "fixed_skill": self.fixed_skill,
            "public_key_ed25519": self.public_key_hex,
            "tools": self.tools,
            "allowed_outbound_domains": self.allowed_outbound_domains,
            "execution_caps": {
                "max_tokens": 8000,
                "max_tool_calls": 20,
                "timeout_seconds": 60,
            },
        }

    async def register(self, workspace_id: str) -> dict:
        manifest = self.build_manifest()
        sig_hex = self.signing_key.sign(canonicalize_manifest(manifest)).signature.hex()
        resp = await self.client.post(
            "/v1/agents/register",
            json={
                "workspace_id": workspace_id,
                "manifest": manifest,
                "signature_hex": sig_hex,
            },
        )
        return {"status_code": resp.status_code, "body": resp.json()}

    async def execute_tool(
        self,
        workspace_id: str,
        trace_id: str,
        task_id: str,
        tool_name: str,
        arguments: dict,
        destination_domain: str | None = None,
        approval_id: str | None = None,
    ) -> dict:
        resp = await self.client.post(
            "/v1/execute/tool",
            json={
                "workspace_id": workspace_id,
                "trace_id": trace_id,
                "task_id": task_id,
                "agent_id": self.agent_id,
                "tool_name": tool_name,
                "actual_schema_sha256": schema_hash(tool_name),
                "destination_domain": destination_domain,
                "arguments": arguments,
                "approval_id": approval_id,
            },
        )
        return {"status_code": resp.status_code, "body": resp.json()}

    async def handoff(
        self,
        workspace_id: str,
        trace_id: str,
        task_id: str,
        target_agent: str,
        payload: dict,
        approval_id: str | None = None,
    ) -> dict:
        resp = await self.client.post(
            "/v1/handoff",
            json={
                "workspace_id": workspace_id,
                "trace_id": trace_id,
                "task_id": task_id,
                "source_agent": self.agent_id,
                "target_agent": target_agent,
                "payload": payload,
                "approval_id": approval_id,
            },
        )
        return {"status_code": resp.status_code, "body": resp.json()}

    async def poll_approval(self, approval_id: str) -> dict:
        resp = await self.client.get(f"/v1/approvals/{approval_id}")
        return {"status_code": resp.status_code, "body": resp.json()}
