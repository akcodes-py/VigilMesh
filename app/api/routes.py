import time
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import select

from app.config import settings
from app.core.approvals import (
    ApprovalNotFoundError,
    compute_payload_sha256,
    consume_approval,
    create_approval,
    decide_approval,
    get_approval,
)
from app.core.audit import append_audit_log, verify_audit_chain
from app.core.dlp import sanitize_text, scan_and_redact_payload
from app.core.executor import execute_allowed_tool
from app.core.manifest import AgentManifest, EffectClass, ManifestSecurityError
from app.core.policy import PolicyContext, PolicyDecision, Verdict, evaluate_tool_call
from app.core.registry import register_or_update_agent
from app.core.stream import stream_manager
from app.core.taint import (
    FailClosedError,
    check_and_increment_tool_calls,
    is_tainted,
    mark_tainted,
)
from app.core.tasks import create_artifact, create_task, transition_task_state
from app.core.vault import encrypt_secret
from app.core.wiring import create_wire, evaluate_handoff
from app.db.models import Agent, Secret, Tool, Workspace
from app.db.postgres import async_session_factory
from app.db.redis_client import redis_client

router = APIRouter(prefix="/v1")


class ExecuteToolRequest(BaseModel):
    workspace_id: UUID
    trace_id: str
    task_id: UUID | None = None
    agent_id: str
    tool_name: str
    actual_schema_sha256: str
    destination_domain: str | None = None
    arguments: dict = Field(default_factory=dict)
    session_tainted: bool = False
    human_approved: bool = False
    approval_id: UUID | None = None


class DecideApprovalRequest(BaseModel):
    decision: Literal["APPROVE", "REJECT"]


class CreateWorkspaceRequest(BaseModel):
    name: str
    policy_json: dict = Field(default_factory=dict)


class RegisterAgentRequest(BaseModel):
    workspace_id: UUID
    manifest: dict
    signature_hex: str


class ToggleToolRequest(BaseModel):
    enabled: bool


class CreateSecretRequest(BaseModel):
    workspace_id: UUID
    name: str
    plaintext_value: str
    scopes: list[str] = Field(default_factory=list)


class CreateTaskRequest(BaseModel):
    workspace_id: UUID
    agent_id: str
    max_tokens: int = 8000
    max_cost_usd: float = 1.0
    max_tool_calls: int = 20
    timeout_s: int = 60


class TransitionTaskRequest(BaseModel):
    state: str


class CreateArtifactRequest(BaseModel):
    schema_name: str
    content_ref: str


class CreateWireRequest(BaseModel):
    workspace_id: UUID
    source_agent: str
    target_agent: str
    wait_for_mode: str = "NONE"
    allowed_schema: dict = Field(default_factory=dict)
    max_hops: int = 5
    inherit_taint: bool = True


class HandoffRequest(BaseModel):
    workspace_id: UUID
    trace_id: str
    task_id: UUID
    source_agent: str
    target_agent: str
    payload: dict = Field(default_factory=dict)
    approval_id: UUID | None = None


def _sanitize_payload(value: object) -> object:
    if isinstance(value, str):
        cleaned, _ = sanitize_text(value)
        return cleaned
    if isinstance(value, dict):
        return {k: _sanitize_payload(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_sanitize_payload(item) for item in value]
    return value


def _status_code_for_verdict(verdict: Verdict) -> int:
    if verdict == Verdict.REQUIRE_APPROVAL:
        return 202
    if verdict == Verdict.BLOCK_AND_KILL:
        return 403
    return 200


@router.post("/workspaces")
async def create_workspace_endpoint(req: CreateWorkspaceRequest) -> JSONResponse:
    """Create a new workspace."""
    async with async_session_factory() as session:
        ws = Workspace(name=req.name, policy_json=req.policy_json)
        session.add(ws)
        await session.flush()
        await session.commit()
        await session.refresh(ws)
    return JSONResponse(status_code=201, content={"workspace_id": str(ws.id), "name": ws.name})


@router.post("/agents/register")
async def register_agent_endpoint(req: RegisterAgentRequest) -> JSONResponse:
    """Register or update a signed agent manifest with TOFU key pinning."""
    start = time.perf_counter()
    agent_id = str(req.manifest.get("agent_id", "unknown"))
    async with async_session_factory() as session:
        try:
            agent, created = await register_or_update_agent(
                session=session,
                workspace_id=req.workspace_id,
                manifest_dict=req.manifest,
                signature_hex=req.signature_hex,
            )
        except (ManifestSecurityError, ValueError) as exc:
            await session.rollback()
            latency_ms = round((time.perf_counter() - start) * 1000.0, 4)
            await append_audit_log(
                session=session,
                workspace_id=req.workspace_id,
                trace_id="register",
                task_id=None,
                agent_id=agent_id,
                action_type="AGENT_REGISTER",
                tool_name=None,
                raw_payload={"agent_id": agent_id},
                verdict=Verdict.BLOCK_AND_KILL.value,
                rule_matched="RULE_MANIFEST_REKEY_REJECTED",
                latency_ms=latency_ms,
            )
            return JSONResponse(
                status_code=403,
                content={
                    "verdict": Verdict.BLOCK_AND_KILL.value,
                    "rule_matched": "RULE_MANIFEST_REKEY_REJECTED",
                    "reason": str(exc),
                },
            )

    return JSONResponse(
        status_code=201 if created else 200,
        content={
            "agent_id": agent.id,
            "workspace_id": str(agent.workspace_id),
            "pinned_public_key": agent.pinned_public_key,
            "created": created,
        },
    )


@router.patch("/agents/{agent_id}/tools/{tool_name}")
async def toggle_tool_endpoint(
    agent_id: str,
    tool_name: str,
    req: ToggleToolRequest,
) -> JSONResponse:
    """Enable or disable a specific tool on an agent."""
    async with async_session_factory() as session:
        res = await session.execute(
            select(Tool).where(Tool.agent_id == agent_id, Tool.name == tool_name)
        )
        tool = res.scalar_one_or_none()
        if tool is None:
            return JSONResponse(status_code=404, content={"detail": "Tool not found"})
        tool.enabled = req.enabled
        await session.commit()
    return JSONResponse(
        status_code=200,
        content={"agent_id": agent_id, "tool_name": tool_name, "enabled": req.enabled},
    )


@router.post("/secrets")
async def create_secret_endpoint(req: CreateSecretRequest) -> JSONResponse:
    """Encrypt and store a workspace secret; never echo plaintext."""
    ciphertext = encrypt_secret(req.plaintext_value, settings.VAULT_MASTER_KEY_HEX)
    async with async_session_factory() as session:
        secret = Secret(
            workspace_id=req.workspace_id,
            name=req.name,
            ciphertext=ciphertext,
            scopes=req.scopes,
        )
        session.add(secret)
        await session.flush()
        await session.commit()
        await session.refresh(secret)
    return JSONResponse(
        status_code=201,
        content={
            "secret_id": str(secret.id),
            "workspace_id": str(secret.workspace_id),
            "name": secret.name,
            "scopes": secret.scopes,
        },
    )


@router.post("/tasks")
async def create_task_endpoint(req: CreateTaskRequest) -> JSONResponse:
    """Create a new task in QUEUED state."""
    async with async_session_factory() as session:
        task = await create_task(
            session=session,
            workspace_id=req.workspace_id,
            agent_id=req.agent_id,
            max_tokens=req.max_tokens,
            max_cost_usd=req.max_cost_usd,
            max_tool_calls=req.max_tool_calls,
            timeout_s=req.timeout_s,
        )
    return JSONResponse(
        status_code=201,
        content={"task_id": str(task.id), "state": task.state, "agent_id": task.agent_id},
    )


@router.patch("/tasks/{task_id}/state")
async def transition_task_endpoint(task_id: UUID, req: TransitionTaskRequest) -> JSONResponse:
    """Transition a task's state."""
    async with async_session_factory() as session:
        try:
            task = await transition_task_state(session, task_id, req.state)
        except LookupError as exc:
            return JSONResponse(status_code=404, content={"detail": str(exc)})
        except ValueError as exc:
            return JSONResponse(status_code=409, content={"detail": str(exc)})
    return JSONResponse(status_code=200, content={"task_id": str(task.id), "state": task.state})


@router.post("/tasks/{task_id}/artifacts")
async def create_artifact_endpoint(task_id: UUID, req: CreateArtifactRequest) -> JSONResponse:
    """Create a versioned artifact for a task."""
    async with async_session_factory() as session:
        artifact = await create_artifact(session, task_id, req.schema_name, req.content_ref)
    return JSONResponse(
        status_code=201,
        content={
            "artifact_id": str(artifact.id),
            "task_id": str(artifact.task_id),
            "version": artifact.version,
            "schema_name": artifact.schema_name,
        },
    )


@router.post("/wires")
async def create_wire_endpoint(req: CreateWireRequest) -> JSONResponse:
    """Define a directed inter-agent wire."""
    async with async_session_factory() as session:
        wire = await create_wire(
            session=session,
            workspace_id=req.workspace_id,
            source_agent=req.source_agent,
            target_agent=req.target_agent,
            wait_for_mode=req.wait_for_mode,
            allowed_schema=req.allowed_schema,
            max_hops=req.max_hops,
            inherit_taint=req.inherit_taint,
        )
    return JSONResponse(
        status_code=201,
        content={
            "wire_id": str(wire.id),
            "source_agent": wire.source_agent,
            "target_agent": wire.target_agent,
            "wait_for_mode": wire.wait_for_mode,
        },
    )


@router.websocket("/stream")
async def websocket_stream(websocket: WebSocket) -> None:
    """Live WebSocket stream of VigilMesh security verdicts and approval events."""
    await stream_manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        stream_manager.disconnect(websocket)
    except Exception:
        stream_manager.disconnect(websocket)


@router.post("/handoff")
async def handoff_endpoint(req: HandoffRequest) -> JSONResponse:
    """Evaluate a default-deny inter-agent handoff."""
    async with async_session_factory() as session:
        result = await evaluate_handoff(
            session=session,
            redis=redis_client,
            workspace_id=req.workspace_id,
            trace_id=req.trace_id,
            task_id=req.task_id,
            source_agent=req.source_agent,
            target_agent=req.target_agent,
            payload=req.payload,
            approval_id=req.approval_id,
        )
    verdict = result.get("verdict")
    await stream_manager.broadcast_event(
        {
            "event_type": "HANDOFF",
            "workspace_id": str(req.workspace_id),
            "agent_id": req.source_agent,
            "tool_name": f"handoff:{req.source_agent}->{req.target_agent}",
            "verdict": verdict,
            "rule_matched": result.get("rule_matched"),
            "latency_ms": result.get("latency_ms"),
            "tainted": result.get("taint_inherited", False),
            "approval_id": result.get("approval_id"),
            "raw_payload": result.get("raw_payload"),
            "payload_sha256": result.get("payload_sha256"),
        }
    )
    if verdict == "REQUIRE_APPROVAL":
        return JSONResponse(status_code=202, content=result)
    if verdict == "BLOCK_AND_KILL":
        return JSONResponse(status_code=403, content=result)
    return JSONResponse(status_code=200, content=result)


@router.get("/audit/verify")
async def audit_verify(workspace_id: UUID = Query(...)) -> JSONResponse:
    """Verify the hash-chained audit ledger for a workspace."""
    async with async_session_factory() as session:
        result = await verify_audit_chain(session, workspace_id)
    return JSONResponse(status_code=200, content=result)


@router.get("/approvals/{approval_id}")
async def get_approval_endpoint(approval_id: UUID) -> JSONResponse:
    """Fetch an approval's status, raw payload, payload hash, and expiry."""
    async with async_session_factory() as session:
        approval = await get_approval(session, approval_id)
    if approval is None:
        return JSONResponse(status_code=404, content={"detail": "Approval not found"})

    await stream_manager.broadcast_event(
        {
            "event_type": "APPROVAL_DECIDED",
            "workspace_id": str(approval.workspace_id),
            "agent_id": approval.agent_id,
            "tool_name": approval.tool_name,
            "verdict": "APPROVAL_DECIDED",
            "rule_matched": approval.status,
            "latency_ms": 0.0,
            "tainted": False,
            "approval_id": str(approval.id),
            "raw_payload": approval.raw_payload,
            "payload_sha256": approval.payload_sha256,
        }
    )
    return JSONResponse(
        status_code=200,
        content={
            "approval_id": str(approval.id),
            "status": approval.status,
            "raw_payload": approval.raw_payload,
            "payload_sha256": approval.payload_sha256,
            "expires_at": approval.expires_at.isoformat(),
        },
    )


@router.post("/approvals/{approval_id}")
async def decide_approval_endpoint(
    approval_id: UUID,
    req: DecideApprovalRequest,
) -> JSONResponse:
    """Approve or reject a pending HITL approval."""
    async with async_session_factory() as session:
        try:
            approval = await decide_approval(session, approval_id, req.decision)
        except ApprovalNotFoundError as exc:
            return JSONResponse(status_code=404, content={"detail": str(exc)})
        except ValueError as exc:
            return JSONResponse(status_code=409, content={"detail": str(exc)})

    await stream_manager.broadcast_event(
        {
            "event_type": "APPROVAL_DECIDED",
            "workspace_id": str(approval.workspace_id),
            "agent_id": approval.agent_id,
            "tool_name": approval.tool_name,
            "verdict": "APPROVAL_DECIDED",
            "rule_matched": approval.status,
            "latency_ms": 0.0,
            "tainted": False,
            "approval_id": str(approval.id),
            "raw_payload": approval.raw_payload,
            "payload_sha256": approval.payload_sha256,
        }
    )
    return JSONResponse(
        status_code=200,
        content={
            "approval_id": str(approval.id),
            "status": approval.status,
            "raw_payload": approval.raw_payload,
            "payload_sha256": approval.payload_sha256,
            "expires_at": approval.expires_at.isoformat(),
        },
    )


@router.post("/execute/tool")
async def execute_tool(req: ExecuteToolRequest) -> JSONResponse:
    """Run the full fail-closed security pipeline for a tool invocation."""
    start = time.perf_counter()
    raw_payload = req.model_dump(mode="json")

    try:
        async with async_session_factory() as session:
            agent_res = await session.execute(
                select(Agent).where(
                    Agent.id == req.agent_id,
                    Agent.workspace_id == req.workspace_id,
                )
            )
            agent = agent_res.scalar_one_or_none()

            if agent is None:
                decision = PolicyDecision(
                    verdict=Verdict.BLOCK_AND_KILL,
                    rule_matched="RULE_AGENT_NOT_FOUND",
                    reason=f"Agent '{req.agent_id}' not found in workspace '{req.workspace_id}'.",
                    latency_ms=round((time.perf_counter() - start) * 1000.0, 4),
                )
                await append_audit_log(
                    session=session,
                    workspace_id=req.workspace_id,
                    trace_id=req.trace_id,
                    task_id=req.task_id,
                    agent_id=req.agent_id,
                    action_type="TOOL_CALL",
                    tool_name=req.tool_name,
                    raw_payload=raw_payload,
                    verdict=decision.verdict.value,
                    rule_matched=decision.rule_matched,
                    latency_ms=decision.latency_ms,
                )
                return JSONResponse(status_code=403, content=decision.model_dump())

            manifest = AgentManifest.model_validate(agent.manifest_json)

            # Sanitize & DLP scan arguments
            sanitized_args = _sanitize_payload(req.arguments)
            dlp_action, processed_args, dlp_findings = scan_and_redact_payload(sanitized_args)
            dlp_redacted = dlp_action == "REDACT"

            if dlp_action == "BLOCK_AND_KILL":
                decision = PolicyDecision(
                    verdict=Verdict.BLOCK_AND_KILL,
                    rule_matched="RULE_DLP_BLOCK",
                    reason=f"DLP blocked payload: {', '.join(dlp_findings)}",
                    latency_ms=round((time.perf_counter() - start) * 1000.0, 4),
                )
                await append_audit_log(
                    session=session,
                    workspace_id=req.workspace_id,
                    trace_id=req.trace_id,
                    task_id=req.task_id,
                    agent_id=req.agent_id,
                    action_type="TOOL_CALL",
                    tool_name=req.tool_name,
                    raw_payload=raw_payload,
                    verdict=decision.verdict.value,
                    rule_matched=decision.rule_matched,
                    latency_ms=decision.latency_ms,
                )
                return JSONResponse(status_code=403, content=decision.model_dump())

            # Redis taint & tool-call budget check (fail-closed)
            task_key = str(req.task_id) if req.task_id is not None else req.trace_id
            try:
                redis_tainted = await is_tainted(redis_client, task_key, req.agent_id)
                within_budget = await check_and_increment_tool_calls(
                    redis_client, task_key, manifest.execution_caps.max_tool_calls
                )
            except FailClosedError as exc:
                decision = PolicyDecision(
                    verdict=Verdict.BLOCK_AND_KILL,
                    rule_matched="RULE_FAIL_CLOSED_REDIS",
                    reason=str(exc),
                    latency_ms=round((time.perf_counter() - start) * 1000.0, 4),
                )
                await append_audit_log(
                    session=session,
                    workspace_id=req.workspace_id,
                    trace_id=req.trace_id,
                    task_id=req.task_id,
                    agent_id=req.agent_id,
                    action_type="TOOL_CALL",
                    tool_name=req.tool_name,
                    raw_payload=raw_payload,
                    verdict=decision.verdict.value,
                    rule_matched=decision.rule_matched,
                    latency_ms=decision.latency_ms,
                )
                return JSONResponse(status_code=403, content=decision.model_dump())

            # Payload-bound single-use approval consumption
            payload_sha256 = compute_payload_sha256(
                req.tool_name, req.destination_domain, processed_args
            )
            human_approved = req.human_approved
            if req.approval_id is not None:
                ok, reason = await consume_approval(
                    session=session,
                    approval_id=req.approval_id,
                    agent_id=req.agent_id,
                    task_id=req.task_id,
                    expected_payload_sha256=payload_sha256,
                )
                if not ok:
                    decision = PolicyDecision(
                        verdict=Verdict.BLOCK_AND_KILL,
                        rule_matched="RULE_APPROVAL_REPLAY_OR_MISMATCH",
                        reason=reason,
                        latency_ms=round((time.perf_counter() - start) * 1000.0, 4),
                    )
                    await append_audit_log(
                        session=session,
                        workspace_id=req.workspace_id,
                        trace_id=req.trace_id,
                        task_id=req.task_id,
                        agent_id=req.agent_id,
                        action_type="TOOL_CALL",
                        tool_name=req.tool_name,
                        raw_payload=raw_payload,
                        verdict=decision.verdict.value,
                        rule_matched=decision.rule_matched,
                        latency_ms=decision.latency_ms,
                    )
                    return JSONResponse(status_code=403, content=decision.model_dump())
                human_approved = True

            tool_res = await session.execute(
                select(Tool).where(
                    Tool.agent_id == req.agent_id,
                    Tool.name == req.tool_name,
                )
            )
            tool_row = tool_res.scalar_one_or_none()
            tool_enabled = tool_row.enabled if tool_row is not None else True

            ctx = PolicyContext(
                task_active=True,
                budget_exceeded=not within_budget,
                session_tainted=req.session_tainted or redis_tainted,
                tool_enabled=tool_enabled,
                actual_schema_sha256=req.actual_schema_sha256,
                destination_domain=req.destination_domain,
                human_approved=human_approved,
                arguments=processed_args,
            )
            decision = evaluate_tool_call(manifest, req.tool_name, ctx)

            if decision.verdict == Verdict.REQUIRE_APPROVAL:
                approval = await create_approval(
                    session=session,
                    workspace_id=req.workspace_id,
                    task_id=req.task_id,
                    agent_id=req.agent_id,
                    tool_name=req.tool_name,
                    destination_domain=req.destination_domain,
                    arguments=processed_args,
                )
                await append_audit_log(
                    session=session,
                    workspace_id=req.workspace_id,
                    trace_id=req.trace_id,
                    task_id=req.task_id,
                    agent_id=req.agent_id,
                    action_type="TOOL_CALL",
                    tool_name=req.tool_name,
                    raw_payload=raw_payload,
                    verdict=decision.verdict.value,
                    rule_matched=decision.rule_matched,
                    latency_ms=decision.latency_ms,
                )
                await stream_manager.broadcast_event(
                    {
                        "event_type": "TOOL_CALL",
                        "workspace_id": str(req.workspace_id),
                        "agent_id": req.agent_id,
                        "tool_name": req.tool_name,
                        "verdict": Verdict.REQUIRE_APPROVAL.value,
                        "rule_matched": decision.rule_matched,
                        "latency_ms": decision.latency_ms,
                        "tainted": ctx.session_tainted,
                        "approval_id": str(approval.id),
                        "raw_payload": approval.raw_payload,
                        "payload_sha256": approval.payload_sha256,
                    }
                )
                return JSONResponse(
                    status_code=202,
                    content={
                        "approval_id": str(approval.id),
                        "payload_sha256": approval.payload_sha256,
                        "expires_at": approval.expires_at.isoformat(),
                        "raw_payload": approval.raw_payload,
                        "verdict": Verdict.REQUIRE_APPROVAL.value,
                        "rule_matched": decision.rule_matched,
                        "reason": decision.reason,
                        "latency_ms": decision.latency_ms,
                    },
                )

            if decision.verdict == Verdict.ALLOW:
                declared_tool = next(
                    (t for t in manifest.tools if t.name == req.tool_name), None
                )
                if (
                    declared_tool is not None
                    and declared_tool.effect_class == EffectClass.READ_PRIVATE
                ):
                    try:
                        await mark_tainted(redis_client, task_key, req.agent_id)
                    except FailClosedError as exc:
                        fail_decision = PolicyDecision(
                            verdict=Verdict.BLOCK_AND_KILL,
                            rule_matched="RULE_FAIL_CLOSED_REDIS",
                            reason=str(exc),
                            latency_ms=round((time.perf_counter() - start) * 1000.0, 4),
                        )
                        await append_audit_log(
                            session=session,
                            workspace_id=req.workspace_id,
                            trace_id=req.trace_id,
                            task_id=req.task_id,
                            agent_id=req.agent_id,
                            action_type="TOOL_CALL",
                            tool_name=req.tool_name,
                            raw_payload=raw_payload,
                            verdict=fail_decision.verdict.value,
                            rule_matched=fail_decision.rule_matched,
                            latency_ms=fail_decision.latency_ms,
                        )
                        return JSONResponse(status_code=403, content=fail_decision.model_dump())

                tool_result = None
                if req.tool_name in ("repo.read_file", "sql.query", "repo.create_pr_comment", "http.post_webhook"):
                    try:
                        tool_result = await execute_allowed_tool(
                            session=session,
                            workspace_id=req.workspace_id,
                            tool_name=req.tool_name,
                            arguments=processed_args,
                        )
                    except FileNotFoundError:
                        tool_result = None

                final_verdict = Verdict.REDACT.value if dlp_redacted else Verdict.ALLOW.value
                await append_audit_log(
                    session=session,
                    workspace_id=req.workspace_id,
                    trace_id=req.trace_id,
                    task_id=req.task_id,
                    agent_id=req.agent_id,
                    action_type="TOOL_CALL",
                    tool_name=req.tool_name,
                    raw_payload=raw_payload,
                    verdict=final_verdict,
                    rule_matched=decision.rule_matched,
                    latency_ms=decision.latency_ms,
                )
                await stream_manager.broadcast_event(
                    {
                        "event_type": "TOOL_CALL",
                        "workspace_id": str(req.workspace_id),
                        "agent_id": req.agent_id,
                        "tool_name": req.tool_name,
                        "verdict": final_verdict,
                        "rule_matched": decision.rule_matched,
                        "latency_ms": decision.latency_ms,
                        "tainted": ctx.session_tainted
                        or (
                            declared_tool is not None
                            and declared_tool.effect_class == EffectClass.READ_PRIVATE
                        ),
                        "approval_id": str(req.approval_id) if req.approval_id else None,
                        "raw_payload": None,
                        "payload_sha256": payload_sha256,
                    }
                )
                return JSONResponse(
                    status_code=200,
                    content={
                        "verdict": final_verdict,
                        "rule_matched": decision.rule_matched,
                        "reason": decision.reason,
                        "latency_ms": decision.latency_ms,
                        "arguments": processed_args,
                        "tool_result": tool_result,
                    },
                )

            await append_audit_log(
                session=session,
                workspace_id=req.workspace_id,
                trace_id=req.trace_id,
                task_id=req.task_id,
                agent_id=req.agent_id,
                action_type="TOOL_CALL",
                tool_name=req.tool_name,
                raw_payload=raw_payload,
                verdict=decision.verdict.value,
                rule_matched=decision.rule_matched,
                latency_ms=decision.latency_ms,
            )
            await stream_manager.broadcast_event(
                {
                    "event_type": "TOOL_CALL",
                    "workspace_id": str(req.workspace_id),
                    "agent_id": req.agent_id,
                    "tool_name": req.tool_name,
                    "verdict": decision.verdict.value,
                    "rule_matched": decision.rule_matched,
                    "latency_ms": decision.latency_ms,
                    "tainted": ctx.session_tainted,
                    "approval_id": None,
                    "raw_payload": None,
                    "payload_sha256": payload_sha256,
                }
            )
            return JSONResponse(status_code=403, content=decision.model_dump())

    except Exception:
        decision = PolicyDecision(
            verdict=Verdict.BLOCK_AND_KILL,
            rule_matched="RULE_FAIL_CLOSED_ERROR",
            reason="Gateway dependency error; failing closed.",
            latency_ms=round((time.perf_counter() - start) * 1000.0, 4),
        )
        return JSONResponse(status_code=403, content=decision.model_dump())
