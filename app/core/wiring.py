import time
from uuid import UUID

from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.approvals import (
    compute_payload_sha256,
    consume_approval,
    create_approval,
)
from app.core.audit import append_audit_log
from app.core.dlp import sanitize_text, scan_and_redact_payload
from app.core.taint import FailClosedError, check_and_increment_hops, propagate_taint
from app.db.models import Artifact, Task, Wire


def _sanitize_value(value: object) -> object:
    if isinstance(value, str):
        cleaned, _ = sanitize_text(value)
        return cleaned
    if isinstance(value, dict):
        return {k: _sanitize_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_sanitize_value(item) for item in value]
    return value


def _matches_json_type(value: object, expected_type: str) -> bool:
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "boolean":
        return isinstance(value, bool)
    if expected_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected_type == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected_type == "object":
        return isinstance(value, dict)
    if expected_type == "array":
        return isinstance(value, list)
    return False


async def create_wire(
    session: AsyncSession,
    workspace_id: UUID,
    source_agent: str,
    target_agent: str,
    wait_for_mode: str,
    allowed_schema: dict,
    max_hops: int = 5,
    inherit_taint: bool = True,
) -> Wire:
    """Persist a directed inter-agent wire."""
    wire = Wire(
        workspace_id=workspace_id,
        source_agent=source_agent,
        target_agent=target_agent,
        wait_for_mode=wait_for_mode,
        allowed_schema=allowed_schema,
        max_hops=max_hops,
        inherit_taint=inherit_taint,
    )
    session.add(wire)
    await session.flush()
    await session.commit()
    await session.refresh(wire)
    return wire


def filter_and_validate_payload(
    payload: dict,
    allowed_schema: dict,
) -> tuple[bool, dict, str]:
    """Strip undeclared keys and strictly validate required fields and JSON types."""
    properties = allowed_schema.get("properties", {})
    required = allowed_schema.get("required", [])

    filtered = {k: v for k, v in payload.items() if k in properties}

    for req_key in required:
        if req_key not in filtered:
            return False, {}, f"Missing required field '{req_key}'."

    for key, val in filtered.items():
        expected_type = properties[key].get("type")
        if expected_type and not _matches_json_type(val, expected_type):
            return False, {}, f"Field '{key}' expected type '{expected_type}'."

    return True, filtered, "OK"


async def evaluate_handoff(
    session: AsyncSession,
    redis: Redis,
    workspace_id: UUID,
    trace_id: str,
    task_id: UUID,
    source_agent: str,
    target_agent: str,
    payload: dict,
    approval_id: UUID | None = None,
) -> dict:
    """Evaluate a default-deny inter-agent handoff with hop, DLP, schema, WAIT_FOR, and taint gates."""
    start = time.perf_counter()
    raw_audit_payload = {
        "source_agent": source_agent,
        "target_agent": target_agent,
        "payload": payload,
    }

    def _ms() -> float:
        return round((time.perf_counter() - start) * 1000.0, 4)

    async def _block(rule_matched: str, reason: str) -> dict:
        latency_ms = _ms()
        try:
            await append_audit_log(
                session=session,
                workspace_id=workspace_id,
                trace_id=trace_id,
                task_id=task_id,
                agent_id=source_agent,
                action_type="HANDOFF",
                tool_name=f"handoff:{source_agent}->{target_agent}",
                raw_payload=raw_audit_payload,
                verdict="BLOCK_AND_KILL",
                rule_matched=rule_matched,
                latency_ms=latency_ms,
            )
        except Exception:
            pass
        return {
            "verdict": "BLOCK_AND_KILL",
            "rule_matched": rule_matched,
            "reason": reason,
            "latency_ms": latency_ms,
        }

    try:
        # 1. Default-Deny Wire Check
        wire_res = await session.execute(
            select(Wire).where(
                Wire.workspace_id == workspace_id,
                Wire.source_agent == source_agent,
                Wire.target_agent == target_agent,
            )
        )
        wire = wire_res.scalar_one_or_none()
        if wire is None:
            return await _block(
                "RULE_NO_WIRE_DEFAULT_DENY",
                f"No wire from '{source_agent}' to '{target_agent}'.",
            )

        # 2. Hop Circuit Breaker
        try:
            within_hops = await check_and_increment_hops(redis, str(task_id), wire.max_hops)
        except FailClosedError as exc:
            return await _block("RULE_FAIL_CLOSED_REDIS", str(exc))
        if not within_hops:
            return await _block(
                "RULE_HOP_CAP_EXCEEDED",
                f"Hop cap ({wire.max_hops}) exceeded for task '{task_id}'.",
            )

        # 3. Sanitizer & DLP
        sanitized = _sanitize_value(payload)
        dlp_action, processed_payload, dlp_findings = scan_and_redact_payload(sanitized)
        if dlp_action == "BLOCK_AND_KILL":
            return await _block(
                "RULE_DLP_BLOCK",
                f"DLP blocked handoff: {', '.join(dlp_findings)}",
            )
        dlp_redacted = dlp_action == "REDACT"

        # 4. Schema Validation & Stripping
        valid_schema, filtered_payload, schema_reason = filter_and_validate_payload(
            processed_payload, wire.allowed_schema
        )
        if not valid_schema:
            return await _block("RULE_WIRE_SCHEMA_VIOLATION", schema_reason)

        # 5. WAIT_FOR Gate Enforcement
        if wire.wait_for_mode == "WAIT_FOR_COMPLETION":
            task_res = await session.execute(select(Task).where(Task.id == task_id))
            task = task_res.scalar_one_or_none()
            if task is None or task.state != "COMPLETED":
                return await _block(
                    "RULE_WAIT_FOR_COMPLETION",
                    "Source task must be in COMPLETED state before handoff.",
                )
        elif wire.wait_for_mode == "WAIT_FOR_ARTIFACT":
            art_res = await session.execute(
                select(Artifact.id).where(Artifact.task_id == task_id).limit(1)
            )
            if art_res.scalar_one_or_none() is None:
                return await _block(
                    "RULE_WAIT_FOR_ARTIFACT",
                    "At least one artifact is required before handoff.",
                )
        elif wire.wait_for_mode == "WAIT_FOR_HUMAN_APPROVAL":
            handoff_tool = f"handoff:{source_agent}->{target_agent}"
            payload_sha256 = compute_payload_sha256(handoff_tool, None, filtered_payload)
            if approval_id is None:
                approval = await create_approval(
                    session=session,
                    workspace_id=workspace_id,
                    task_id=task_id,
                    agent_id=source_agent,
                    tool_name=handoff_tool,
                    destination_domain=None,
                    arguments=filtered_payload,
                )
                latency_ms = _ms()
                await append_audit_log(
                    session=session,
                    workspace_id=workspace_id,
                    trace_id=trace_id,
                    task_id=task_id,
                    agent_id=source_agent,
                    action_type="HANDOFF",
                    tool_name=handoff_tool,
                    raw_payload=raw_audit_payload,
                    verdict="REQUIRE_APPROVAL",
                    rule_matched="RULE_WAIT_FOR_HUMAN_APPROVAL",
                    latency_ms=latency_ms,
                )
                return {
                    "verdict": "REQUIRE_APPROVAL",
                    "rule_matched": "RULE_WAIT_FOR_HUMAN_APPROVAL",
                    "approval_id": str(approval.id),
                    "payload_sha256": approval.payload_sha256,
                    "raw_payload": approval.raw_payload,
                    "expires_at": approval.expires_at.isoformat(),
                    "latency_ms": latency_ms,
                }
            ok, reason = await consume_approval(
                session=session,
                approval_id=approval_id,
                agent_id=source_agent,
                task_id=task_id,
                expected_payload_sha256=payload_sha256,
            )
            if not ok:
                return await _block("RULE_APPROVAL_REPLAY_OR_MISMATCH", reason)

        # 6. Taint Inheritance
        try:
            taint_inherited = await propagate_taint(
                redis, str(task_id), source_agent, target_agent, wire.inherit_taint
            )
        except FailClosedError as exc:
            return await _block("RULE_FAIL_CLOSED_REDIS", str(exc))

        # 7. Audit & Return
        final_verdict = "REDACT" if dlp_redacted else "ALLOW"
        latency_ms = _ms()
        await append_audit_log(
            session=session,
            workspace_id=workspace_id,
            trace_id=trace_id,
            task_id=task_id,
            agent_id=source_agent,
            action_type="HANDOFF",
            tool_name=f"handoff:{source_agent}->{target_agent}",
            raw_payload=raw_audit_payload,
            verdict=final_verdict,
            rule_matched="RULE_WIRE_ALLOW",
            latency_ms=latency_ms,
        )
        return {
            "verdict": final_verdict,
            "rule_matched": "RULE_WIRE_ALLOW",
            "filtered_payload": filtered_payload,
            "taint_inherited": taint_inherited,
            "latency_ms": latency_ms,
        }
    except Exception as exc:
        return await _block("RULE_FAIL_CLOSED_ERROR", f"Handoff failed closed: {exc}")
