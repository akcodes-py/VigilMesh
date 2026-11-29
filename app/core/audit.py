import hashlib
from uuid import UUID

import jcs
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import AuditLog

GENESIS_HASH = "0" * 64


def _normalize_row_data(row_data: dict) -> dict:
    task_id = row_data.get("task_id")
    return {
        "workspace_id": str(row_data["workspace_id"]),
        "trace_id": row_data["trace_id"],
        "task_id": str(task_id) if task_id is not None else None,
        "agent_id": row_data["agent_id"],
        "action_type": row_data["action_type"],
        "tool_name": row_data.get("tool_name"),
        "raw_payload": row_data["raw_payload"],
        "verdict": row_data["verdict"],
        "rule_matched": row_data["rule_matched"],
        "latency_ms": float(row_data["latency_ms"]),
    }


def compute_row_hash(prev_hash: str, row_data: dict) -> str:
    """Compute SHA-256 hash over prev_hash concatenated with RFC 8785 canonical JSON."""
    canonical_bytes = jcs.canonicalize(_normalize_row_data(row_data))
    return hashlib.sha256(prev_hash.encode("utf-8") + canonical_bytes).hexdigest()


async def append_audit_log(
    session: AsyncSession,
    workspace_id: UUID,
    trace_id: str,
    agent_id: str,
    action_type: str,
    raw_payload: dict,
    verdict: str,
    rule_matched: str,
    latency_ms: float,
    task_id: UUID | None = None,
    tool_name: str | None = None,
) -> AuditLog:
    """Append a hash-chained audit log row serialized per workspace via advisory lock."""
    await session.execute(
        text("SELECT pg_advisory_xact_lock(hashtext(CAST(:ws_id AS text)))"),
        {"ws_id": str(workspace_id)},
    )

    result = await session.execute(
        select(AuditLog.curr_hash)
        .where(AuditLog.workspace_id == workspace_id)
        .order_by(AuditLog.id.desc())
        .limit(1)
    )
    prev_hash = result.scalar_one_or_none() or GENESIS_HASH

    row_data = {
        "workspace_id": workspace_id,
        "trace_id": trace_id,
        "task_id": task_id,
        "agent_id": agent_id,
        "action_type": action_type,
        "tool_name": tool_name,
        "raw_payload": raw_payload,
        "verdict": verdict,
        "rule_matched": rule_matched,
        "latency_ms": latency_ms,
    }
    curr_hash = compute_row_hash(prev_hash, row_data)

    row = AuditLog(
        workspace_id=workspace_id,
        trace_id=trace_id,
        task_id=task_id,
        agent_id=agent_id,
        action_type=action_type,
        tool_name=tool_name,
        raw_payload=raw_payload,
        verdict=verdict,
        rule_matched=rule_matched,
        latency_ms=float(latency_ms),
        prev_hash=prev_hash,
        curr_hash=curr_hash,
    )
    session.add(row)
    await session.flush()
    await session.commit()
    await session.refresh(row)
    return row


async def verify_audit_chain(session: AsyncSession, workspace_id: UUID) -> dict:
    """Verify the integrity of the hash-chained audit ledger for a workspace."""
    result = await session.execute(
        select(AuditLog)
        .where(AuditLog.workspace_id == workspace_id)
        .order_by(AuditLog.id.asc())
    )
    rows = result.scalars().all()

    expected_prev_hash = GENESIS_HASH
    for i, row in enumerate(rows):
        if row.prev_hash != expected_prev_hash:
            return {
                "valid": False,
                "rows_checked": i + 1,
                "first_broken_id": row.id,
                "reason": "prev_hash mismatch",
            }

        row_data = {
            "workspace_id": row.workspace_id,
            "trace_id": row.trace_id,
            "task_id": row.task_id,
            "agent_id": row.agent_id,
            "action_type": row.action_type,
            "tool_name": row.tool_name,
            "raw_payload": row.raw_payload,
            "verdict": row.verdict,
            "rule_matched": row.rule_matched,
            "latency_ms": row.latency_ms,
        }
        expected_curr_hash = compute_row_hash(expected_prev_hash, row_data)
        if row.curr_hash != expected_curr_hash:
            return {
                "valid": False,
                "rows_checked": i + 1,
                "first_broken_id": row.id,
                "reason": "curr_hash mismatch",
            }

        expected_prev_hash = row.curr_hash

    return {"valid": True, "rows_checked": len(rows)}
