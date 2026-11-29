import hashlib
from datetime import datetime, timedelta, timezone
from uuid import UUID

import jcs
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Approval


class ApprovalNotFoundError(LookupError):
    """Raised when an approval ID does not exist."""


def compute_payload_sha256(
    tool_name: str,
    destination_domain: str | None,
    arguments: dict,
) -> str:
    """Compute SHA-256 hex digest over RFC 8785 canonical JSON of the approval payload."""
    canonical = jcs.canonicalize(
        {
            "tool_name": tool_name,
            "destination_domain": destination_domain,
            "arguments": arguments,
        }
    )
    return hashlib.sha256(canonical).hexdigest()


async def create_approval(
    session: AsyncSession,
    workspace_id: UUID,
    task_id: UUID | None,
    agent_id: str,
    tool_name: str,
    destination_domain: str | None,
    arguments: dict,
    ttl_minutes: int = 15,
) -> Approval:
    """Create a PostgreSQL-backed PENDING approval bound to the canonical payload hash."""
    raw_payload = {
        "tool_name": tool_name,
        "destination_domain": destination_domain,
        "arguments": arguments,
    }
    payload_sha256 = compute_payload_sha256(tool_name, destination_domain, arguments)
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=ttl_minutes)

    approval = Approval(
        workspace_id=workspace_id,
        task_id=task_id,
        agent_id=agent_id,
        tool_name=tool_name,
        raw_payload=raw_payload,
        payload_sha256=payload_sha256,
        status="PENDING",
        expires_at=expires_at,
    )
    session.add(approval)
    await session.flush()
    await session.commit()
    await session.refresh(approval)
    return approval


async def get_approval(session: AsyncSession, approval_id: UUID) -> Approval | None:
    """Load an approval and lazily mark it EXPIRED if past expires_at while PENDING."""
    result = await session.execute(select(Approval).where(Approval.id == approval_id))
    approval = result.scalar_one_or_none()
    if approval is None:
        return None

    now = datetime.now(timezone.utc)
    if approval.status == "PENDING" and now > approval.expires_at:
        approval.status = "EXPIRED"
        await session.commit()
        await session.refresh(approval)
    return approval


async def decide_approval(
    session: AsyncSession,
    approval_id: UUID,
    decision: str,
) -> Approval:
    """Approve or reject a PENDING approval; enforces expiry and prevents state flipping."""
    if decision not in ("APPROVE", "REJECT"):
        raise ValueError("decision must be 'APPROVE' or 'REJECT'.")

    target_status = "APPROVED" if decision == "APPROVE" else "REJECTED"

    result = await session.execute(
        select(Approval).where(Approval.id == approval_id).with_for_update()
    )
    approval = result.scalar_one_or_none()
    if approval is None:
        raise ApprovalNotFoundError(f"Approval '{approval_id}' not found.")

    now = datetime.now(timezone.utc)
    if approval.status == "PENDING" and now > approval.expires_at:
        approval.status = "EXPIRED"
        await session.commit()
        raise ValueError("Approval expired")

    if approval.status == target_status:
        return approval

    if approval.status != "PENDING":
        raise ValueError(
            f"Cannot transition approval from '{approval.status}' to '{target_status}'."
        )

    approval.status = target_status
    await session.commit()
    await session.refresh(approval)
    return approval


async def consume_approval(
    session: AsyncSession,
    approval_id: UUID,
    agent_id: str,
    task_id: UUID | None,
    expected_payload_sha256: str,
) -> tuple[bool, str]:
    """Atomically verify and consume a single-use APPROVED approval via SELECT FOR UPDATE."""
    result = await session.execute(
        select(Approval).where(Approval.id == approval_id).with_for_update()
    )
    approval = result.scalar_one_or_none()
    if approval is None:
        return False, "Approval not found"

    if approval.status != "APPROVED":
        return False, f"Approval status is '{approval.status}', expected 'APPROVED'"

    now = datetime.now(timezone.utc)
    if now > approval.expires_at:
        approval.status = "EXPIRED"
        await session.commit()
        return False, "Approval expired"

    if approval.agent_id != agent_id:
        return False, "Approval agent_id mismatch"

    if task_id is None or approval.task_id != task_id:
        return False, "Approval task_id mismatch"

    if approval.payload_sha256 != expected_payload_sha256:
        return False, "Approval payload_sha256 mismatch"

    approval.status = "CONSUMED"
    await session.commit()
    return True, "OK"
