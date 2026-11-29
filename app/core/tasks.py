from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Artifact, Task

ALLOWED_TASK_STATES = frozenset(
    {
        "QUEUED",
        "WAITING_DEPENDENCY",
        "IN_PROGRESS",
        "AWAITING_HITL",
        "COMPLETED",
        "FAILED",
        "KILLED",
    }
)
TERMINAL_TASK_STATES = frozenset({"COMPLETED", "FAILED", "KILLED"})


async def create_task(
    session: AsyncSession,
    workspace_id: UUID,
    agent_id: str,
    max_tokens: int,
    max_cost_usd: float,
    max_tool_calls: int,
    timeout_s: int,
) -> Task:
    """Insert a new task in QUEUED state and commit."""
    task = Task(
        workspace_id=workspace_id,
        agent_id=agent_id,
        state="QUEUED",
        max_tokens=max_tokens,
        max_cost_usd=max_cost_usd,
        max_tool_calls=max_tool_calls,
        timeout_s=timeout_s,
    )
    session.add(task)
    await session.flush()
    await session.commit()
    await session.refresh(task)
    return task


async def transition_task_state(
    session: AsyncSession,
    task_id: UUID,
    new_state: str,
) -> Task:
    """Validate and transition a task to new_state; blocks transitions out of terminal states."""
    if new_state not in ALLOWED_TASK_STATES:
        raise ValueError(f"Invalid task state '{new_state}'.")

    result = await session.execute(select(Task).where(Task.id == task_id))
    task = result.scalar_one_or_none()
    if task is None:
        raise LookupError(f"Task '{task_id}' not found.")

    if task.state in TERMINAL_TASK_STATES:
        raise ValueError(
            f"Cannot transition task from terminal state '{task.state}' to '{new_state}'."
        )

    task.state = new_state
    await session.commit()
    await session.refresh(task)
    return task


async def create_artifact(
    session: AsyncSession,
    task_id: UUID,
    schema_name: str,
    content_ref: str,
) -> Artifact:
    """Create a versioned artifact for task_id (auto-incrementing version starting at 1)."""
    result = await session.execute(
        select(func.max(Artifact.version)).where(Artifact.task_id == task_id)
    )
    max_version = result.scalar_one_or_none()
    next_version = 1 if max_version is None else int(max_version) + 1

    artifact = Artifact(
        task_id=task_id,
        version=next_version,
        schema_name=schema_name,
        content_ref=content_ref,
    )
    session.add(artifact)
    await session.flush()
    await session.commit()
    await session.refresh(artifact)
    return artifact
