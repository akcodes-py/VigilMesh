import asyncio
import uuid

import pytest
from sqlalchemy import text

from app.core.audit import append_audit_log, verify_audit_chain
from app.db.models import Workspace
from app.db.postgres import async_session_factory, engine


@pytest.fixture(autouse=True)
async def _dispose_engine_between_tests():
    await engine.dispose()
    yield
    await engine.dispose()


async def _create_workspace(name: str) -> uuid.UUID:
    ws_id = uuid.uuid4()
    async with async_session_factory() as session:
        session.add(Workspace(id=ws_id, name=name, policy_json={}))
        await session.commit()
    return ws_id


async def test_100_concurrent_writes_zero_fork() -> None:
    ws_id = await _create_workspace("concurrent-100-test")

    async def _write_one(idx: int) -> None:
        async with async_session_factory() as session:
            await append_audit_log(
                session=session,
                workspace_id=ws_id,
                trace_id=f"trace-{idx}",
                agent_id="agt_concurrent",
                action_type="TOOL_CALL",
                tool_name="repo.read_file",
                raw_payload={"idx": idx},
                verdict="ALLOW",
                rule_matched="RULE_ALLOW_DEFAULT",
                latency_ms=0.25,
            )

    await asyncio.gather(*(_write_one(i) for i in range(100)))

    async with async_session_factory() as session:
        result = await verify_audit_chain(session, ws_id)

    assert result["valid"] is True
    assert result["rows_checked"] == 100


async def test_tamper_detection_catches_mutated_row() -> None:
    ws_id = await _create_workspace("tamper-detect-test")

    row_ids: list[int] = []
    for i in range(3):
        async with async_session_factory() as session:
            row = await append_audit_log(
                session=session,
                workspace_id=ws_id,
                trace_id=f"trace-{i}",
                agent_id="agt_tamper",
                action_type="TOOL_CALL",
                tool_name="repo.write_patch",
                raw_payload={"step": i},
                verdict="BLOCK_AND_KILL",
                rule_matched="RULE_TAINT_EGRESS_BLOCK",
                latency_ms=0.42,
            )
            row_ids.append(row.id)

    tampered_id = row_ids[1]
    async with async_session_factory() as session:
        await session.execute(
            text("UPDATE audit_logs SET verdict = 'ALLOW' WHERE id = :id"),
            {"id": tampered_id},
        )
        await session.commit()

    async with async_session_factory() as session:
        result = await verify_audit_chain(session, ws_id)

    assert result["valid"] is False
    assert result["first_broken_id"] == tampered_id
