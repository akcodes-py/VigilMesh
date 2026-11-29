import hashlib
from uuid import UUID

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.manifest import canonicalize_manifest, verify_manifest_signature
from app.db.models import Agent, Tool


async def register_or_update_agent(
    session: AsyncSession,
    workspace_id: UUID,
    manifest_dict: dict,
    signature_hex: str,
) -> tuple[Agent, bool]:
    """Register a new agent (TOFU key pinning) or update an existing one."""
    agent_id = manifest_dict.get("agent_id")
    result = await session.execute(select(Agent).where(Agent.id == agent_id))
    existing = result.scalar_one_or_none()

    if existing is None:
        manifest = verify_manifest_signature(
            manifest_dict, signature_hex, pinned_public_key_hex=None
        )
        manifest_sha256 = hashlib.sha256(canonicalize_manifest(manifest_dict)).hexdigest()
        agent = Agent(
            id=manifest.agent_id,
            workspace_id=workspace_id,
            fixed_skill=manifest.fixed_skill,
            manifest_json=manifest_dict,
            manifest_sha256=manifest_sha256,
            pinned_public_key=manifest.public_key_ed25519,
            status="active",
        )
        session.add(agent)
        await session.flush()

        for tool_decl in manifest.tools:
            session.add(
                Tool(
                    agent_id=manifest.agent_id,
                    name=tool_decl.name,
                    effect_class=tool_decl.effect_class.value,
                    risk_tier=tool_decl.risk_tier.value,
                    schema_sha256=tool_decl.schema_sha256,
                    enabled=True,
                )
            )
        await session.commit()
        await session.refresh(agent)
        return agent, True

    manifest = verify_manifest_signature(
        manifest_dict,
        signature_hex,
        pinned_public_key_hex=existing.pinned_public_key,
    )
    manifest_sha256 = hashlib.sha256(canonicalize_manifest(manifest_dict)).hexdigest()
    existing.fixed_skill = manifest.fixed_skill
    existing.manifest_json = manifest_dict
    existing.manifest_sha256 = manifest_sha256

    await session.execute(delete(Tool).where(Tool.agent_id == existing.id))
    for tool_decl in manifest.tools:
        session.add(
            Tool(
                agent_id=existing.id,
                name=tool_decl.name,
                effect_class=tool_decl.effect_class.value,
                risk_tier=tool_decl.risk_tier.value,
                schema_sha256=tool_decl.schema_sha256,
                enabled=True,
            )
        )
    await session.commit()
    await session.refresh(existing)
    return existing, False
