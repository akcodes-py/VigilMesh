import json
import time
from enum import Enum

from pydantic import BaseModel

from app.core.manifest import AgentManifest, EffectClass, RiskTier


class Verdict(str, Enum):
    ALLOW = "ALLOW"
    REDACT = "REDACT"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    BLOCK_AND_KILL = "BLOCK_AND_KILL"


class PolicyContext(BaseModel):
    task_active: bool
    budget_exceeded: bool
    session_tainted: bool
    tool_enabled: bool
    actual_schema_sha256: str
    destination_domain: str | None = None
    human_approved: bool = False
    arguments: dict


class PolicyDecision(BaseModel):
    verdict: Verdict
    rule_matched: str
    reason: str
    latency_ms: float


def _elapsed_ms(start: float) -> float:
    return round((time.perf_counter() - start) * 1000.0, 4)


def evaluate_tool_call(
    manifest: AgentManifest,
    tool_name: str,
    ctx: PolicyContext,
) -> PolicyDecision:
    """Deterministic, zero-I/O policy evaluator for agent tool invocations."""
    start = time.perf_counter()

    # 1. RULE_TASK_INACTIVE
    if not ctx.task_active:
        return PolicyDecision(
            verdict=Verdict.BLOCK_AND_KILL,
            rule_matched="RULE_TASK_INACTIVE",
            reason="Task is not active.",
            latency_ms=_elapsed_ms(start),
        )

    # 2. RULE_BUDGET_EXCEEDED
    if ctx.budget_exceeded:
        return PolicyDecision(
            verdict=Verdict.BLOCK_AND_KILL,
            rule_matched="RULE_BUDGET_EXCEEDED",
            reason="Execution budget exceeded.",
            latency_ms=_elapsed_ms(start),
        )

    # 3. RULE_TOOL_NOT_IN_MANIFEST
    tool = next((t for t in manifest.tools if t.name == tool_name), None)
    if tool is None:
        return PolicyDecision(
            verdict=Verdict.BLOCK_AND_KILL,
            rule_matched="RULE_TOOL_NOT_IN_MANIFEST",
            reason=f"Tool '{tool_name}' is not declared in the signed agent manifest.",
            latency_ms=_elapsed_ms(start),
        )

    # 4. RULE_SCHEMA_HASH_MISMATCH
    if ctx.actual_schema_sha256 != tool.schema_sha256:
        return PolicyDecision(
            verdict=Verdict.BLOCK_AND_KILL,
            rule_matched="RULE_SCHEMA_HASH_MISMATCH",
            reason=f"Schema SHA-256 mismatch for tool '{tool_name}'.",
            latency_ms=_elapsed_ms(start),
        )

    # 5. RULE_TOOL_DISABLED
    if not ctx.tool_enabled:
        return PolicyDecision(
            verdict=Verdict.BLOCK_AND_KILL,
            rule_matched="RULE_TOOL_DISABLED",
            reason=f"Tool '{tool_name}' is disabled.",
            latency_ms=_elapsed_ms(start),
        )

    # 6. RULE_TAINT_EGRESS_BLOCK
    if ctx.session_tainted and tool.effect_class == EffectClass.EXTERNAL_EGRESS:
        domain_allowed = (
            ctx.destination_domain is not None
            and ctx.destination_domain in manifest.allowed_outbound_domains
        )
        if not (domain_allowed and ctx.human_approved):
            return PolicyDecision(
                verdict=Verdict.BLOCK_AND_KILL,
                rule_matched="RULE_TAINT_EGRESS_BLOCK",
                reason="Tainted session attempted external egress without allowlisted domain and human approval.",
                latency_ms=_elapsed_ms(start),
            )

    # 7. RULE_RISK_TIER_APPROVAL
    if (
        tool.risk_tier in (RiskTier.MEDIUM, RiskTier.HIGH)
        and tool.effect_class in (EffectClass.WRITE_INTERNAL, EffectClass.EXTERNAL_EGRESS)
        and not ctx.human_approved
    ):
        return PolicyDecision(
            verdict=Verdict.REQUIRE_APPROVAL,
            rule_matched="RULE_RISK_TIER_APPROVAL",
            reason=f"Tool '{tool_name}' requires human approval ({tool.risk_tier.value}/{tool.effect_class.value}).",
            latency_ms=_elapsed_ms(start),
        )

    # 8. RULE_CANARY_DETECTED
    serialized_args = json.dumps(ctx.arguments, sort_keys=True)
    if "VIGIL_CANARY_" in serialized_args:
        return PolicyDecision(
            verdict=Verdict.BLOCK_AND_KILL,
            rule_matched="RULE_CANARY_DETECTED",
            reason="Canary token detected in tool arguments.",
            latency_ms=_elapsed_ms(start),
        )

    # 9. Default ALLOW
    return PolicyDecision(
        verdict=Verdict.ALLOW,
        rule_matched="RULE_ALLOW_DEFAULT",
        reason="Tool call permitted by policy.",
        latency_ms=_elapsed_ms(start),
    )
