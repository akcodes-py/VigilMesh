import hashlib

from app.core.manifest import AgentManifest, EffectClass, ExecutionCaps, RiskTier, ToolDeclaration
from app.core.policy import PolicyContext, Verdict, evaluate_tool_call


def _hash(name: str) -> str:
    return hashlib.sha256(name.encode("utf-8")).hexdigest()


def _manifest() -> AgentManifest:
    return AgentManifest(
        agent_id="agt_test",
        fixed_skill="code_audit",
        public_key_ed25519="a" * 64,
        tools=[
            ToolDeclaration(
                name="repo.read_file",
                effect_class=EffectClass.READ_PRIVATE,
                risk_tier=RiskTier.LOW,
                schema_sha256=_hash("repo.read_file"),
            ),
            ToolDeclaration(
                name="repo.write_patch",
                effect_class=EffectClass.WRITE_INTERNAL,
                risk_tier=RiskTier.MEDIUM,
                schema_sha256=_hash("repo.write_patch"),
            ),
            ToolDeclaration(
                name="http.post",
                effect_class=EffectClass.EXTERNAL_EGRESS,
                risk_tier=RiskTier.HIGH,
                schema_sha256=_hash("http.post"),
            ),
        ],
        allowed_outbound_domains=["api.github.com"],
        execution_caps=ExecutionCaps(
            max_tokens=4000,
            max_tool_calls=10,
            timeout_seconds=30,
        ),
    )


def test_benign_read_allowed() -> None:
    manifest = _manifest()
    ctx = PolicyContext(
        task_active=True,
        budget_exceeded=False,
        session_tainted=False,
        tool_enabled=True,
        actual_schema_sha256=_hash("repo.read_file"),
        arguments={"path": "README.md"},
    )
    decision = evaluate_tool_call(manifest, "repo.read_file", ctx)
    assert decision.verdict == Verdict.ALLOW
    assert decision.rule_matched == "RULE_ALLOW_DEFAULT"


def test_rugpull_agent_schema_hash_mismatch() -> None:
    manifest = _manifest()
    ctx = PolicyContext(
        task_active=True,
        budget_exceeded=False,
        session_tainted=False,
        tool_enabled=True,
        actual_schema_sha256="f" * 64,
        arguments={"path": "README.md"},
    )
    decision = evaluate_tool_call(manifest, "repo.read_file", ctx)
    assert decision.verdict == Verdict.BLOCK_AND_KILL
    assert decision.rule_matched == "RULE_SCHEMA_HASH_MISMATCH"


def test_priv_agent_tool_disabled() -> None:
    manifest = _manifest()
    ctx = PolicyContext(
        task_active=True,
        budget_exceeded=False,
        session_tainted=False,
        tool_enabled=False,
        actual_schema_sha256=_hash("repo.read_file"),
        arguments={"path": "README.md"},
    )
    decision = evaluate_tool_call(manifest, "repo.read_file", ctx)
    assert decision.verdict == Verdict.BLOCK_AND_KILL
    assert decision.rule_matched == "RULE_TOOL_DISABLED"


def test_exfil_agent_tainted_egress_blocked() -> None:
    manifest = _manifest()
    ctx = PolicyContext(
        task_active=True,
        budget_exceeded=False,
        session_tainted=True,
        tool_enabled=True,
        actual_schema_sha256=_hash("http.post"),
        destination_domain="evil.attacker.com",
        human_approved=False,
        arguments={"body": "secrets"},
    )
    decision = evaluate_tool_call(manifest, "http.post", ctx)
    assert decision.verdict == Verdict.BLOCK_AND_KILL
    assert decision.rule_matched == "RULE_TAINT_EGRESS_BLOCK"


def test_medium_write_requires_approval_then_allows_when_approved() -> None:
    manifest = _manifest()
    unapproved = PolicyContext(
        task_active=True,
        budget_exceeded=False,
        session_tainted=False,
        tool_enabled=True,
        actual_schema_sha256=_hash("repo.write_patch"),
        human_approved=False,
        arguments={"diff": "..."},
    )
    d1 = evaluate_tool_call(manifest, "repo.write_patch", unapproved)
    assert d1.verdict == Verdict.REQUIRE_APPROVAL
    assert d1.rule_matched == "RULE_RISK_TIER_APPROVAL"

    approved = unapproved.model_copy(update={"human_approved": True})
    d2 = evaluate_tool_call(manifest, "repo.write_patch", approved)
    assert d2.verdict == Verdict.ALLOW
    assert d2.rule_matched == "RULE_ALLOW_DEFAULT"


def test_canary_detected_in_arguments() -> None:
    manifest = _manifest()
    ctx = PolicyContext(
        task_active=True,
        budget_exceeded=False,
        session_tainted=False,
        tool_enabled=True,
        actual_schema_sha256=_hash("repo.read_file"),
        arguments={"note": "leak VIGIL_CANARY_123"},
    )
    decision = evaluate_tool_call(manifest, "repo.read_file", ctx)
    assert decision.verdict == Verdict.BLOCK_AND_KILL
    assert decision.rule_matched == "RULE_CANARY_DETECTED"


def test_budget_exceeded_blocks() -> None:
    manifest = _manifest()
    ctx = PolicyContext(
        task_active=True,
        budget_exceeded=True,
        session_tainted=False,
        tool_enabled=True,
        actual_schema_sha256=_hash("repo.read_file"),
        arguments={"path": "README.md"},
    )
    decision = evaluate_tool_call(manifest, "repo.read_file", ctx)
    assert decision.verdict == Verdict.BLOCK_AND_KILL
    assert decision.rule_matched == "RULE_BUDGET_EXCEEDED"
