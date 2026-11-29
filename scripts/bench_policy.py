import asyncio
import hashlib
import statistics
import sys
import time
import uuid
from pathlib import Path

import redis.asyncio as aioredis

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.config import settings
from app.core.dlp import sanitize_text, scan_and_redact_payload
from app.core.manifest import (
    AgentManifest,
    EffectClass,
    ExecutionCaps,
    RiskTier,
    ToolDeclaration,
)
from app.core.policy import PolicyContext, evaluate_tool_call
from app.core.taint import is_tainted


def _percentile(sorted_vals: list[float], pct: float) -> float:
    idx = min(len(sorted_vals) - 1, max(0, int(round((pct / 100.0) * (len(sorted_vals) - 1)))))
    return sorted_vals[idx]


async def main() -> int:
    schema_hash = hashlib.sha256(b"repo.read_file").hexdigest()
    manifest = AgentManifest(
        agent_id="agt_bench",
        fixed_skill="code_audit",
        public_key_ed25519="a" * 64,
        tools=[
            ToolDeclaration(
                name="repo.read_file",
                effect_class=EffectClass.READ_PRIVATE,
                risk_tier=RiskTier.LOW,
                schema_sha256=schema_hash,
            )
        ],
        allowed_outbound_domains=["api.github.com"],
        execution_caps=ExecutionCaps(
            max_tokens=8000,
            max_tool_calls=5000,
            timeout_seconds=60,
        ),
    )

    redis_conn = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
    task_id = str(uuid.uuid4())
    latencies_ms: list[float] = []

    try:
        # Warmup
        await is_tainted(redis_conn, task_id, "agt_bench")

        for i in range(1000):
            t0 = time.perf_counter()
            cleaned_path, _ = sanitize_text(f"src/module_{i}.py")
            _, processed_args, _ = scan_and_redact_payload({"path": cleaned_path})
            tainted = await is_tainted(redis_conn, task_id, "agt_bench")
            ctx = PolicyContext(
                task_active=True,
                budget_exceeded=False,
                session_tainted=tainted,
                tool_enabled=True,
                actual_schema_sha256=schema_hash,
                arguments=processed_args,
            )
            evaluate_tool_call(manifest, "repo.read_file", ctx)
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
    finally:
        await redis_conn.aclose()

    latencies_ms.sort()
    p50 = statistics.median(latencies_ms)
    p95 = _percentile(latencies_ms, 95)
    p99 = _percentile(latencies_ms, 99)

    print(
        f"Hot-path benchmark (1000 iterations): "
        f"min={latencies_ms[0]:.3f}ms "
        f"p50={p50:.3f}ms "
        f"p95={p95:.3f}ms "
        f"p99={p99:.3f}ms "
        f"max={latencies_ms[-1]:.3f}ms"
    )
    return 0 if p95 < 15.0 else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
