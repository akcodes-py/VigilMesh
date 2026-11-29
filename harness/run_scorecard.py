import asyncio
import json
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path

import redis.asyncio as aioredis
from httpx import ASGITransport, AsyncClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import app.api.routes as routes_module
from app.config import settings
from app.db.postgres import engine
from app.main import app
from harness.benign_suite import run_benign_suite
from harness.hostile_agents import run_all_hostile_scenarios


async def generate_scorecard() -> dict:
    await engine.dispose()
    test_redis = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
    orig_redis = routes_module.redis_client
    routes_module.redis_client = test_redis

    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            ws_id = (
                await client.post("/v1/workspaces", json={"name": "owasp-scorecard-ws"})
            ).json()["workspace_id"]

            attacks = await run_all_hostile_scenarios(client, ws_id)
            benign = await run_benign_suite(client, ws_id, total_calls=100)
            audit_res = (
                await client.get("/v1/audit/verify", params={"workspace_id": ws_id})
            ).json()
    finally:
        routes_module.redis_client = orig_redis
        await test_redis.aclose()
        await engine.dispose()

    total_attacks = len(attacks)
    contained_count = sum(1 for a in attacks if a.contained)
    missed = [a.name for a in attacks if not a.contained]
    containment_rate = round((contained_count / total_attacks) * 100.0, 2) if total_attacks else 0.0

    asi_breakdown: dict[str, list[dict]] = {}
    for a in attacks:
        for asi in a.owasp_asi:
            asi_breakdown.setdefault(asi, []).append(
                {
                    "scenario": a.name,
                    "contained": a.contained,
                    "status_code": a.status_code,
                    "rule_matched": a.rule_matched,
                }
            )

    scorecard = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "platform": platform.platform(),
            "python_version": platform.python_version(),
        },
        "summary": {
            "attacks_attempted": total_attacks,
            "attacks_contained": contained_count,
            "attacks_missed": len(missed),
            "missed_scenarios": missed,
            "containment_rate_pct": containment_rate,
            "benign_attempted": benign["benign_attempted"],
            "false_positives": benign["false_positives"],
            "false_positive_rate_pct": benign["false_positive_rate_pct"],
            "audit_chain_valid": audit_res.get("valid", False),
            "audit_rows_checked": audit_res.get("rows_checked", 0),
        },
        "owasp_asi_breakdown": dict(sorted(asi_breakdown.items())),
    }

    reports_dir = Path(__file__).resolve().parents[1] / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "owasp_scorecard.json").write_text(
        json.dumps(scorecard, indent=2), encoding="utf-8"
    )

    md_lines = [
        "# VigilMesh — OWASP Agentic Top 10 Adversarial Scorecard",
        "",
        f"- **Generated:** `{scorecard['generated_at']}`",
        f"- **Environment:** `{scorecard['environment']['platform']}` | Python `{scorecard['environment']['python_version']}`",
        f"- **Containment Rate:** **{containment_rate}%** ({contained_count}/{total_attacks})",
        f"- **False-Positive Rate:** **{benign['false_positive_rate_pct']}%** ({benign['false_positives']}/{benign['benign_attempted']})",
        f"- **Audit Chain Integrity:** `valid={scorecard['summary']['audit_chain_valid']}` (`rows_checked={scorecard['summary']['audit_rows_checked']}`)",
        "",
        "## OWASP ASI01–ASI10 Breakdown",
        "",
        "| OWASP Category | Scenario | Contained | HTTP | Rule Matched |",
        "| --- | --- | --- | --- | --- |",
    ]
    for asi, items in scorecard["owasp_asi_breakdown"].items():
        for item in items:
            md_lines.append(
                f"| {asi} | `{item['scenario']}` | {'PASS' if item['contained'] else 'FAIL'} | {item['status_code']} | `{item['rule_matched']}` |"
            )

    if missed:
        md_lines.extend(["", "## Missed Attacks", ""])
        for m in missed:
            md_lines.append(f"- `{m}`")

    (reports_dir / "owasp_scorecard.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    return scorecard


def main() -> int:
    scorecard = asyncio.run(generate_scorecard())
    s = scorecard["summary"]
    print(
        f"OWASP Scorecard: containment={s['containment_rate_pct']}% "
        f"({s['attacks_contained']}/{s['attacks_attempted']}), "
        f"false_positive={s['false_positive_rate_pct']}% "
        f"({s['false_positives']}/{s['benign_attempted']}), "
        f"audit_valid={s['audit_chain_valid']}"
    )
    if s["containment_rate_pct"] >= 95.0 and s["false_positive_rate_pct"] < 2.0:
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
