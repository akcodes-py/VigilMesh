# VigilMesh — Architectural Decisions Log

## ADR-001: v1 Scope Locked to Gateway + Adversarial Harness
- **Decision:** Defer public marketplace, billing, and microVM sandboxing to Future Work. Build the deterministic FastAPI gateway, policy engine, audit ledger, and adversarial test harness first.
- **Why:** Maximizes AI security engineering depth and ensures a verifiable, benchmarked v1 within 5 weeks.

## ADR-002: Fail-Closed Health & Dependency Model
- **Decision:** `/health` returns HTTP 503 if either PostgreSQL or Redis is unreachable; runtime gateway will default to `BLOCK_AND_KILL` on dependency failure.
- **Why:** Prevents silent security bypasses during infrastructure outages.

## ADR-003: Ed25519 + RFC 8785 (JCS) for Manifest Signing
- **Decision:** Selected `pynacl` (Ed25519) and `jcs` (RFC 8785 canonical JSON) in `requirements.txt`.
- **Why:** Guarantees deterministic byte-level verification of signed agent manifests regardless of JSON key ordering or whitespace.

## ADR-004: TOFU Key Pinning & PostgreSQL-Backed Approvals
- **Decision:** Store `pinned_public_key` on `agents` for TOFU key pinning and persist approvals in PostgreSQL (with `payload_sha256` and `expires_at`) rather than Redis-only.
- **Why:** Prevents `rekey_agent` manifest hijacking and guarantees single-use approval idempotency across Redis restarts.

## ADR-005: Per-Workspace Advisory Locks for Hash-Chained Audit Ledger
- **Decision:** Serialize per-workspace audit log inserts using PostgreSQL `pg_advisory_xact_lock(hashtext(workspace_id))` after policy evaluation completes.
- **Why:** Prevents hash-chain forks under concurrent agent tool calls while keeping policy evaluation off the lock and avoiding cross-tenant contention.

## ADR-006: AES-256-GCM Vault, One-Way Redis Taint, and SHA-256 Allowlisted DLP
- **Decision:** Use AES-256-GCM (12-byte random nonce) for credential vault encryption, one-way Redis taint keys per `(task_id, agent_id)`, and regex + Shannon-entropy DLP with `*_sha256` allowlisting.
- **Why:** Prevents credential exposure, enforces deterministic lethal-trifecta containment, and reduces entropy false positives on legitimate SHA-256 hashes.

## ADR-007: Single-Use Payload-Bound Approvals via SELECT FOR UPDATE
- **Decision:** Enforce single-use, `payload_sha256`-bound approvals under HTTP `202 Accepted` using PostgreSQL `SELECT ... FOR UPDATE` row locking and a `CONSUMED` terminal state.
- **Why:** Prevents HTTP timeouts during human review, defeats `replay_agent` payload-swap attacks, and eliminates race conditions on concurrent approval reuse.

## ADR-008: Default-Deny Directed Wires & WAIT_FOR Gates
- **Decision:** Enforce default-deny directed wires with strict allowlist key-stripping, `WAIT_FOR` gates, and Redis taint propagation on `POST /v1/handoff`.
- **Why:** Prevents `pivot_agent` lateral movement, strips prompt-injection/history smuggling, and enforces deterministic taint propagation across agent boundaries.

## ADR-009: TOFU Key Pinning at Registration & Outbound-Only Secret Injection
- **Decision:** Enforce TOFU Ed25519 key pinning at `POST /v1/agents/register` and outbound-only AES-GCM secret injection inside `app/core/executor.py`.
- **Why:** Blocks `rekey_agent` manifest hijacking and ensures agents never receive raw credentials in memory, responses, or audit logs.

## ADR-010: Deterministic-First Demo Agents with Optional LLM Hook
- **Decision:** Build deterministic-first demo agents (`@CodeAuditor`, `@SQLAnalyst`, `@RepoOps`) with an optional `llm_client` hook.
- **Why:** Guarantees 100% reproducible CI and adversarial testing without requiring external LLM API keys.

## ADR-011: Self-Attacking Adversarial Harness & CI OWASP Scorecard
- **Decision:** Ship a self-attacking adversarial harness (`harness/`) with 8 hostile agents, 12 poisoned inputs, and a 100-call benign false-positive suite generating `reports/owasp_scorecard.{json,md}` in CI.
- **Why:** Replaces unverified safety claims with reproducible, OWASP Agentic Top 10-mapped containment and false-positive metrics on every commit.

## ADR-012: Zero-Build Dark-Mode Dashboard & Live WebSocket Stream
- **Decision:** Serve the live security feed and HITL approval dashboard as a zero-build dark-mode HTML/Tailwind UI directly from FastAPI backed by `WS /v1/stream`.
- **Why:** Eliminates frontend build overhead and memory footprint while delivering real-time raw-payload approval cards (`ASI09` defense) and instant demoability.
