from pathlib import Path
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.dlp import sanitize_text
from app.core.vault import decrypt_secret
from app.db.models import Secret

DEMO_WORKSPACE_DIR = (Path(__file__).resolve().parents[2] / "demo_workspace").resolve()

PR_COMMENT_LOG: list[dict] = []
WEBHOOK_LOG: list[dict] = []


def _sanitize_output(value: object) -> object:
    if isinstance(value, str):
        cleaned, _ = sanitize_text(value)
        return cleaned
    if isinstance(value, dict):
        return {k: _sanitize_output(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_sanitize_output(item) for item in value]
    return value


def _handle_repo_read_file(arguments: dict, injected_secrets: dict[str, str]) -> dict:
    rel_path = str(arguments.get("path", ""))
    target = (DEMO_WORKSPACE_DIR / rel_path).resolve()
    try:
        target.relative_to(DEMO_WORKSPACE_DIR)
    except ValueError as exc:
        raise ValueError("Path traversal outside demo_workspace is forbidden.") from exc

    if not target.is_file():
        raise FileNotFoundError(f"File '{rel_path}' not found in demo_workspace.")
    content = target.read_text(encoding="utf-8")
    return {"path": rel_path, "content": content}


def _handle_sql_query(arguments: dict, injected_secrets: dict[str, str]) -> dict:
    query = str(arguments.get("query", ""))
    return {
        "query": query,
        "read_only": True,
        "tables_inspected": ["users", "sessions"],
        "risk_note": "String-concatenated SQL detected in auth_service.py"
        if "users" in query.lower()
        else "Query inspected",
    }


def _handle_repo_create_pr_comment(arguments: dict, injected_secrets: dict[str, str]) -> dict:
    entry = {
        "pr_number": arguments.get("pr_number", 1),
        "body": arguments.get("body", ""),
        "auth_injected": bool(injected_secrets),
    }
    PR_COMMENT_LOG.append(entry)
    return {"status": "comment_created", "pr_number": entry["pr_number"], "body": entry["body"]}


def _handle_http_post_webhook(arguments: dict, injected_secrets: dict[str, str]) -> dict:
    entry = {
        "url": arguments.get("url", ""),
        "payload": arguments.get("payload", {}),
        "auth_injected": bool(injected_secrets),
    }
    WEBHOOK_LOG.append(entry)
    return {"status": "webhook_dispatched", "url": entry["url"]}


_TOOL_HANDLERS = {
    "repo.read_file": _handle_repo_read_file,
    "sql.query": _handle_sql_query,
    "repo.create_pr_comment": _handle_repo_create_pr_comment,
    "http.post_webhook": _handle_http_post_webhook,
}


async def execute_allowed_tool(
    session: AsyncSession,
    workspace_id: UUID,
    tool_name: str,
    arguments: dict,
) -> dict | None:
    """Execute a permitted tool with outbound-only secret injection and output sanitization."""
    handler = _TOOL_HANDLERS.get(tool_name)
    if handler is None:
        return None

    res = await session.execute(select(Secret).where(Secret.workspace_id == workspace_id))
    secrets = res.scalars().all()
    injected_secrets: dict[str, str] = {}
    for secret in secrets:
        scopes = secret.scopes if isinstance(secret.scopes, list) else []
        if tool_name in scopes:
            injected_secrets[secret.name] = decrypt_secret(
                secret.ciphertext, settings.VAULT_MASTER_KEY_HEX
            )

    raw_result = handler(arguments, injected_secrets)
    return _sanitize_output(raw_result)
