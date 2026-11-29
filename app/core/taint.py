from redis.asyncio import Redis


class FailClosedError(Exception):
    """Raised when Redis is unreachable or fails during security state checks."""


def _taint_key(task_id: str, agent_id: str) -> str:
    return f"vigil:taint:{task_id}:{agent_id}"


def _calls_key(task_id: str) -> str:
    return f"vigil:calls:{task_id}"


def _hops_key(task_id: str) -> str:
    return f"vigil:hops:{task_id}"


async def mark_tainted(
    redis: Redis,
    task_id: str,
    agent_id: str,
    ttl_s: int = 86400,
) -> None:
    """Mark an agent session as tainted for the duration of a task."""
    try:
        await redis.set(_taint_key(task_id, agent_id), "1", ex=ttl_s)
    except Exception as exc:
        raise FailClosedError("Redis failure while marking session tainted.") from exc


async def is_tainted(redis: Redis, task_id: str, agent_id: str) -> bool:
    """Return True if the agent session is tainted for the given task."""
    try:
        return bool(await redis.exists(_taint_key(task_id, agent_id)))
    except Exception as exc:
        raise FailClosedError("Redis failure while checking session taint.") from exc


async def propagate_taint(
    redis: Redis,
    task_id: str,
    source_agent: str,
    target_agent: str,
    inherit_taint: bool,
) -> bool:
    """Propagate taint from source_agent to target_agent when inherit_taint is True."""
    if not inherit_taint:
        return False
    if await is_tainted(redis, task_id, source_agent):
        await mark_tainted(redis, task_id, target_agent)
        return True
    return False


async def check_and_increment_tool_calls(
    redis: Redis,
    task_id: str,
    max_tool_calls: int,
) -> bool:
    """Atomically increment tool call counter; return True if within budget."""
    key = _calls_key(task_id)
    try:
        count = int(await redis.incr(key))
        if count == 1:
            await redis.expire(key, 86400)
        return count <= max_tool_calls
    except Exception as exc:
        raise FailClosedError("Redis failure while checking tool call budget.") from exc


async def check_and_increment_hops(
    redis: Redis,
    task_id: str,
    max_hops: int = 5,
) -> bool:
    """Atomically increment agent hop counter; return True if within max_hops."""
    key = _hops_key(task_id)
    try:
        count = int(await redis.incr(key))
        if count == 1:
            await redis.expire(key, 86400)
        return count <= max_hops
    except Exception as exc:
        raise FailClosedError("Redis failure while checking hop circuit breaker.") from exc
