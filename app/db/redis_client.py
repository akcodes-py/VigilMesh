import redis.asyncio as aioredis

from app.config import settings

redis_client = aioredis.from_url(
    settings.REDIS_URL,
    decode_responses=True,
)


async def check_redis_health() -> bool:
    """Verify Redis connectivity with a PING command."""
    try:
        return bool(await redis_client.ping())
    except Exception:
        return False
