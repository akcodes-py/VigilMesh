import pytest
import redis.asyncio as aioredis
from httpx import ASGITransport, AsyncClient

import app.db.redis_client as redis_module
from app.config import settings
from app.db.postgres import engine
from app.main import app


@pytest.mark.asyncio
async def test_health_ok(monkeypatch) -> None:
    """GET /health returns 200 when PostgreSQL and Redis are reachable."""
    await engine.dispose()
    fresh_redis = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
    monkeypatch.setattr(redis_module, "redis_client", fresh_redis)
    try:
        async with AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            response = await client.get("/health")

        assert response.status_code == 200
        assert response.json() == {
            "status": "ok",
            "postgres": "up",
            "redis": "up",
        }
    finally:
        await fresh_redis.aclose()
        await engine.dispose()
