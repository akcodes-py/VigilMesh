import asyncio
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse

from app.api.routes import router as v1_router
from app.db.postgres import check_postgres_health
from app.db.redis_client import check_redis_health

app = FastAPI(title="VigilMesh Gateway")
app.include_router(v1_router)

_INDEX_HTML = Path(__file__).resolve().parent / "static" / "index.html"


@app.get("/")
async def dashboard() -> FileResponse:
    """Serve the minimal dark-mode VigilMesh security dashboard."""
    return FileResponse(_INDEX_HTML, media_type="text/html")


@app.get("/health")
async def health() -> JSONResponse:
    """Fail-closed health check verifying PostgreSQL and Redis availability."""
    pg_ok, redis_ok = await asyncio.gather(
        check_postgres_health(),
        check_redis_health(),
    )

    payload = {
        "status": "ok" if (pg_ok and redis_ok) else "degraded",
        "postgres": "up" if pg_ok else "down",
        "redis": "up" if redis_ok else "down",
    }
    status_code = 200 if (pg_ok and redis_ok) else 503
    return JSONResponse(status_code=status_code, content=payload)
