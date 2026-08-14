import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.database import engine, Base
from app.routers import scans, findings, assets, dashboard, ai, tools


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: create tables if not exist
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield
    # Shutdown
    await engine.dispose()


app = FastAPI(
    title="XENO Security",
    description="Коммерческий сканер безопасности локальной инфраструктуры",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(scans.router)
app.include_router(findings.router)
app.include_router(assets.router)
app.include_router(dashboard.router)
app.include_router(ai.router)
app.include_router(tools.router)


@app.get("/api/health")
async def health_check():
    return {"status": "ok", "service": "XENO Security", "version": "1.0.0"}
