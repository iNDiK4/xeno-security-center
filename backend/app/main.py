import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.middleware.audit import AuditMiddleware
from app.middleware.auth import AuthMiddleware
from app.middleware.request_context import RequestContextMiddleware,configure_logging

from app.database import engine, Base
from app.routers import scans, findings, assets, dashboard, ai, tools, posture, reports, system, schedules, credentials, security_events, external_scopes, greenbone, auth, users, intelligence, tokens, audit, exposure_changes, notifications, setup, remediation, risk_exceptions, collectors
from app.security import bootstrap_admin


@asynccontextmanager
async def lifespan(app: FastAPI):
    configure_logging()
    # Startup: create tables if not exist
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    await bootstrap_admin()
    yield
    # Shutdown
    await engine.dispose()


app = FastAPI(
    title="XENO Security",
    description="Коммерческий сканер безопасности локальной инфраструктуры",
    version="1.3.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(AuditMiddleware)
app.add_middleware(AuthMiddleware)
app.add_middleware(RequestContextMiddleware)

app.include_router(scans.router)
app.include_router(findings.router)
app.include_router(assets.router)
app.include_router(dashboard.router)
app.include_router(ai.router)
app.include_router(tools.router)
app.include_router(posture.router)
app.include_router(reports.router)
app.include_router(system.router)
app.include_router(schedules.router)
app.include_router(credentials.router)
app.include_router(security_events.router)
app.include_router(external_scopes.router)
app.include_router(greenbone.router)
app.include_router(auth.router)
app.include_router(users.router)
app.include_router(intelligence.router)
app.include_router(tokens.router)
app.include_router(audit.router)
app.include_router(exposure_changes.router)
app.include_router(notifications.router)
app.include_router(setup.router)
app.include_router(remediation.router)
app.include_router(risk_exceptions.router)
app.include_router(collectors.admin_router)
app.include_router(collectors.agent_router)


@app.get("/api/health")
async def health_check():
    from sqlalchemy import text
    from app.database import AsyncSessionLocal
    try:
        async with AsyncSessionLocal() as db: await db.execute(text("SELECT 1"))
        database="ok"
    except Exception: database="error"
    return {"status": "ok" if database=="ok" else "degraded", "service": "XENO Security", "version": "1.3.0", "database":database}
