import uuid
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.finding import Finding
from app.config import settings

router = APIRouter(prefix="/api/ai", tags=["AI"])


@router.post("/explain")
async def ai_explain(finding_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    from app.services.ai_explainer import explain_finding as _explain

    finding = (await db.execute(select(Finding).where(Finding.id == finding_id))).scalar_one_or_none()
    if not finding:
        raise HTTPException(status_code=404, detail="Находка не найдена")

    explanation = await _explain(finding, settings)
    finding.ai_explanation = explanation
    from datetime import datetime
    finding.ai_explanation_at = datetime.utcnow()
    await db.commit()
    return {"finding_id": str(finding.id), "explanation": explanation}


@router.get("/models")
async def list_models():
    import httpx
    import os
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.get(
                f"{settings.AI_API_BASE_URL}/models",
                headers={"Authorization": f"Bearer {settings.AI_API_KEY}"},
            )
            resp.raise_for_status()
            data = resp.json()
            models = [m["id"] for m in data.get("data", [])]
            return {"models": models}
    except Exception:
        return {"models": [settings.AI_MODEL], "note": "Не удалось получить список моделей, используется настроенная"}


@router.post("/configure")
async def configure_ai(
    api_base_url: str | None = None,
    api_key: str | None = None,
    model: str | None = None,
):
    """Update AI configuration in runtime settings."""
    if api_base_url:
        settings.AI_API_BASE_URL = api_base_url
    if api_key:
        settings.AI_API_KEY = api_key
    if model:
        settings.AI_MODEL = model
    return {
        "message": "Конфигурация AI обновлена",
        "api_base_url": settings.AI_API_BASE_URL,
        "model": settings.AI_MODEL,
    }
