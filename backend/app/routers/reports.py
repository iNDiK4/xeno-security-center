import csv
import io
from datetime import datetime
from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse, HTMLResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.asset import Asset
from app.models.finding import Finding
from app.models.scan import ScanJob

router = APIRouter(prefix="/api/reports", tags=["Отчёты"])


@router.get("/export.csv")
async def export_csv(db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(Finding).order_by(Finding.risk_score.desc().nullslast()))).scalars().all()
    out = io.StringIO()
    out.write('\ufeff')
    writer = csv.writer(out)
    writer.writerow(["ID", "Критичность", "Риск", "CVE", "Название", "Сканер", "Рекомендация", "Обнаружено"])
    for f in rows:
        writer.writerow([str(f.id), f.severity.value, f.risk_score or "", ", ".join(f.cve_ids or []), f.title, f.scanner_engine, f.remediation or "", f.created_at.isoformat()])
    data = out.getvalue().encode("utf-8")
    return StreamingResponse(iter([data]), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="xeno-findings-{datetime.utcnow():%Y%m%d-%H%M}.csv"'})


@router.get("/executive.html", response_class=HTMLResponse)
async def executive(db: AsyncSession = Depends(get_db)):
    assets = (await db.execute(select(Asset))).scalars().all()
    findings = (await db.execute(select(Finding).order_by(Finding.risk_score.desc().nullslast()))).scalars().all()
    counts = {s: sum(1 for f in findings if f.severity.value == s) for s in ["critical", "high", "medium", "low", "info"]}
    rows = "".join(f"<tr><td>{f.severity.value}</td><td>{f.title}</td><td>{f.risk_score or 0:.1f}</td><td>{', '.join(f.cve_ids or [])}</td><td>{f.remediation or 'Требуется проверка'}</td></tr>" for f in findings[:50])
    return f'''<!doctype html><html lang="ru"><meta charset="utf-8"><title>XENO — отчёт</title><style>body{{font:14px Arial;color:#14213d;margin:40px}}h1{{color:#0f5fff}}.kpi{{display:inline-block;padding:14px 22px;margin:6px;background:#eef4ff;border-radius:10px}}table{{width:100%;border-collapse:collapse;margin-top:24px}}th,td{{text-align:left;padding:9px;border-bottom:1px solid #ddd}}th{{background:#14213d;color:white}}@media print{{button{{display:none}}}}</style><button onclick="print()">Печать / PDF</button><h1>XENO Security — отчёт о состоянии защиты</h1><p>Сформирован {datetime.now():%d.%m.%Y %H:%M}</p><div class="kpi">Активы: <b>{len(assets)}</b></div><div class="kpi">Критические: <b>{counts['critical']}</b></div><div class="kpi">Высокие: <b>{counts['high']}</b></div><div class="kpi">Всего находок: <b>{len(findings)}</b></div><h2>Приоритетные находки</h2><table><tr><th>Уровень</th><th>Находка</th><th>Риск</th><th>CVE</th><th>Действие</th></tr>{rows}</table></html>'''
