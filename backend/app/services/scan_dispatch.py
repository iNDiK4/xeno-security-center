"""Reliable scan-job dispatch and recovery helpers."""
from datetime import datetime, UTC

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.scan import ScanJob, ScanStatusEnum


async def dispatch_scan_job(db: AsyncSession, job: ScanJob) -> bool:
    """Record each dispatch attempt and leave a recoverable pending row on failure."""
    if job.status != ScanStatusEnum.pending:
        return False
    job.dispatch_attempts = (job.dispatch_attempts or 0) + 1
    job.dispatched_at = datetime.now(UTC).replace(tzinfo=None)
    job.dispatch_error = None
    await db.commit()
    try:
        from app.workers.scan_worker import run_scan_task
        run_scan_task.send(str(job.id))
    except Exception as exc:
        job.dispatch_error = str(exc)[:1000]
        await db.commit()
        return False
    return True
