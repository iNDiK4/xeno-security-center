import asyncio, logging
from datetime import datetime, timedelta
from sqlalchemy import select, update
from app.database import AsyncSessionLocal
from app.models.schedule import ScanSchedule
from app.models.scan import ScanJob, ScanStatusEnum
from app.services.scan_dispatch import dispatch_scan_job
from app.services.notifications import process_pending
from app.services.risk_exceptions import expire_due_risk_exceptions

logging.basicConfig(level=logging.INFO); log=logging.getLogger("xeno.scheduler")
async def tick():
    now=datetime.utcnow()
    async with AsyncSessionLocal() as db:
        await process_pending(db)
        await expire_due_risk_exceptions(db, now)
        await db.execute(update(ScanJob).where(ScanJob.status==ScanStatusEnum.running,ScanJob.started_at < now-timedelta(hours=2)).values(status=ScanStatusEnum.failed,error_message="Превышено время выполнения",completed_at=now))
        recoverable=(await db.execute(select(ScanJob).where(
            ScanJob.status==ScanStatusEnum.pending,
            ScanJob.dispatched_at.is_not(None),
            ScanJob.dispatched_at < now-timedelta(minutes=2),
            ScanJob.dispatch_attempts < 3,
        ).with_for_update(skip_locked=True))).scalars().all()
        exhausted=(await db.execute(select(ScanJob).where(
            ScanJob.status==ScanStatusEnum.pending,
            ScanJob.dispatched_at.is_not(None),
            ScanJob.dispatched_at < now-timedelta(minutes=2),
            ScanJob.dispatch_attempts >= 3,
        ).with_for_update(skip_locked=True))).scalars().all()
        for job in exhausted:
            job.status=ScanStatusEnum.failed;job.completed_at=now
            job.error_message="Не удалось доставить задание воркеру после трёх попыток"
        rows=(await db.execute(select(ScanSchedule).where(ScanSchedule.enabled.is_(True),ScanSchedule.next_run_at<=now).with_for_update(skip_locked=True))).scalars().all()
        jobs=[]
        for schedule in rows:
            job=ScanJob(target=schedule.target,scan_type=schedule.scan_type,config=schedule.config)
            db.add(job); await db.flush(); jobs.append(job)
            schedule.last_run_at=now; schedule.next_run_at=now+timedelta(minutes=schedule.interval_minutes)
        await db.commit()
        for job in [*recoverable,*jobs]:
            await dispatch_scan_job(db,job)
    if recoverable: log.warning("Redispatched %d orphaned scan(s)",len(recoverable))
    if jobs: log.info("Scheduled %d scan(s)",len(jobs))
async def main():
    while True:
        try: await tick()
        except Exception: log.exception("Scheduler tick failed")
        await asyncio.sleep(30)
if __name__=="__main__": asyncio.run(main())
