import asyncio, logging
from datetime import datetime, timedelta
from sqlalchemy import select, update
from app.database import AsyncSessionLocal
from app.models.schedule import ScanSchedule
from app.models.scan import ScanJob, ScanStatusEnum
from app.workers.scan_worker import run_scan_task
from app.services.notifications import process_pending
from app.services.risk_exceptions import expire_due_risk_exceptions

logging.basicConfig(level=logging.INFO); log=logging.getLogger("xeno.scheduler")
async def tick():
    now=datetime.utcnow()
    async with AsyncSessionLocal() as db:
        await process_pending(db)
        await expire_due_risk_exceptions(db, now)
        await db.execute(update(ScanJob).where(ScanJob.status==ScanStatusEnum.running,ScanJob.started_at < now-timedelta(hours=2)).values(status=ScanStatusEnum.failed,error_message="Превышено время выполнения",completed_at=now))
        rows=(await db.execute(select(ScanSchedule).where(ScanSchedule.enabled.is_(True),ScanSchedule.next_run_at<=now).with_for_update(skip_locked=True))).scalars().all()
        jobs=[]
        for schedule in rows:
            job=ScanJob(target=schedule.target,scan_type=schedule.scan_type,config=schedule.config)
            db.add(job); await db.flush(); jobs.append(str(job.id))
            schedule.last_run_at=now; schedule.next_run_at=now+timedelta(minutes=schedule.interval_minutes)
        await db.commit()
    for job_id in jobs: run_scan_task.send(job_id)
    if jobs: log.info("Scheduled %d scan(s)",len(jobs))
async def main():
    while True:
        try: await tick()
        except Exception: log.exception("Scheduler tick failed")
        await asyncio.sleep(30)
if __name__=="__main__": asyncio.run(main())
