from pathlib import Path
import asyncio

from app.models.scan import ScanStatusEnum
from app.services.scan_dispatch import dispatch_scan_job
from app.workers.scan_worker import run_scan_task


ROOT = Path(__file__).parents[1] / "app"


def test_scan_worker_claim_is_atomic():
    source = (ROOT / "workers" / "scan_worker.py").read_text(encoding="utf-8")
    assert "ScanJob.status==ScanStatusEnum.pending" in source
    assert ".returning(ScanJob.id)" in source


def test_scheduler_recovers_and_limits_delivery_attempts():
    source = (ROOT / "workers" / "scheduler.py").read_text(encoding="utf-8")
    assert "ScanJob.dispatch_attempts < 3" in source
    assert "ScanJob.dispatch_attempts >= 3" in source
    assert "dispatch_scan_job(db,job)" in source


def test_migration_does_not_replay_unknown_legacy_jobs():
    source = (Path(__file__).parents[1] / "alembic" / "versions" / "20260815_18_reliable_scan_dispatch.py").read_text(encoding="utf-8")
    assert "created_at < now() - interval '15 minutes'" in source
    assert "status = 'failed'" in source


class _Job:
    id = "00000000-0000-0000-0000-000000000001"
    status = ScanStatusEnum.pending
    dispatch_attempts = 0
    dispatched_at = None
    dispatch_error = None


class _Db:
    commits = 0

    async def commit(self):
        self.commits += 1


def test_dispatch_records_success(monkeypatch):
    sent = []
    monkeypatch.setattr(run_scan_task, "send", lambda value: sent.append(value))
    job, db = _Job(), _Db()
    assert asyncio.run(dispatch_scan_job(db, job)) is True
    assert sent == [job.id]
    assert job.dispatch_attempts == 1 and job.dispatched_at is not None
    assert job.dispatch_error is None and db.commits == 1


def test_dispatch_failure_remains_recoverable(monkeypatch):
    def fail(_value):
        raise RuntimeError("redis unavailable")
    monkeypatch.setattr(run_scan_task, "send", fail)
    job, db = _Job(), _Db()
    assert asyncio.run(dispatch_scan_job(db, job)) is False
    assert job.status == ScanStatusEnum.pending
    assert job.dispatch_attempts == 1
    assert job.dispatch_error == "redis unavailable" and db.commits == 2
