from datetime import datetime,timedelta,timezone
import pytest
from fastapi import HTTPException
from app.routers.exposure_changes import period


def test_custom_period_normalizes_timezone_for_legacy_utc_columns():
    start,end=period(30,datetime(2026,8,1,tzinfo=timezone.utc),datetime(2026,8,2,tzinfo=timezone.utc))
    assert start.tzinfo is None and end.tzinfo is None
    assert end-start==timedelta(days=1)


def test_custom_period_rejects_reverse_and_excessive_windows():
    now=datetime.now(timezone.utc).replace(tzinfo=None)
    with pytest.raises(HTTPException):period(30,now,now)
    with pytest.raises(HTTPException):period(30,now-timedelta(days=367),now)
