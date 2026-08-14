from datetime import datetime, timedelta

SLA_DAYS = {"critical": 1, "high": 7, "medium": 30, "low": 90, "info": 180}
TERMINAL = {"resolved", "verified", "fixed", "accepted"}
TRANSITIONS = {
    "new": {"confirmed", "in_progress", "accepted", "resolved"},
    "confirmed": {"in_progress", "accepted", "resolved"},
    "in_progress": {"accepted", "resolved"}, "accepted": {"in_progress", "resurfaced"},
    "resolved": {"verified", "resurfaced"}, "verified": {"resurfaced"},
    "fixed": {"verified", "resurfaced"}, "resurfaced": {"confirmed", "in_progress", "resolved"},
}

def default_due_at(severity: str, created_at: datetime | None = None) -> datetime:
    return (created_at or datetime.utcnow()) + timedelta(days=SLA_DAYS.get(severity, 30))

def can_transition(current: str, target: str) -> bool:
    return current == target or target in TRANSITIONS.get(current, set())
