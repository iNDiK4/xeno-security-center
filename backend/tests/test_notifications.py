from datetime import datetime
from types import SimpleNamespace

from app.services.notifications import dedup_key, rule_matches, webhook_signature


def rule(**overrides):
    values = {"enabled": True, "event_types": ["finding.created"], "minimum_severity": "high", "filter_json": {}}
    values.update(overrides)
    return SimpleNamespace(**values)


def test_rule_matches_type_severity_and_filter():
    assert rule_matches(rule(), "finding.created", "critical", {"asset_id": "a"})
    assert not rule_matches(rule(), "finding.created", "medium", {})
    assert not rule_matches(rule(filter_json={"zone": "dmz"}), "finding.created", "high", {"zone": "lan"})
    assert not rule_matches(rule(), "scan.failed", "critical", {})


def test_dedup_key_is_stable_inside_cooldown_bucket():
    moment = datetime(2026, 8, 15, 12, 0, 1)
    first = dedup_key("rule", "finding.created", {"finding_id": "42"}, 300, moment)
    second = dedup_key("rule", "finding.created", {"finding_id": "42"}, 300, moment)
    other = dedup_key("rule", "finding.created", {"finding_id": "43"}, 300, moment)
    assert first == second
    assert first != other


def test_webhook_signature_is_deterministic():
    assert webhook_signature("secret", b'{"ok":true}') == "sha256=f6b4a2841c93f8bf2fb8f2c13d8fb0b6c8e8019f09ee405d248daa8385fad638"
