from unittest.mock import patch, MagicMock
from celery.exceptions import Retry
from workers import sync
from import_lab import normalize
from db import now
import pytest


def test_worker_recovery():
    with (
        patch("redis.Redis.from_url"),
        patch("workers.daily.delay") as enqueue,
        patch("workers.refresh", side_effect=["Error timeout", "Healthy"]),
        patch.object(sync, "retry", side_effect=Retry()) as retry,
    ):
        with pytest.raises(Retry):
            sync.run("KEV")
        retry.assert_called_once_with(countdown=120)
        assert sync.run("KEV") == "Healthy"
        assert enqueue.call_count == 2


def test_adapter():
    e = normalize(
        "Wazuh",
        dict(
            timestamp=now(),
            agent={"name": "lab"},
            rule={"description": "Review", "level": 10},
        ),
    )
    assert e.severity == "High"
    for source in ["ShadowShield", "AWS AuditGuard"]:
        assert normalize(source, e.model_dump()).source == source
