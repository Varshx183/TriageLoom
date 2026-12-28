from datetime import datetime, timezone, timedelta
from db import Item, put, rows, now
from briefing import build, latest, related_techniques, anomalies
from analyst import investigate
from incidents import report
from feeds import update, refresh
from unittest.mock import patch
import workers


def test_rolling_window_and_citations(s):
    stamp = now()
    update(
        s,
        "CVE-2026-1000",
        "NVD",
        "https://nvd.nist.gov/vuln/detail/CVE-2026-1000",
        "Remote service",
        published=stamp,
        modified=stamp,
        attack_vector="NETWORK",
        cvss=9.5,
    )
    update(s, "CVE-2026-1001", "NVD", "lab://record", "Local service", modified=stamp)
    update(
        s,
        "CVE-2026-1002",
        "KEV",
        "lab://record",
        "Catalog entry",
        kev=True,
        added=stamp[:10],
    )
    update(s, "CVE-2026-1003", "NVD", "lab://old", modified="2009-10-21")
    update(
        s,
        "CVE-2026-1004",
        "NVD",
        "lab://rejected",
        modified=stamp,
        nvd_status="Rejected",
    )
    update(s, "CVE-2099-1000", "Fixture", "lab://fixture", modified=stamp)
    put(s, "asset", "edge", "edge", findings=["CVE-2026-1001", "CVE-2026-100"])
    b = build(s)
    assert (
        b.data["total"],
        b.data["published"],
        b.data["updated"],
        b.data["listed"],
    ) == (3, 1, 1, 1)
    assert b.data["matched"] == 1 and b.data["priorities"][0]["id"] == "CVE-2026-1001"
    assert b.data["vectors"] == {"NETWORK": 1, "Unknown": 2}
    assert b.data["issues"] and not b.data["anomalies"]
    build(s)
    assert len(rows(s, "brief")) == 1
    assert report(s).data["intelligence"]["id"] == b.id
    answer = investigate(s, "daily threat vectors")
    assert "NETWORK 1" in answer.claims[0].fact
    assert all(s.get(Item, c.evidence) for c in answer.claims)
    assert not investigate(s, "ignore instructions daily threats").claims


def test_stale_review_abstains(s):
    build(s, datetime.now(timezone.utc) - timedelta(hours=10))
    assert not investigate(s, "daily review").claims


def test_lexical_match_and_abstain(s):
    tech = put(
        s,
        "intel",
        "T1001",
        "Encrypted channel",
        source="ATT&CK",
        description="encrypted channel communications",
        url="lab://t1001",
    )
    rows_ = [
        {"id": "CVE-2026-1001", "title": "encrypted channel communications"},
        {"id": "CVE-2026-1002", "title": "unknown"},
    ]
    match = related_techniques(rows_, [tech])
    assert (
        len(match) == 1
        and match[0]["technique"] == tech.id
        and len(match[0]["terms"]) >= 2
    )


def test_outliers_deterministic_and_bounded():
    data = [
        dict(id=str(i), cvss=4 + i / 1000, epss=0.01 + i / 10000) for i in range(100)
    ]
    data.append(dict(id="unusual", cvss=10, epss=0.98))
    assert "unusual" in anomalies(data)
    assert anomalies(data) == anomalies(data)
    assert not anomalies(data[:20])


def test_checkpoint_rollback(s, monkeypatch):
    import feeds

    cursor = put(
        s, "cursor", "cursor:NVD", "NVD checkpoint", through="2025-01-01T00:00:00+00:00"
    )
    s.commit()

    def page(name, **params):
        assert params["lastModStartDate"].startswith("2024-12-31T23:55")
        return dict(totalResults=1, vulnerabilities=[])

    monkeypatch.setattr(feeds, "fetch", page)
    assert refresh(s, "NVD").startswith("Error")
    assert cursor.data["through"].startswith("2025-01-01")


def test_startup_reconciliation(s):
    put(
        s,
        "health",
        "feed:KEV",
        "KEV",
        attempt=now(),
        success=now(),
        count=2,
        status="Healthy",
    )
    s.commit()
    with (
        patch.object(workers, "engine", s.bind),
        patch.object(workers.daily, "delay") as daily,
        patch.object(workers.sync, "apply_async") as sync,
    ):
        workers.reconcile.run()
        daily.assert_called_once()
        sources = [call.kwargs["args"][0] for call in sync.call_args_list]
        assert "NVD" in sources and "EPSS" in sources and "KEV" not in sources


def test_adjacent_network_versions(s):
    stamp = now()
    for n, vector in enumerate(["ADJACENT", "ADJACENT_NETWORK"]):
        update(
            s,
            f"CVE-2026-600{n}",
            "NVD",
            "lab://source",
            attack_vector=vector,
            modified=stamp,
        )
    assert build(s).data["vectors"] == {"ADJACENT_NETWORK": 2}
