import feeds
from db import *


def test_replay_and_outage(s, monkeypatch):
    v = dict(
        cveID="CVE-2025-1111",
        vulnerabilityName="test",
        dueDate="2025-02-01",
        dateAdded="2025-01-01",
        requiredAction="review",
    )
    monkeypatch.setattr(feeds, "fetch", lambda name: dict(count=1, vulnerabilities=[v]))
    assert feeds.refresh(s, "KEV") == "Healthy"
    assert feeds.refresh(s, "KEV") == "Cached"
    h = s.get(Item, "feed:KEV")
    h.data = {**h.data, "success": "2020-01-01T00:00:00+00:00"}
    s.commit()
    monkeypatch.setattr(
        feeds,
        "fetch",
        lambda name: dict(
            count=2, vulnerabilities=[dict(v, vulnerabilityName="partial")]
        ),
    )
    assert feeds.refresh(s, "KEV").startswith("Error")
    assert rows(s, "cve")[0].title == "test"
    assert len(rows(s, "history")) == 2


def test_kev_withdrawal_invalidates_obsolete_guidance(s):
    record = dict(
        cveID="CVE-2025-1000",
        vulnerabilityName="Test",
        dueDate="2025-02-01",
        dateAdded="2025-01-01",
        requiredAction="Apply the listed mitigation.",
    )
    key = record["cveID"]
    feeds.update(s, key, "NVD", "lab://nvd", "NVD description", cvss=8.2)
    feeds.kev(s, {"count": 1, "vulnerabilities": [record]})
    item = s.get(Item, key)
    item.at = "2025-01-01T00:00:00+00:00"
    s.commit()
    before = item.at
    feeds.kev(s, {"count": 1, "vulnerabilities": [dict(record, cveID="CVE-2025-1001")]})
    assert item.at != before
    assert item.title == "NVD description" and item.data["cvss"] == 8.2
    assert item.data["kev"] is False
    assert not any(item.data.get(k) for k in ("fceb_due", "added", "guidance"))


def test_duplicate_kev_records_cannot_withdraw_other_entries(s, monkeypatch):
    record = dict(
        cveID="CVE-2025-1000",
        vulnerabilityName="Test",
        dueDate="2025-02-01",
        dateAdded="2025-01-01",
        requiredAction="Review",
    )
    other = dict(record, cveID="CVE-2025-1001")
    feeds.kev(s, {"count": 2, "vulnerabilities": [record, other]})
    s.commit()
    duplicate = dict(record, requiredAction="Updated")
    monkeypatch.setattr(
        feeds, "fetch", lambda name: {"count": 2, "vulnerabilities": [duplicate] * 2}
    )
    assert feeds.refresh(s, "KEV").startswith("Error")
    assert s.get(Item, record["cveID"]).data["guidance"] == "Review"
    assert s.get(Item, other["cveID"]).data["kev"] is True
