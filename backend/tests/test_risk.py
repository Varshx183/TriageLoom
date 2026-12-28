from seed import *
from risk import score


def test_match(s):
    seed(s, full=False)
    correlate(s)
    assert len(rows(s, "task")) == 17
    assert s.get(Item, "fix:edge-gw-01:CVE-2099-1001").data["score"] == 99
    update(s, "CVE-2099-8888", "lab", "lab://test")
    correlate(s)
    assert len(rows(s, "task")) == 17


def test_unknown():
    assert len(score({}, {})["unknown"]) == 5


def test_update(s):
    seed(s, full=False)
    update(s, "CVE-2099-1001", "lab", "lab://test", cvss=4)
    assert len(rows(s, "cve")) == 12 and s.get(Item, "CVE-2099-1001").data["cvss"] == 4
