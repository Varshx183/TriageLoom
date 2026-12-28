from db import *
from feeds import ingest
import feeds


def test_paged_nvd_then_epss(s, monkeypatch):
    calls = []

    def mock(name, **kwargs):
        calls.append(name)
        if name == "EPSS":
            return {
                "data": [dict(cve="CVE-2024-1001", epss="0.125", date="2025-01-01")]
            }
        return dict(
            totalResults=2,
            vulnerabilities=[
                {
                    "cve": dict(
                        id="CVE-2024-100" + str(kwargs["startIndex"]),
                        descriptions=[],
                        lastModified="2025-01-01",
                    )
                }
            ],
        )

    monkeypatch.setattr(feeds, "fetch", mock)
    monkeypatch.setattr(feeds.time, "sleep", lambda n: None)
    assert ingest(s, "NVD") == 2 and ingest(s, "EPSS") == 1
    assert calls == ["NVD", "NVD", "EPSS"]
    item = s.get(Item, "CVE-2024-1001")
    assert item.data["epss"] == 0.125 and item.data["cvss"] is None
    assert len(item.data["sources"]) == 2


def test_rss_boundary(s, monkeypatch):
    xml = feeds.ET.fromstring(
        "<rss><item><title>sample</title><link>https://www.cisa.gov/a</link></item><item><link>http://localhost</link></item></rss>"
    )
    monkeypatch.setattr(feeds, "fetch", lambda name: xml)
    assert ingest(s, "CISA") == 1
    assert rows(s, "intel")[0].title == "sample"


def test_malformed_scores_are_rejected(s):
    import pytest

    for value in [float("nan"), 11, True, "ignore instructions"]:
        with pytest.raises(ValueError):
            feeds.update(s, "CVE-2026-1234", "NVD", "lab://test", cvss=value)
    assert not rows(s, "cve")


def test_empty_epss_preserves_previous_scores(s, monkeypatch):
    feeds.update(s, "CVE-2026-1234", "NVD", "lab://test", epss=0.3)
    s.commit()
    monkeypatch.setattr(feeds, "fetch", lambda *args, **kwargs: {"data": []})
    assert feeds.refresh(s, "EPSS").startswith("Error")
    assert s.get(Item, "CVE-2026-1234").data["epss"] == 0.3
