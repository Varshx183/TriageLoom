import time
from types import SimpleNamespace
import signals
from db import put, rows, now
from wazuh_stream import ingest


def alert(i, level=3, ip="8.8.8.8"):
    return dict(
        timestamp=now(),
        id=f"345.{i}",
        agent={"id": "001"},
        rule=dict(id="999", level=level, groups=[], mitre={"id": ["T1003.008"]}),
        data={"srcip": ip},
    )


def feed(s, age=0):
    put(
        s,
        "network_feed",
        signals.FEED,
        "test",
        success=now(),
        published=time.time() - age,
        entries={"8.8.8.0/24": "SBL123", "2001:4860::/32": "SBL456"},
    )


def test_match_and_notifications(s):
    feed(s)
    put(
        s,
        "intel",
        "T1003.008",
        "Account files",
        source="ATT&CK",
        tactics=["credential-access"],
    )
    for i in range(4):
        ingest(s, alert(i))
    assert len(rows(s, "notification")) == 1
    case = rows(s, "case")[0]
    assert case.data["severity"] == "High" and case.data["alerts"] == 4
    assert "8.8.8.8" not in str(rows(s, "event")[0].public())
    ingest(s, alert(5, 13))
    ingest(s, alert(6, 13), "replay")
    result = signals.dashboard(s, "2000")
    assert len(result["notices"]) == 2
    assert result["stats"]["DROP match"] == 5
    technique = result["techniques"][0]
    assert (
        technique["target"] == case.id
        and technique["tactics"] == ["credential-access"]
        and technique["count"] == 5
    )
    assert signals.enrich(s, alert(7, ip="2001:4860::1"))["matches"] == [
        "source · SBL456"
    ]
    assert signals.enrich(s, alert(8, ip="1.1.1.1"))["status"] == "No DROP match"


def test_stale_private_and_failed_refresh(s, monkeypatch):
    feed(s, signals.TTL + 1)
    for i, ip in enumerate(["8.8.8.8", "192.168.0.1", "bad", "::1"]):
        ingest(s, alert(i, ip=ip))
    result = signals.dashboard(s, "2000")
    assert result["stats"]["Feed unavailable"] == 1
    assert result["stats"]["No public IP"] == 3
    assert not result["notices"] and not result["feed"]["active"]
    feed(s)

    def fail(v):
        raise ValueError()

    monkeypatch.setattr(signals, "download", fail)
    signals.refresh_drop(s)
    info = signals.dashboard(s, "2000")["feed"]
    assert info["active"] and info["failed"]


def test_drop_preserves_pair_and_retries_after_outage(s, monkeypatch):
    clock = 1_800_000_000
    calls = []
    first = {"8.8.8.0/24": "SBL123"}
    replacement = {"1.1.1.0/24": "SBL789"}
    ipv6 = {"2001:4860::/32": "SBL456"}
    current = first
    outage = False

    def download(version):
        calls.append(version)
        if version == 4:
            return current, clock
        if outage:
            raise signals.httpx.ReadTimeout("unavailable")
        return ipv6, clock - 60

    monkeypatch.setattr(signals, "download", download)
    monkeypatch.setattr(signals, "time", SimpleNamespace(time=lambda: clock))
    signals.refresh_drop(s)
    original = rows(s, "network_feed")[0].data.copy()
    assert original["ok"] and original["published"] == clock - 60
    assert original["entries"] == {**first, **ipv6}
    clock += 21599
    signals.refresh_drop(s)
    assert calls == [4, 6]

    current = replacement
    outage = True
    for _ in range(2):
        clock += 1
        signals.refresh_drop(s)
        assert rows(s, "network_feed")[0].data == {
            **original,
            "ok": False,
            "attempt": clock,
        }
        assert signals.enrich(s, alert(1))["status"] == "DROP match"
        clock += 3599
        signals.refresh_drop(s)
    assert calls == [4, 6] * 3

    outage = False
    clock += 1
    signals.refresh_drop(s)
    recovered = rows(s, "network_feed")[0].data
    assert recovered["ok"] and recovered["attempt"] == clock
    assert recovered["entries"] == {**replacement, **ipv6}
    assert signals.enrich(s, alert(2))["status"] == "No DROP match"


def test_drop_first_download_outage(s, monkeypatch):
    clock = 1_800_000_000

    def fail(version):
        raise ValueError("incomplete list")

    monkeypatch.setattr(signals, "download", fail)
    monkeypatch.setattr(signals, "time", SimpleNamespace(time=lambda: clock))
    for _ in range(2):
        signals.refresh_drop(s)
        assert rows(s, "network_feed")[0].data == {"attempt": clock, "ok": False}
        assert signals.enrich(s, alert(1))["status"] == "Feed unavailable"
        clock += 3600
