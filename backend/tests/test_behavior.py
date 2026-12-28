import json
from datetime import UTC, datetime, timedelta

import behavior as b
import httpx
from db import Item, put, rows

START = datetime.now(UTC) - timedelta(hours=2)
TACTICS = {"T1059": ["execution"], "T1105": ["command-and-control"]}


def event(n, tid="T1059", asset="wazuh-001", **extra):
    return Item(
        id=str(n),
        at=(START + timedelta(seconds=n)).isoformat(),
        kind="event",
        title="record",
        data={
            "origin": "live",
            "source": "Wazuh",
            "asset": asset,
            "rule": tid[1:],
            "level": 10,
            "techniques": [tid],
            **extra,
        },
    )


def test_walk_forward_baselines():
    events = [event(n) for n in range(155)]
    for i, e in enumerate(events):
        e.data.update(level=i % 7, rule=str(i % 4), pattern=str(i % 3))
    assert not b.score(events[:32])
    before = b.score(events[:120])
    events[130].data.update(level=16, rule="900", pattern="rare")
    after = b.score(events)
    assert before == {k: v for k, v in after.items() if int(k) < 120}
    assert all(32 <= v["baseline"] <= int(k) for k, v in after.items())


def test_link_boundaries():
    a = event(1, process_ref="shared", case="a")
    x = event(2, "T1105", process_ref="shared", related_process="1", case="b")
    assert b.correlate([a, x], {}, TACTICS, {})[0]["link"] == "Process reference"
    assert not b.correlate([a, x], {}, TACTICS, {"a": "Exercise"})
    assert not b.correlate([a, event(2, "T1105", "wazuh-002")], {}, TACTICS, {})
    assert not b.correlate([a, event(602, "T1105")], {}, TACTICS, {})
    assert not b.correlate([a, event(2)], {}, TACTICS, {})
    x.data["process_ref"] = "other"
    assert b.correlate([a, x], {}, TACTICS, {})[0]["link"] == "Time only"


def test_rolling_window_keeps_recent_unmatched_alerts():
    alerts = [event(0), event(590), event(610, "T1105")]
    assert b.correlate(alerts, {}, TACTICS, {}) == [
        {
            "link": "Time only",
            "context": "Unverified",
            "seconds": 20,
            "ids": ["590", "610"],
        }
    ]
    # A repeat is still eligible after an earlier chain expires. Each stage
    # belongs to just one sequence, and the ten-minute limit is inclusive.
    alerts = [event(0), event(10, "T1105"), event(590), event(1190, "T1105")]
    chains = b.correlate(alerts, {}, TACTICS, {})
    assert [c["ids"] for c in chains] == [["0", "10"], ["590", "1190"]]
    assert not b.correlate(
        [event(0), event(590), event(1191, "T1105")], {}, TACTICS, {}
    )


def test_scoped_and_partial_cases(s, monkeypatch):
    monkeypatch.setenv("MODEL_PROVIDER", "offline")
    for tid, tactics in TACTICS.items():
        put(s, "intel", tid, "entry", source="ATT&CK", tactics=tactics)
    a = event(1)
    b2 = event(2, "T1105")
    s.add_all([a, b2, event(3, origin="replay"), event(4, asset="wazuh-000")])
    b.analyze(s)
    assert b.latest(s)["total"] == 1
    assert b.latest(s)["profiles"][0]["count"] == 2
    a.data = {**a.data, "case": "case:missing"}
    b.analyze(s)
    assert not b.latest(s)["chains"] and b.latest(s)["incomplete"] == 1


def test_incomplete_anomaly_retains_case_status(s, monkeypatch):
    monkeypatch.setattr(b, "score", lambda group: {e.id: {"score": 0.7} for e in group})
    s.add(event(1, case="case:partial"))
    case = put(
        s,
        "case",
        "case:partial",
        "Partial",
        origin="live",
        status="Active",
        asset="wazuh-001",
        alerts=2,
        rule="1059",
    )
    for status in ("Active", "Closed"):
        case.data = {**case.data, "status": status}
        b.analyze(s)
        anomaly = b.latest(s)["anomalies"][0]
        assert anomaly["context"] == "Incomplete evidence"
        assert anomaly["closed"] is (status == "Closed")


def test_ai_choice_and_citations(s, monkeypatch):
    choice = {"index": 1, "check": "clock", "hypothesis": "coincidence"}

    def post(url, **kwargs):
        assert "private-data" not in json.dumps(kwargs["json"])
        return httpx.Response(
            200,
            request=httpx.Request("POST", url),
            json={
                "model": b.llm.MODEL,
                "done": True,
                "done_reason": "stop",
                "message": {"content": json.dumps(choice)},
            },
        )

    monkeypatch.setattr(b.httpx, "post", post)
    group = [
        {
            "events": [
                {
                    "id": str(i),
                    "techniques": ["T1059"],
                    "level": 10,
                    "rule": "12",
                    "score": None,
                    "tactics": ["execution"],
                    "raw": "private-data",
                }
                for i in [1, 2]
            ],
            "seconds": 2,
            "context": "Unverified",
            "link": "Time only",
        }
    ]
    assert b.model_review(s, group)["evidence"] == ["1", "2"]
    for bad in [0, True, 2, -1]:
        choice["index"] = bad
        assert b.model_review(s, group)["status"] == "Unavailable"
    choice.update(index=1, check="unauthorized text")
    assert not b.model_review(s, group)["evidence"]
    assert len(rows(s, "run")) == 6
