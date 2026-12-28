from datetime import UTC, datetime

import local_model as llm
from assurance import snapshot
from copilot import answer
from db import put, rows


def test_incomplete_blocks_review(s, monkeypatch):
    monkeypatch.setenv("WAZUH_LIVE", "1")
    monkeypatch.setenv("MODEL_PROVIDER", "ollama")

    def forbidden(*args, **kwargs):
        raise AssertionError("Incomplete records reached model")

    monkeypatch.setattr(llm, "generate", forbidden)
    c = put(
        s,
        "case",
        "case:wz:live:001:111.22",
        "Review",
        alerts=2,
        origin="live",
        rule="100151",
        asset="one",
        status="Open",
        evidence=["e"],
    )
    put(s, "event", "e", "Review", case=c.id, rule="100151", origin="live", asset="one")
    put(
        s,
        "assessment",
        "assessment:" + c.id,
        "Old",
        source_at=c.at,
        prompt=llm.review_fingerprint(s, c),
        review={"evidence": [c.id], "status": "Generated"},
    )
    assert llm.saved(s, c.id) is None
    assert llm.automate(s, c.id).status == "Unavailable"
    assert "withheld" in answer(s, "Investigate " + c.id, None, None)["summary"]
    data = snapshot(s)
    assert data["incomplete"] == 1 and data["reviewed"] == 0
    put(
        s,
        "event",
        "e2",
        "Review",
        case=c.id,
        rule="100151",
        origin="live",
        asset="wrong",
    )
    assert snapshot(s)["incomplete"] == 1
    put(
        s, "event", "e2", "Review", case=c.id, rule="100151", origin="live", asset="one"
    )
    assert snapshot(s)["reviewed"] == 1


def test_linked_reviews_check_case_before_generation_and_cache(s, monkeypatch):
    monkeypatch.setenv("MODEL_PROVIDER", "ollama")
    fields = dict(origin="live", asset="one")
    case = put(s, "case", "c", "Review", **fields, rule="42", alerts=1, evidence=["e"])
    event = put(s, "event", "e", "Alert", **fields, case=case.id, rule="42")
    task = put(s, "task", "t", "Task", **fields, case=case.id)

    def generate(payload):
        return llm.Draft(
            hypothesis="Possible maintenance.",
            investigation="Review the recorded activity.",
            recommendations=["Verify authorization."],
            uncertainty="Intent unknown.",
            references=[1],
        ), 10

    monkeypatch.setattr(llm, "generate", generate)
    assert llm.automate(s, task.id).status == "Generated"
    assert llm.saved(s, task.id)
    assert llm.assess(s, [event], "Review").status == "Generated"
    assert len(rows(s, "inference")) == 2

    def forbidden(*args, **kwargs):
        raise AssertionError("Invalid links reached model")

    monkeypatch.setattr(llm, "generate", forbidden)
    # Asset IDs are deliberately omitted from model input. A cache hit would
    # conceal this mismatch if the integrity check ran only on generation.
    event.data = {**event.data, "asset": "other"}
    for item in (case, task, event):
        assert llm.assess(s, [item], "Review").status == "Unavailable"
    assert llm.saved(s, task.id) is None
    event.data = {**event.data, "asset": "one"}
    assert llm.saved(s, task.id)
    case.at = "2025-01-01T00:00:00+00:00"
    assert llm.saved(s, task.id) is None
    for change in ({"case": "missing"}, {"case": event.id}, {"asset": "wrong"}):
        task.data = {**fields, "case": case.id, **change}
        assert llm.automate(s, task.id).status == "Unavailable"
    case.data = {**case.data, "origin": "replay"}
    assert llm.assess(s, [event], "Review").status == "Unavailable"


def test_health_window(s):
    clock = datetime(2026, 12, 26, 12, tzinfo=UTC)
    put(
        s,
        "sensor",
        "wazuh:reader",
        "Reader",
        heartbeat=clock.timestamp() - 10,
        backlog=0,
    )
    put(
        s,
        "event",
        "evt",
        "Quiet",
        origin="live",
        asset="one",
        at="2026-12-25T13:00:00+00:00",
    )
    for i in range(3):
        put(
            s,
            "run",
            f"run:{i}",
            "test",
            adapter=llm.LABEL,
            status="Generated" if i == 1 else "Unavailable",
            at=f"2026-12-2{4 + i}T12:00:00+00:00",
            duration_ms=100 + i,
            trace=["Automatic rewrite after validation failure"],
        )
    data = snapshot(s, clock)
    assert data["online"] and data["endpoints"][0]["quiet"]
    assert (
        data["runs"] == 2
        and data["failed"] == data["recovered"] == 1
        and data["p95"] == 102
    )
