import json
import datetime as dt
from db import Item, now, rows, operational
import wazuh_stream as wz


def alert(i, level=10, group="credential_access", agent="001"):
    return dict(
        id=f"12345.{i}",
        timestamp=now(),
        agent=dict(id=agent, name="canary"),
        rule=dict(
            id="100151",
            level=level,
            groups=[group, "canary"],
            mitre=dict(id=["T1003.008"]),
        ),
        data=dict(
            audit=dict(
                exe="/usr/sbin/cron", file=dict(name="/etc/shadow"), success="yes"
            )
        ),
        full_log="canary",
    )


def test_checkpoint(s, tmp_path):
    path = tmp_path / "alerts.json"
    line = json.dumps(alert(1))
    path.write_text("bad json\n" + line)
    wz.read_batch(s, path)
    assert not rows(s, "event")
    with path.open("a") as f:
        f.write("\n")
    wz.read_batch(s, path)
    path.write_text(line + "\n" + json.dumps(alert(2)) + "\n")
    wz.read_batch(s, path)
    wz.read_batch(s, path)
    state = s.get(Item, "wazuh:reader").data
    assert (state["accepted"], state["rejected"], state["rotations"]) == (2, 1, 1)
    assert len(rows(s, "case")) == len(rows(s, "task")) == 1
    case = rows(s, "case")[0]
    assert case.data["process_counts"] == {"cron": 2}
    assert case.data["target_counts"] == {"/etc/shadow": 2}
    assert "canary" not in str([x.public() for x in s.query(Item)])


def test_auth_threshold(s):
    for i in range(4):
        wz.ingest(s, alert(i, 4, "authentication_failed"))
    wz.ingest(s, alert(4, 4, "authentication_failed", "002"))
    wz.ingest(s, alert(5, 4, "authentication_failed"), "replay")
    old = alert(6, 4, "authentication_failed")
    old["timestamp"] = (dt.datetime.now(wz.UTC) - dt.timedelta(minutes=6)).isoformat()
    wz.ingest(s, old)
    assert not rows(s, "case")
    wz.ingest(s, alert(7, 4, "authentication_failed"))
    case = rows(s, "case")[0]
    assert case.data["alerts"] == 5
    assert all(s.get(Item, k).data["case"] == case.id for k in case.data["evidence"])


def test_mixed_login_rules_are_valid_only_in_the_same_auth_bucket(s):
    from assurance import case_gaps

    for i in range(6):
        row = alert(
            i, 4, "authentication_failure" if i % 2 else "authentication_failed"
        )
        row["rule"]["id"] = str(6000 + i)
        wz.ingest(s, row)
    (case,) = rows(s, "case")
    assert case.data["alerts"] == 6
    assert case_gaps(s, case) == []
    event = s.get(Item, case.data["evidence"][-1])
    original = event.data
    for change in (
        {"groups": ["authentication_success"]},
        {"asset": "wazuh-002"},
        {"origin": "replay"},
        {"case": "another-case"},
        {"rule": None},
    ):
        event.data = {**original, **change}
        assert case_gaps(s, case)
    event.data = original
    case.data = {**case.data, "bucket": "live:wazuh-002:auth"}
    assert case_gaps(s, case)


def test_review_queue(s, monkeypatch):
    import workers

    monkeypatch.setenv("MODEL_PROVIDER", "ollama")
    monkeypatch.setenv("WAZUH_LIVE", "1")
    sent = []
    monkeypatch.setattr(workers.analyze_record, "delay", sent.append)
    wz.ingest(s, alert(1, 5))
    assert not rows(s, "case")
    wz.ingest(s, alert(2, 6))
    case = rows(s, "case")[0]
    case.data = {**case.data, "owner": "analyst", "status": "Investigating"}
    wz.ingest(s, alert(3, 13))
    assert case.data["severity"] == "Critical" and case.data["owner"] == "analyst"
    assert case.data["status"] == "Investigating"
    wz.dispatch(s)
    assert sent == []
    job = rows(s, "pending")[0]
    job.data = {**job.data, "due": 0}
    wz.dispatch(s)
    wz.dispatch(s)
    assert sent == [case.id]
    wz.ingest(s, alert(4), "replay")
    assert len(operational(s, "case")) == 1 and len(rows(s, "case")) == 2
