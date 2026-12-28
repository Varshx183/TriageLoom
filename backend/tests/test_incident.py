from incidents import *
from phishing import benchmark
import pytest


def test_phish(s):
    item = analyze(
        s,
        "From: a@a.example\nReply-To: b@b.example\n\nurgent verify http://x.example/path?t=secret",
    )
    assert item.data["hosts"] == ["x[.]example"] and "secret" not in str(item.public())
    assert benchmark()["false_positive_rate"] > 0


def test_case(s):
    e = Event(source="Wazuh", asset="db", title="test", severity="Low", at=now())
    key = record(s, e).id
    assert record(s, e).id == key
    c = open_case(s, key, "a")
    for action in ["Assign", "Note", *flow.values()]:
        change(s, c.id, action, "test", "a")
    assert c.data["status"] == "Closed"
    with pytest.raises(ValueError):
        change(s, "review:" + c.id, "Simulated", "", "admin")
    for action in ["Approved", "Simulated", "Simulated"]:
        change(s, "review:" + c.id, action, "", "admin")
    assert len(rows(s, "audit")) == 9
    assert report(s).data["cases"]
