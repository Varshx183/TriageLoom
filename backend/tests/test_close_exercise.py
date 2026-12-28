from close_exercise import close_verified
from db import Item, rows, put
from local_model import review_fingerprint
from wazuh_stream import ingest
from test_triage import event


def test_complete_verified_evidence_required(s):
    for i in (1, 2):
        ingest(s, event(i))
    case = rows(s, "case")[0]
    task = rows(s, "task")[0]
    ids = case.data["evidence"]
    why = "Verified help-only lab exercise from the Windows VM."
    assert not close_verified(s, ids, why, True)
    put(
        s,
        "assessment",
        "assessment:" + case.id,
        "Review",
        review={"status": "Generated"},
        source_at=case.at,
        prompt=review_fingerprint(s, case),
    )
    assert not close_verified(s, ids[:1], why, True)
    assert close_verified(s, ids, why) == [case.id]
    assert case.data["status"] == "Open" and task.data["status"] == "Proposed"
    assert close_verified(s, ids, why, True) == [case.id]
    assert case.data["status"] == task.data["status"] == "Closed"
    assert not close_verified(s, ids, why, True)
    assert len([x for x in rows(s, "audit") if x.title == "Closed"]) == 2
    ingest(s, event(3))
    assert len(rows(s, "case")) == 2
