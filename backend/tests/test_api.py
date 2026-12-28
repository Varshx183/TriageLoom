from sqlalchemy.pool import StaticPool
from fastapi.testclient import TestClient
from api import *
from seed import seed


def test_api():
    test_engine = create_engine(
        "sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False}
    )
    Base.metadata.create_all(test_engine)

    def local():
        with Session(test_engine) as session:
            yield session

    app.dependency_overrides[db] = local
    with Session(test_engine) as s:
        seed(s, full=False)
        s.commit()
    client = TestClient(app)
    assert client.get("/overview").status_code == 401
    assert client.get("/briefing").status_code == 401
    client.headers["Authorization"] = "Bearer view-test"
    assert client.get("/overview").json()["assets"] == 12
    assert client.get("/briefing").json() == {"review": None}
    assert client.post("/phish", json={"text": "hi"}).status_code == 403
    k = client.get("/list/task").json()["items"][0]["id"]
    client.headers["Authorization"] = "Bearer analyst-test"
    assert (
        client.post("/command", json={"key": k, "action": "Approved"}).status_code
        == 403
    )
    assert client.post("/events", json={"text": "secret"}).text.find("secret") == -1
    assert client.post("/ask", json={"text": "assets"}).json()["claims"]
    client.headers["Authorization"] = "Bearer admin-test"
    assert client.post("/command", json={"key": k, "action": "Approved"}).is_success
    assert client.post("/command", json={"key": "", "action": "Report"}).json()[
        "priorities"
    ]
    assert client.get("/list/cve?q=CVE-2099").json()["total"] == 12
    app.dependency_overrides.clear()


def test_manual_review_survives_refresh_but_not_missing_evidence(s, monkeypatch):
    from wazuh_stream import ingest
    from test_wazuh_stream import alert

    monkeypatch.setenv("MODEL_PROVIDER", "ollama")
    ingest(s, alert(1))
    (case,) = rows(s, "case")
    assert detail(case.id, s=s)["assessment"] is None
    draft = llm.Draft(
        hypothesis="Routine activity is possible.",
        investigation="Check the original event.",
        recommendations=["Compare to approved activity."],
        references=[1],
        uncertainty="Intent unknown.",
    )
    monkeypatch.setattr(llm, "generate", lambda payload: (draft, 12))
    review = ask(Question(text="Review", record=case.id), role="view", s=s)
    after = detail(case.id, s=s)
    assert after["assessment"] == review.model_dump()
    assert after["review_status"] == "Current"
    assert after["record"]["status"] == "Open"
    assert rows(s, "task")[0].data["status"] == "Proposed"
    s.delete(rows(s, "event")[0])
    assert detail(case.id, s=s)["assessment"] is None
    assert ask(Question(text="Review", record=case.id), s=s).status == "Unavailable"


def test_private_records_are_excluded_from_generic_record_views(s):
    import pytest

    for kind in ("network_feed", "inference", "assessment", "pending", "sensor"):
        private = put(s, kind, "private:" + kind, "Internal")
        with pytest.raises(HTTPException) as error:
            listing(kind, s=s)
        assert error.value.status_code == 404
        with pytest.raises(HTTPException) as error:
            detail(private.id, s=s)
        assert error.value.status_code == 404
    event = put(s, "event", "event", "Alert", evidence=[private.id])
    assert detail(event.id, s=s)["related"] == []


def test_boundaries(monkeypatch):
    import api, types

    monkeypatch.setattr(api, "time", types.SimpleNamespace(time=lambda: 120.0))
    api.counts.clear()
    client = TestClient(app)
    assert client.post("/ask", json={"text": "assets"}).status_code == 401
    for _ in range(11):
        client.post("/ask", json={"text": "assets"})
    assert client.post("/ask", json={"text": "assets"}).status_code == 429
    assert client.post("/events", content="X" * 65537).status_code == 413
    assert (
        "access-control-allow-origin"
        not in client.options(
            "/overview",
            headers={
                "Origin": "https://outside.example",
                "Access-Control-Request-Method": "GET",
            },
        ).headers
    )
    api.counts.clear()
