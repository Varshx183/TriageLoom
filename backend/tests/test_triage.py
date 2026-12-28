import json
import httpx
import pytest
from db import now, rows, put
import local_model as llm
from wazuh_stream import ingest, parse
from triage import POSSIBLE, REVIEW, classify, validate_references

IMAGE = r"C:\Windows\System32\schtasks.exe"


def event(i=1, args="/Create /?"):
    return {
        "id": f"12345.{i}",
        "timestamp": now(),
        "agent": {"id": "002"},
        "rule": {
            "id": "100104",
            "level": 12,
            "groups": ["persistence"],
            "mitre": {"id": ["T1053.005"]},
        },
        "data": {
            "win": {
                "system": {"providerName": "Microsoft-Windows-Sysmon", "eventID": "1"},
                "eventdata": {
                    "image": json.dumps(IMAGE)[1:-1],
                    "commandLine": json.dumps(f'"{IMAGE}" {args}')[1:-1],
                    "originalFileName": "schtasks.exe",
                },
            }
        },
    }


def test_exact_help_only_and_mixed_case(s):
    row = event()
    assert ingest(s, row)
    assert not ingest(s, row)
    case = rows(s, "case")[0]
    assert case.data["triage"] == POSSIBLE and case.data["help_count"] == 1
    assert case.data["status"] == "Open" and case.data["severity"] == "High"
    assert len(rows(s, "notification")) == 1
    assert "commandLine" not in str(rows(s, "event")[0].public())
    ingest(s, event(2, "/Create /? unexpected"))
    assert case.data["triage"] == REVIEW and case.data["alerts"] == 2
    assert "Additional evidence" in case.data["basis"]
    ingest(s, event(3))
    assert case.data["triage"] == REVIEW


@pytest.mark.parametrize(
    "args",
    ["/Create", "/Create /? extra", "/Create /? & extra", "/Create /?\nextra", ""],
)
def test_other_arguments_not_downgraded(args):
    assert not parse(event(args=args), "live")[3].get("help_count")


def test_missing_context_or_conflict():
    record = event()
    data = parse(record, "live")[3]
    assert classify({**data, "matches": ["source"]})["triage"] == REVIEW
    record["data"]["win"]["eventdata"]["image"] = "other.exe"
    assert not parse(record, "live")[3].get("help_count")


@pytest.mark.parametrize(
    "text",
    [
        "T1053.005 (process injection)",
        "Network activity mapped to T1055.",
        "Evidence indicates ingress tool transfer.",
    ],
)
def test_reject_wrong_mapping(text):
    with pytest.raises(ValueError):
        validate_references(text, [{"source": "Wazuh", "techniques": ["T1053.005"]}])


def test_factual_review(s, monkeypatch):
    put(
        s,
        "intel",
        "T1053.005",
        "Scheduled Task",
        source="ATT&CK",
        tactics=["execution"],
    )
    ingest(s, event())
    case = rows(s, "case")[0]
    calls = []

    def post(url, **kwargs):
        body = kwargs["json"]
        facts = json.loads(body["messages"][1]["content"])["evidence"][0]
        assert (
            facts["triage"] == POSSIBLE
            and facts["attack_catalog"][0]["name"] == "Scheduled Task"
        )
        assert "commandLine" not in str(facts)
        fields = body["format"]["properties"]
        output = {
            k: fields[k]["enum"][0]
            for k in ("hypothesis", "investigation", "uncertainty")
        }
        if not calls:
            output["hypothesis"] = (
                "Possible privilege escalation via T1053.005 (process injection)."
            )
        calls.append(1)
        output.update(
            recommendations=fields["recommendations"]["items"]["enum"][:2],
            references=[1],
        )
        return httpx.Response(
            200,
            request=httpx.Request("POST", url),
            json={
                "done": True,
                "model": llm.MODEL,
                "message": {"content": json.dumps(output)},
            },
        )

    monkeypatch.setenv("MODEL_PROVIDER", "ollama")
    monkeypatch.setattr(httpx, "post", post)
    answer = llm.automate(s, case.id)
    assert answer.status == "Generated" and len(calls) == 2
    assert "T1053.005 · Scheduled Task" in answer.hypothesis
    assert POSSIBLE in answer.hypothesis and "injection" not in answer.hypothesis
