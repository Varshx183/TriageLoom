from datetime import datetime, timedelta, timezone
import pytest
from db import rows, now
from triage import PS, AGENT, POSSIBLE, REVIEW
from wazuh_stream import ingest

GUID = "{11111111-1111-1111-1111-111111111111}"


def record(i, agent="002", **changes):
    rule, tid, event, details = {
        1: (
            "100100",
            "T1059.001",
            1,
            dict(
                image=PS,
                originalFileName="PowerShell.EXE",
                parentImage=PS,
                processGuid=GUID,
                commandLine=f'''"{PS}" -NoProfile -Command "Write-Output 'test marker'"''',
            ),
        ),
        2: (
            "92213",
            "T1105",
            11,
            dict(
                image=PS,
                processGuid=GUID,
                targetFilename=r"C:\Users\Example\AppData\Local\Temp\__PSScriptPolicyTest_abcdefgh.123.ps1",
            ),
        ),
        3: (
            "100105",
            "T1003.001",
            10,
            dict(
                sourceImage=AGENT + "wazuh-agent.exe",
                targetImage=r"C:\Windows\System32\lsass.exe",
                sourceUser=r"nt authority\system",
                targetUser=r"nt authority\system",
                grantedAccess="0x1410",
                callTrace=AGENT + "sysinfo.dll+12|" + AGENT + "syscollector.dll+14",
            ),
        ),
    }[i]
    return dict(
        timestamp=now(),
        id=f"123.{i}",
        agent=dict(id=agent),
        rule=dict(id=rule, level=12, mitre=dict(id=[tid])),
        data=dict(
            win=dict(
                system=dict(
                    providerName="Microsoft-Windows-Sysmon", eventID=str(event)
                ),
                eventdata={**details, **changes},
            )
        ),
    )


def test_correlated_probe(s):
    for i in (1, 2, 3):
        assert ingest(s, record(i))
    assert len(rows(s, "notification")) == 3
    assert all(
        x.data["triage"] == POSSIBLE and x.data["status"] == "Open"
        for x in rows(s, "case")
    )
    events = {x.data["rule"]: x for x in rows(s, "event")}
    assert events["92213"].data["related_process"] == events["100100"].id
    for x in events.values():
        for word in ["commandLine", "Example", "callTrace", GUID, "test marker"]:
            assert word not in str(x.data)


@pytest.mark.parametrize(
    "change",
    [
        {"processGuid": None},
        {"processGuid": GUID.replace("1", "2")},
        {"agent": "003"},
        {"image": "wrong.exe"},
        {"targetFilename": "test.ps1"},
    ],
)
def test_unconfirmed_probe(s, change):
    ingest(s, record(1))
    ingest(s, record(2, **change))
    assert rows(s, "event")[0].data["triage"] == REVIEW


def test_old_process_not_trusted(s):
    old = record(1)
    old["timestamp"] = (datetime.now(timezone.utc) - timedelta(minutes=2)).isoformat()
    ingest(s, old)
    ingest(s, record(2))
    assert rows(s, "event")[0].data["triage"] == REVIEW


@pytest.mark.parametrize(
    "change",
    [
        {"sourceImage": "wazuh-agent.exe"},
        {"callTrace": None},
        {
            "callTrace": AGENT
            + "sysinfo.dll+123|"
            + AGENT
            + "syscollector.dll+456|unexpected.dll+21"
        },
        {"grantedAccess": "0x1fffff"},
        {"sourceUser": "other"},
    ],
)
def test_credential_access_conflicting_evidence(s, change):
    ingest(s, record(3))
    other = record(3, **change)
    other["id"] = "123.4"
    ingest(s, other)
    assert rows(s, "event")[0].data["triage"] == REVIEW
    case = rows(s, "case")[0]
    assert case.data["alerts"] == 2 and case.data["triage"] == REVIEW


@pytest.mark.parametrize(
    "change",
    [
        {"parentImage": "other.exe"},
        {"originalFileName": None},
        {"commandLine": "powershell.exe -NoProfile -? extra"},
        {
            "commandLine": """powershell.exe -NoProfile -Command "Write-Output 'test'; extra" """
        },
    ],
)
def test_no_blanket_powershell_exemption(s, change):
    ingest(s, record(1, **change))
    assert rows(s, "event")[0].data["triage"] == REVIEW
