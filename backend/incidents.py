from db import *
from phishing import analyze, defang
from pydantic import BaseModel, Field, AwareDatetime
from typing import Literal
import hashlib, uuid, random


class Event(BaseModel, extra="forbid"):
    source: Literal["Wazuh", "ShadowShield", "AWS AuditGuard", "Lab"]
    title: str = Field(min_length=1, max_length=140)
    asset: str = Field(pattern=r"^[a-zA-Z0-9_-]{1,64}$")
    severity: Literal["Critical", "High", "Medium", "Low"]
    at: AwareDatetime
    cve: str | None = Field(None, pattern=r"^CVE-\d{4}-\d{4,19}$")
    indicator: str = Field("", max_length=120)


def record(s, event):
    data = event.model_dump(exclude={"title", "at"})
    data["indicator"] = defang(event.indicator)
    key = "evt:" + hashlib.sha256(event.model_dump_json().encode()).hexdigest()[:14]
    existing = s.get(Item, key)
    if existing:
        return existing
    return put(
        s,
        "event",
        key,
        defang(event.title),
        at=event.at.astimezone(dt.timezone.utc).isoformat(),
        status="Open",
        **data,
    )


def audit(s, actor, action, target, detail=""):
    put(
        s,
        "audit",
        "log:" + uuid.uuid4().hex,
        action,
        actor=actor,
        target=target,
        detail=detail,
    )


flow = {
    "Open": "Investigating",
    "Investigating": "Contained",
    "Contained": "Resolved",
    "Resolved": "Closed",
}


def open_case(s, key, actor):
    item = s.get(Item, key)
    if not item or item.kind not in ("event", "phish"):
        raise ValueError("Select a report or event")
    if item.data.get("origin"):
        from wazuh_stream import escalate

        return escalate(s, item, "Manual analyst review", actor)
    uid = "case:" + key
    if existing := s.get(Item, uid):
        return existing
    d = item.data
    related = [item]
    for other in rows(s, "event"):
        if other.data.get("origin"):
            continue
        if (
            other.id == key
            or abs(
                (
                    dt.datetime.fromisoformat(other.at)
                    - dt.datetime.fromisoformat(item.at)
                ).total_seconds()
            )
            > 86400
        ):
            continue
        if any(
            d.get(k) and d[k] == other.data.get(k)
            for k in ("asset", "cve", "indicator")
        ) or other.data.get("indicator") in d.get("hosts", []):
            related.append(other)
    links = [x.id for x in sorted(related, key=lambda x: x.at)]
    asset = d.get("asset")
    risks = [
        x.data["score"]
        for x in rows(s, "task")
        if asset
        and x.data.get("asset") == asset
        and x.data.get("score") is not None
        and not x.data.get("origin")
    ]
    obj = put(
        s,
        "case",
        uid,
        item.title,
        status="Open",
        asset=asset,
        severity=d.get("severity", "Unknown"),
        owner="Unassigned",
        evidence=links,
        summary=f"{len(links)} record(s) within 24 hours of the selected evidence. Verify correlation before containment.",
        asset_risk=max(risks, default=None),
    )
    put(
        s,
        "task",
        "review:" + uid,
        "Review evidence and verify containment",
        status="Proposed",
        asset=asset,
        case=uid,
        score=max(risks, default=None),
    )
    item.data = {**d, "status": "Escalated"}
    audit(s, actor, "Opened", uid)
    return obj


def change(s, key, action, value, actor):
    obj = s.get(Item, key, with_for_update=True)
    if not obj:
        raise ValueError("Unknown ID")
    state = obj.data.get("status")
    if obj.kind == "case":
        if action == "Assign" and value.strip():
            obj.data = {**obj.data, "owner": value[:64]}
        elif action == "Note" and value.strip():
            pass
        elif action == flow.get(state):
            obj.data = {**obj.data, "status": action}
        else:
            raise ValueError("Invalid transition")
    elif obj.kind == "task" and action in ("Approved", "Simulated"):
        if state == action:
            return obj
        if {"Proposed": "Approved", "Approved": "Simulated"}.get(state) != action:
            raise ValueError("Approval required")
        obj.data = {**obj.data, "status": action}
    else:
        raise ValueError("Invalid action")
    audit(s, actor, action, key, value)
    return obj


def report(s):
    from local_model import saved
    from briefing import latest

    brief = latest(s)
    date = now()[:10]
    cases = operational(s, "case")
    tasks = sorted(
        [t for t in operational(s, "task") if t.data["status"] == "Proposed"],
        key=lambda t: t.data.get("score") or 0,
        reverse=True,
    )
    return put(
        s,
        "report",
        "daily:" + date,
        "Daily intelligence · " + date,
        intelligence=brief.public() if brief else None,
        model_review=saved(s, brief.id) if brief else None,
        cases=[
            dict(
                id=x.id,
                title=x.title,
                status=x.data["status"],
                summary=x.data["summary"],
                model_review=saved(s, x.id),
            )
            for x in cases
        ],
        priorities=[x.public() for x in tasks[:5]],
        sources=[x.public() for x in rows(s, "health")],
        advisories=[x.public() for x in rows(s, "intel")[:5]],
        operations_scope=scope_default(),
        alerts=s.scalar(
            scoped(select(func.count()).select_from(Item).where(Item.kind == "event"))
        ),
        phishing=len(rows(s, "phish")),
    )


def samples(s):
    from feeds import URLS

    for name, url in URLS.items():
        put(
            s,
            "health",
            "feed:" + name,
            name,
            url=url,
            status="Not synced",
            success=None,
        )
    for i, t in enumerate(
        [
            "Unexpected gateway session",
            "Suspicious process chain",
            "Repeated authentication failures",
            "Unusual access to storage",
            "Endpoint policy violation",
            "New privileged session",
            "Anomalous DNS activity",
            "Unrecognized sign-in location",
        ]
    ):
        put(
            s,
            "intel",
            "LAB-" + str(i + 1),
            t,
            source="Synthetic lab",
            url="lab://bulletin/" + str(i + 1),
            description="Review asset activity and correlate with authentication logs.",
        )
    rng = random.Random(41)
    clock = dt.datetime.now(dt.timezone.utc)
    assets = rows(s, "asset")
    for day in range(30):
        for i in range(rng.randint(8, 32)):
            a = rng.choice(assets)
            evt = record(
                s,
                Event(
                    source="Lab",
                    title=rng.choice(rows_titles),
                    asset=a.id,
                    severity=rng.choices(
                        ["Critical", "High", "Medium", "Low"], [8, 22, 44, 26]
                    )[0],
                    at=clock - dt.timedelta(days=day, minutes=rng.randrange(1440)),
                    cve=a.data["findings"][0],
                    indicator="lab" + str(rng.randrange(20)) + ".example",
                ),
            )
            if day < 4 and i == 0:
                open_case(s, evt.id, "demo")
    analyze(s, "Urgent verify today https://lab1.example")
    analyze(s, "Team calendar https://agenda.example")
    report(s)


rows_titles = [
    "Unexpected gateway session",
    "Suspicious process chain",
    "Repeated authentication failures",
    "Unusual storage access",
    "Endpoint policy violation",
    "New privileged session",
    "Anomalous DNS activity",
    "Unrecognized sign-in location",
]
