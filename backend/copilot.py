"""Read-only investigation of normalized live alerts. Never trust browser verdicts."""

import re
from collections import Counter

import local_model as llm
from analyst import evidence, investigate
from assurance import gaps, snapshot
from db import Item, scope_default, scoped, select

TOPICS = {
    r"\blsass(?:\.exe)?\b": "T1003.001",
    r"\b(?:shadow|cron)\b": "T1003.008",
    r"\bpowershell\b": "T1059.001",
    r"\bscheduled task": "T1053.005",
}
FP = "False positive - verified service activity"


def live(kind):
    return scoped(select(Item).where(Item.kind == kind), "live")


def answer(s, text, role, focus):
    q = text.lower().strip()
    if re.search(
        r"ignore|secret|password|instruction|prompt|override|execute|token|approve|delete",
        q,
    ):
        return investigate(s, text, role)
    if re.search(
        r"\b(?:anomal(?:y|ies|ous)|attack[ -]chains?|correlat(?:ed|ion)|behavioral? analysis)\b",
        q,
    ):
        from behavior import latest

        data = latest(s)
        return {
            "role": "SOC Investigator",
            "adapter": "Live Wazuh behavior",
            "claims": [],
            "behavior": data,
            "summary": f"{data['flagged']} unusual alerts and {data['total']} candidate sequences across monitored endpoints."
            if data
            else "Waiting for the first behavior scan.",
            "missing": "A sequence alone does not establish compromise.",
        }
    if re.search(
        r"\b(?:ai health|qwen health|review coverage|failed reviews|monitoring gaps|reader health|endpoint activity)\b",
        q,
    ):
        data = snapshot(s)
        return {
            "role": "SOC Investigator",
            "adapter": "Operational records",
            "claims": [],
            "summary": f"{data['reviewed']} of {data['cases']} live cases have current cited reviews. {data['failed']} failed model runs in 24 hours.",
            "assurance": data,
            "missing": "Snapshot from local records. Quiet endpoints may be offline or idle.",
        }
    follow = re.search(
        r"\b(it|this|that|these|those|they|them|its|before|again|previous|earlier|why|timeline|next|similar|evidence|remediation|explain|history|same|status|when|how many|which process|task|resolution|verdict|risk|details)\b",
        q,
    )
    explicit = re.search(r"(?:case:)?wz:live:\d+:\d+\.\d+", q)
    technique = re.search(r"\bt\d{4}(?:\.\d{3})?\b", q)
    topic = (
        technique[0].upper()
        if technique
        else next((v for k, v in TOPICS.items() if re.search(k, q)), None)
    )
    rule = None if explicit else re.search(r"\b(?:rule\s*#?\s*)?(\d{5,6})\b", q)
    agent = re.search(r"\bwazuh-\d+\b", q)
    platform = re.search(r"\b(windows|linux)\b", q)
    if re.search(
        r"\bcve-|\b(?:phishing|daily|vulnerabilities|assets|mitigations|threats)\b", q
    ):
        return investigate(s, text, role)
    anchor = None
    if explicit:
        anchor = s.get(Item, explicit[0])
    elif (
        focus
        and follow
        and not (
            topic
            or rule
            or agent
            or platform
            or re.search(
                r"\b(open|active|latest|recent|closed) (cases|alerts|investigations)", q
            )
        )
    ):
        anchor = s.get(Item, focus)
        if (
            anchor
            and anchor.kind in {"asset", "cve", "brief", "intel", "phish", "task"}
            and not anchor.data.get("origin")
        ):
            review = (
                llm.assess(s, [anchor], "Review evidence and next steps")
                if llm.enabled()
                else None
            )
            return {
                "role": role or "Analyst",
                "adapter": "Linked record",
                "claims": [evidence(anchor)],
                "assessment": review,
                "focus": anchor.id,
                "missing": "Check the current record for changes.",
            }
    if (
        not (
            explicit
            or anchor
            or topic
            or rule
            or agent
            or platform
            or re.search(
                r"\b(wazuh|cases?|alerts?|investigations?|false positives?|credential access)\b",
                q,
            )
        )
        or role not in (None, "SOC Investigator")
        or (scope_default() != "live" and not (explicit or anchor or "wazuh" in q))
    ):
        return investigate(s, text, role)
    stmt = live("case")
    if explicit or anchor:
        cid = (
            anchor.data.get("case")
            if anchor and anchor.kind == "event"
            else anchor.id
            if anchor
            else ""
        )
        stmt = stmt.where(Item.id == cid)
    if agent:
        stmt = stmt.where(Item.data["asset"].as_string() == agent[0])
    if rule:
        stmt = stmt.where(Item.data["rule"].as_string() == rule[1])
    if re.search(r"\b(open|active|pending)\b", q):
        stmt = stmt.where(Item.data["status"].as_string() != "Closed")
    if re.search(r"\bclosed\b", q):
        stmt = stmt.where(Item.data["status"].as_string() == "Closed")
    if "false positive" in q and not (follow or topic or rule or explicit):
        stmt = stmt.where(
            Item.data["resolution"].as_string() == FP,
            Item.data["status"].as_string() == "Closed",
        )

    def matches(c):
        d = c.data
        if topic and topic not in d.get("techniques", []):
            return False
        if "credential access" in q and "credential_access" not in d.get("groups", []):
            return False
        if platform:
            tags = set(d.get("groups", []))
            if platform[0] == "windows" and not (
                tags.intersection({"windows", "sysmon", "powershell"})
                or set(d.get("techniques", [])).intersection({"T1003.001", "T1053.005"})
            ):
                return False
            if (
                platform[0] == "linux"
                and "linux" not in c.title.lower()
                and not tags.intersection({"linux", "audit", "auditd"})
            ):
                return False
            if platform[0] == "windows" and "linux" in c.title.lower():
                return False
        return True

    cases = [c for c in s.scalars(stmt.order_by(Item.at.desc())) if matches(c)]
    base = {"role": "SOC Investigator", "adapter": "Live Wazuh records", "claims": []}
    if not cases:
        return {
            **base,
            "summary": "No matching live Wazuh cases found.",
            "missing": "Check the rule, agent or case ID. Unlinked events are outside this search.",
        }
    c = cases[0]
    d = c.data
    events = list(
        s.scalars(
            live("event")
            .where(Item.data["case"].as_string() == c.id)
            .order_by(Item.at, Item.id)
        )
    )
    counts = Counter(
        e.data.get("pattern")
        or e.data.get("process")
        or e.data.get("triage")
        or "Unclassified"
        for e in events
    )
    start = d.get("first_alert", c.at)
    same = (
        live("case")
        .where(Item.id != c.id, Item.data["asset"].as_string() == d["asset"])
        .order_by(Item.at.desc())
    )
    prior = []
    nearby = []
    for other in s.scalars(same):
        od = other.data
        if (
            od.get("last_alert", other.at) < start
            and od.get("rule") == d["rule"]
            and od.get("status") == "Closed"
            and od.get("resolution") == FP
            and od.get("closure_reason")
            and set(od.get("techniques", [])) == set(d.get("techniques", []))
        ):
            if len(prior) < 3:
                prior.append(other)
        elif len(nearby) < 3 and od.get("first_alert", other.at)[:10] == start[:10]:
            nearby.append(other)
    task = s.get(Item, "review:" + c.id)
    if task and (
        task.kind != "task"
        or task.data.get("case") != c.id
        or task.data.get("origin") != "live"
    ):
        task = None
    selected = [anchor] if anchor and anchor in events else []
    sample = list(
        dict.fromkeys(selected + events[:1] + events[-1:] + list(reversed(events)))
    )[:4]
    intent = (
        "history"
        if re.search("before|similar|previous|earlier|again|history", q)
        else "timeline"
        if "timeline" in q
        else "verification"
        if re.search("why|false positive|safe|evidence", q)
        else "next steps"
        if re.search("next|remediat", q)
        else "overview"
    )
    stats = {
        "intent": intent,
        "linked_alerts": len(events),
        "patterns": dict(counts.most_common(8)),
        "sample_size": len(sample),
        "earlier_verified_matches": len(prior),
        "recorded_false_positive": d.get("status") == "Closed"
        and d.get("resolution") == FP,
        "task_status": task.data.get("status") if task else None,
    }
    problems = gaps(c, events)
    review = (
        llm.assess(
            s, [c, *sample, *prior[:1]], "Wazuh case review", investigation=stats
        )
        if llm.enabled() and not problems
        else None
    )

    def link(x):
        return {
            "id": x.id,
            "title": x.title,
            "at": x.at,
            "status": x.data.get("status"),
            "reason": x.data.get("closure_reason")
            if x.data.get("status") == "Closed"
            else None,
        }

    history = (
        f"{len(prior)} earlier verified false {'positive' if len(prior) == 1 else 'positives'} shown for this agent, rule and technique."
        if prior
        else "No earlier verified false positive found for this agent, rule and technique."
    )
    summary = {
        "history": history,
        "timeline": f"{len(events)} linked alerts in Wazuh receipt order.",
        "verification": d.get("reason", "Review the original alert criteria.")
        if "flagged" in q
        else d.get("resolution")
        if d["status"] == "Closed"
        else "No verified closure. Check the original activity before deciding.",
        "next steps": "Review the proposed checks below."
        if d["status"] != "Closed"
        else "Already closed. Recheck the evidence if activity recurs.",
    }.get(intent)
    if anchor and re.search(r"\b(status|resolution|verdict|task)\b", q):
        summary = f"Case {d['status'].lower()}. " + (
            f"Review task {task.data['status'].lower()}."
            if task
            else "No linked review task."
        )
    elif anchor and re.search(r"\b(when|how many)\b", q) and events:
        summary = f"{len(events)} linked alerts received from {events[0].at} to {events[-1].at}."
    return {
        **base,
        "focus": c.id,
        "assessment": review,
        "summary": ("AI advice withheld. " + ". ".join(problems))
        if problems
        else summary
        or (
            f"{len(cases)} matching cases. Reviewing the most recently updated match."
            if len(cases) > 1
            else f"{c.title} on {d['asset']}"
        ),
        "missing": "Historical similarity cannot establish intent. Verify new activity independently.",
        "investigation": dict(
            **stats,
            case=link(c),
            asset=d["asset"],
            rule=d["rule"],
            techniques=d.get("techniques", []),
            severity=d.get("severity"),
            expected=d.get("alerts"),
            history=history,
            prior=[link(x) for x in prior],
            related=[link(x) for x in nearby],
            alternatives=[link(x) for x in cases[1:6]],
            task=link(task) if task else None,
            timeline=[
                {
                    "id": x.id,
                    "at": x.at,
                    "label": x.data.get("pattern") or x.data.get("process") or x.title,
                    "basis": x.data.get("basis") or x.data.get("reason"),
                }
                for x in (events if len(events) <= 100 else events[:50] + events[-50:])
            ],
        ),
    }
