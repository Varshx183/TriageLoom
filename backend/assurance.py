"""Operational indicators from recorded telemetry. No inference or external calls."""

from collections import Counter
from datetime import UTC, datetime, timedelta
from math import ceil

import local_model as llm
from briefing import source_issues, timestamp
from db import Item, scoped, select
from sqlalchemy import func
from triage import AUTH, alert_bucket


def gaps(case, events):
    d = case.data
    problems = []
    if not events or len(events) != d.get("alerts"):
        problems.append("Linked alert total differs from the case or is empty")
    if not set(d.get("evidence", [])) <= {e.id for e in events}:
        problems.append("A referenced alert is missing")
    # Only the reader's explicit failed-login bucket can span multiple rules.
    auth = bool(AUTH.intersection(d.get("groups", [])))

    def belongs(event):
        data = event.data
        if data.get("case") != case.id or not data.get("rule"):
            return False
        if any(data.get(k) != d.get(k) for k in ("asset", "origin")):
            return False
        if auth and d.get("bucket") == alert_bucket(d):
            return alert_bucket(data) == d["bucket"]
        return data["rule"] == d.get("rule")

    if (
        not d.get("asset")
        or d.get("rule") not in {e.data.get("rule") for e in events}
        or not all(map(belongs, events))
    ):
        problems.append("Alert ownership, endpoint or rule mismatch")
    return problems


def case_gaps(s, case):
    if case.kind != "case" or case.data.get("origin") != "live":
        return []
    events = s.scalars(
        scoped(
            select(Item).where(
                Item.kind == "event", Item.data["case"].as_string() == case.id
            ),
            "live",
        )
    ).all()
    return gaps(case, events)


def review_gaps(s, items):
    """Check each live case once, including those reached through tasks or alerts."""
    cases = {}
    for item in items:
        if not item or item.data.get("origin") != "live":
            continue
        if item.kind == "case":
            cases[item.id] = item
        elif item.kind in {"task", "event"}:
            parent = item.data.get("case")
            if (
                not parent
                and item.kind == "event"
                and item.data.get("status") != "Escalated"
            ):
                continue
            case = s.get(Item, parent) if parent else None
            if (
                not case
                or case.kind != "case"
                or case.data.get("origin") != "live"
                or case.data.get("asset") != item.data.get("asset")
            ):
                return ["Linked live case is missing or belongs to another endpoint"]
            cases[parent] = case
    for case in cases.values():
        if problems := case_gaps(s, case):
            return problems
    return []


def snapshot(s, clock=None):
    clock = clock or datetime.now(UTC)
    start = (clock - timedelta(hours=24)).isoformat()
    reader = s.get(Item, "wazuh:reader")
    state = reader.data if reader else {}
    age = clock.timestamp() - state.get("heartbeat", 0)
    online = 0 <= age < 45
    warnings = source_issues(s, clock)
    if not online:
        warnings.append("No recent Wazuh reader heartbeat. Check the reader service.")
    if state.get("backlog"):
        warnings.append("Wazuh has unread data. Check whether the backlog clears.")
    if not llm.enabled():
        warnings.append("Local AI reviews are disabled.")
    asset = Item.data["asset"].as_string()
    endpoints = []
    for name, at in s.execute(
        scoped(
            select(asset, func.max(Item.at)).where(
                Item.kind == "event", asset != "wazuh-000"
            ),
            "live",
        )
        .group_by(asset)
        .order_by(asset)
    ):
        stamp = timestamp(at)
        quiet = not stamp or clock - stamp > timedelta(hours=1)
        endpoints.append({"name": name, "last": at, "quiet": quiet})
    if not endpoints or any(x["quiet"] for x in endpoints):
        warnings.append(
            "No alerts in the past hour from one or more endpoints, or no endpoint history. Verify agent connectivity if traffic is expected."
        )

    runs = list(
        s.scalars(
            select(Item)
            .where(
                Item.kind == "run",
                Item.at >= start,
                Item.at <= clock.isoformat(),
                Item.data["adapter"].as_string() == llm.LABEL,
            )
            .order_by(Item.at.desc())
        )
    )
    totals = Counter()
    durations = []
    failures = []
    for run in runs:
        d = run.data
        trace = d.get("trace", [])
        ok = d.get("status") == "Generated"
        totals["generated" if ok else "failed"] += 1
        if "Automatic rewrite after validation failure" in trace and ok:
            totals["recovered"] += 1
        if isinstance(d.get("duration_ms"), int):
            durations.append(d["duration_ms"])
        if not ok:
            reason = (
                "Validation failed"
                if any("output rejected" in line for line in trace)
                else "Provider unavailable"
                if any("connection failed" in line for line in trace)
                else "Review unavailable"
            )
            if len(failures) < 5:
                failures.append({"id": run.id, "at": run.at, "reason": reason})
    if runs and runs[0].data.get("status") != "Generated":
        warnings.append(
            "Latest Qwen run failed. Inspect its trace before relying on AI advice."
        )
    cases = list(
        s.scalars(
            scoped(select(Item).where(Item.kind == "case"), "live")
            .order_by(Item.at.desc())
            .limit(200)
        )
    )
    keys = [c.id for c in cases]
    records = {
        x.id: x
        for x in s.scalars(
            select(Item).where(
                Item.id.in_(
                    [prefix + k for k in keys for prefix in ("assessment:", "pending:")]
                    + [tid for c in cases for tid in c.data.get("techniques", [])]
                )
            )
        )
    }
    linked = {k: [] for k in keys}
    for event in s.scalars(
        scoped(
            select(Item).where(
                Item.kind == "event", Item.data["case"].as_string().in_(keys)
            ),
            "live",
        )
    ):
        linked[event.data["case"]].append(event)
    issues = []
    for case in cases:
        events = linked[case.id]
        problems = gaps(case, events)
        review = (
            llm.saved(s, case.id, linked_events=events)
            if "assessment:" + case.id in records
            else None
        )
        refs = set(review.get("evidence", [])) if review else set()
        if problems:
            totals["incomplete"] += 1
        if (
            review
            and review.get("status") == "Generated"
            and refs
            and refs <= {case.id, *(e.id for e in events)}
        ):
            totals["reviewed"] += 1
        else:
            job = records.get("pending:" + case.id)
            if review:
                problems.append("Check AI citations")
            elif (
                job and not job.data.get("done") and job.data.get("version") == case.at
            ):
                exhausted = (
                    job.data.get("attempts", 0) >= 3
                    and job.data.get("due", 0) <= clock.timestamp()
                )
                problems.append(
                    "Automatic retries exhausted" if exhausted else "AI review pending"
                )
            else:
                problems.append("Missing or outdated AI review")
        if problems:
            issues.append(
                {
                    "id": case.id,
                    "title": case.title,
                    "asset": case.data.get("asset"),
                    "status": case.data.get("status"),
                    "problems": problems,
                }
            )
    return {
        "at": clock.isoformat(),
        "online": online,
        "backlog": state.get("backlog"),
        "endpoints": endpoints,
        "warnings": warnings,
        "cases": len(cases),
        "alerts": sum(map(len, linked.values())),
        "reviewed": totals["reviewed"],
        "incomplete": totals["incomplete"],
        "issues": issues,
        "runs": len(runs),
        "generated": totals["generated"],
        "failed": totals["failed"],
        "recovered": totals["recovered"],
        "p95": sorted(durations)[ceil(0.95 * len(durations)) - 1]
        if durations
        else None,
        "timed": len(durations),
        "failures": failures,
    }
