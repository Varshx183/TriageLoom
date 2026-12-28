"""Close verified exercise cases from an explicit, locally reviewed event manifest.

Run in the API container with a JSON manifest on stdin. Default is a dry run.
No recurring policy. Never approve tasks or perform containment.
"""

import argparse
import json
import sys
from db import Item, Session, engine, now, select
from incidents import audit, report
from local_model import saved


def close_verified(s, events, explanation, apply=False):
    if not events or len(set(events)) != len(events) or len(explanation.strip()) < 20:
        raise ValueError(
            "Provide unique verified event IDs and the verification rationale"
        )
    confirmed = set(events)
    cases = set()
    for key in confirmed:
        event = s.get(Item, key)
        if (
            not event
            or event.kind != "event"
            or event.data.get("origin") != "live"
            or not event.data.get("case")
        ):
            raise ValueError("Unknown or unlinked live event")
        cases.add(event.data["case"])
    closed = []
    for key in sorted(cases):
        case = s.get(Item, key, with_for_update=True)
        d = case.data
        if d.get("status") == "Closed":
            continue
        if (
            case.kind != "case"
            or d.get("origin") != "live"
            or d.get("status") != "Open"
            or d.get("owner") != "Unassigned"
            or d.get("matches")
        ):
            continue
        review = saved(s, key)
        if not review or review["status"] != "Generated":
            continue
        linked = list(
            s.scalars(
                select(Item).where(
                    Item.kind == "event", Item.data["case"].as_string() == key
                )
            )
        )
        ids = {e.id for e in linked}
        if (
            not ids
            or ids - set(confirmed)
            or ids != set(d["evidence"])
            or len(ids) != d["alerts"]
        ):
            continue
        if any(
            e.data.get("network", {}).get("matches")
            or e.data.get("asset") != d["asset"]
            or e.data.get("origin") != "live"
            or e.data.get("rule") not in {"100100", "92057", "100104", "92213"}
            for e in linked
        ):
            continue
        if any(
            e.data.get("related_process") and e.data["related_process"] not in confirmed
            for e in linked
        ):
            continue
        if s.scalar(
            select(Item.id).where(
                Item.kind == "audit",
                Item.data["target"].as_string() == key,
                Item.title.in_(["Note", "Assign"]),
            )
        ):
            continue
        task = s.get(Item, "review:" + key, with_for_update=True)
        if (
            not task
            or task.kind != "task"
            or task.data.get("case") != key
            or task.data.get("status") != "Proposed"
        ):
            continue
        closed.append(key)
        if not apply:
            continue
        stamp = now()
        for obj in (case, task):
            obj.data = {
                **obj.data,
                "status": "Closed",
                "resolution": "Verified lab exercise",
                "closed_at": stamp,
                "closure_reason": explanation,
            }
            audit(s, "lab-review", "Closed", obj.id, explanation)
        pending = s.get(Item, "pending:" + key, with_for_update=True)
        if pending:
            pending.data = {**pending.data, "done": True, "attempts": 3}
    return closed


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    manifest = json.load(sys.stdin)
    with Session(engine) as s:
        results = close_verified(s, manifest["events"], manifest["reason"], args.apply)
        if args.apply and results:
            report(s)
            s.commit()
        print("Closed" if args.apply else "Eligible", results)
