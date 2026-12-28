"""Read only Wazuh alert JSON. Persist only allowlisted fields and a byte checkpoint."""

import datetime as dt
import gzip, hashlib, json, os, re, sys, time
from pathlib import Path
from sqlalchemy import select
from db import Item, Session, engine, now, put
from incidents import audit
from local_model import enabled
from signals import enrich, notify
from triage import (
    AUTH,
    POSSIBLE,
    alert_bucket,
    classify,
    scheduler_help,
    windows_pattern,
)

PATH = Path("/alerts/alerts.json")
UTC = dt.timezone.utc
LEVELS = ["Low", "Medium", "High", "Critical"]
CATEGORIES = {
    "credential_access",
    "authentication_failed",
    "authentication_failures",
    "authentication_success",
    "privilege_escalation",
    "persistence",
    "malware",
    "ransomware",
    "defense_evasion",
    "sysmon",
    "account_changed",
    "execution",
    "rootcheck",
    "syscheck",
    "sca",
    "ossec",
    "sshd",
    "windows",
    "powershell",
    "siem_lab",
    "virus_total",
    "virustotal",
    "web",
    "firewall",
    "vulnerability_detector",
    "authentication_failure",
}
FLAG = {
    "credential_access",
    "privilege_escalation",
    "persistence",
    "malware",
    "ransomware",
    "defense_evasion",
}
MAX_LINE = 1_048_576


def parse(row, origin):
    rule = row["rule"]
    rid = str(rule["id"])
    level = int(rule["level"])
    agent = str(row["agent"]["id"])
    uid = str(row["id"])
    if not (
        re.fullmatch(r"\d{1,10}", rid)
        and re.fullmatch(r"\d{1,8}", agent)
        and re.fullmatch(r"\d{1,20}\.\d{1,24}", uid)
        and 0 <= level <= 16
    ):
        raise ValueError("Invalid Wazuh record")
    stamp = dt.datetime.fromisoformat(row["timestamp"])
    if stamp.tzinfo is None:
        raise ValueError("Missing timezone")
    stamp = stamp.astimezone(UTC)
    if stamp > dt.datetime.now(UTC) + dt.timedelta(minutes=10):
        raise ValueError("Future timestamp")
    groups = sorted(set(rule.get("groups", [])) & CATEGORIES)
    techniques = [
        t
        for t in rule.get("mitre", {}).get("id", [])
        if re.fullmatch(r"T\d{4}(?:\.\d{3})?", t)
    ][:8]
    category = next((g for g in groups if g in FLAG or g in AUTH), None)
    label = (
        (
            category
            or next(
                (g for g in groups if g not in ("siem_lab", "ossec", "windows")), None
            )
            or "Manager event"
        )
        .replace("_", " ")
        .capitalize()
    )
    if rid == "502":
        label = "Wazuh manager started"
    if rid == "100151" and "credential_access" in groups:
        label = "Linux account file access"
    title = f"{label} · Rule {rid}"
    severity = LEVELS[
        3 if level >= 13 else 2 if level >= 10 else 1 if level >= 6 else 0
    ]
    key = f"wz:{origin}:{agent}:{uid}"
    data = dict(
        source="Wazuh" if origin == "live" else "Wazuh replay",
        origin=origin,
        asset="wazuh-" + agent,
        rule=rid,
        level=level,
        groups=groups,
        techniques=techniques,
        severity=severity,
        wazuh_id=uid,
        status="Open",
    )
    audit_data = (row.get("data") or {}).get("audit") or {}
    if audit_data:
        process = os.path.basename(str(audit_data.get("exe", "")))
        target = (audit_data.get("file") or {}).get("name")
        data.update(
            process=process
            if process
            in (
                "cron",
                "wazuh",
                "sshd",
                "sudo",
                "su",
                "login",
                "systemd",
                "passwd",
                "useradd",
                "usermod",
                "polkitd",
                "auditd",
                "systemd-logind",
            )
            else "other",
            target=target
            if target in ("/etc/shadow", "/etc/passwd", "/etc/group", "/etc/gshadow")
            else "other",
            outcome={"yes": "success", "no": "failure"}.get(
                audit_data.get("success"), "unknown"
            ),
        )
    if scheduler_help(row, data):
        data["help_count"] = 1
    data.update(windows_pattern(row, data))
    return key, stamp, title, data


def reason(s, event, stamp):
    d = event.data
    groups = set(d["groups"])
    if d.get("network", {}).get("matches"):
        return "Public IP matches a Spamhaus DROP network"
    if d["level"] >= 10:
        return f"Rule level {d['level']} meets the threshold of 10"
    if groups & FLAG and d["level"] >= 6:
        return "Sensitive rule group · " + sorted(groups & FLAG)[0].replace("_", " ")
    if groups & AUTH:
        start = (stamp - dt.timedelta(minutes=5)).isoformat()
        recent = s.scalars(
            select(Item).where(
                Item.kind == "event",
                Item.at >= start,
                Item.at <= event.at,
                Item.data["origin"].as_string() == d["origin"],
                Item.data["asset"].as_string() == d["asset"],
            )
        )
        if sum(bool(set(e.data["groups"]) & AUTH) for e in recent) >= 5:
            return "At least five authentication failures on this agent within five minutes"
    return None


def schedule(s, case):
    if not enabled():
        return
    key = "pending:" + case.id
    old = s.get(Item, key)
    if old and old.data["version"] == case.at:
        return
    clock = time.time()
    prior = old.data if old else {}
    start = prior.get("start", clock) if not prior.get("attempts") else clock
    sent = prior.get("sent", 0)
    put(
        s,
        "pending",
        key,
        "Wazuh AI review",
        case=case.id,
        version=case.at,
        attempts=0,
        start=start,
        sent=sent,
        due=max(sent + 60, min(clock + 8, start + 90)),
    )


def escalate(s, event, why, actor="wazuh-reader"):
    if event.data.get("case"):
        return s.get(Item, event.data["case"])
    d = event.data
    stamp = dt.datetime.fromisoformat(event.at)
    bucket = alert_bucket(d)
    existing = s.scalar(
        select(Item)
        .where(
            Item.kind == "case",
            Item.data["bucket"].as_string() == bucket,
            Item.data["status"].as_string().in_(["Open", "Investigating"]),
            Item.data["last_alert"].as_string()
            >= (stamp - dt.timedelta(minutes=30)).isoformat(),
            Item.data["last_alert"].as_string()
            <= (stamp + dt.timedelta(minutes=30)).isoformat(),
        )
        .order_by(Item.at.desc())
        .limit(1)
        .with_for_update()
    )
    key = existing.id if existing else "case:" + event.id
    old = existing.data if existing else {}

    def tally(k):
        counts = old.get(k + "_counts", {}).copy()
        if d.get(k):
            counts[d[k]] = counts.get(d[k], 0) + 1
        return counts

    count = old.get("alerts", 0) + 1
    links = [event.id, *old.get("evidence", [])][:50]
    if not existing and AUTH.intersection(d["groups"]):
        earlier = s.scalars(
            select(Item)
            .where(
                Item.kind == "event",
                Item.at >= (stamp - dt.timedelta(minutes=5)).isoformat(),
                Item.at <= event.at,
                Item.data["origin"].as_string() == d["origin"],
                Item.data["asset"].as_string() == d["asset"],
            )
            .order_by(Item.at.desc())
        )
        for e in earlier:
            if (
                e.id != event.id
                and set(e.data["groups"]) & AUTH
                and not e.data.get("case")
            ):
                e.data = {**e.data, "case": key, "status": "Escalated"}
                links.append(e.id)
                if len(links) >= 50:
                    break
        count = len(links)
    peak = max(old.get("level", 0), d["level"])
    severity = max([old.get("severity", "Low"), d["severity"]], key=LEVELS.index)
    hits = sorted(
        set(old.get("matches", [])) | set(d.get("network", {}).get("matches", []))
    )[:20]
    case = put(
        s,
        "case",
        key,
        existing.title if existing else event.title,
        source=d["source"],
        origin=d["origin"],
        bucket=bucket,
        rule=d["rule"],
        techniques=sorted(set(old.get("techniques", [])) | set(d["techniques"])),
        matches=hits,
        help_count=old.get("help_count", 0) + d.get("help_count", 0),
        pattern_counts=tally("pattern"),
        groups=d["groups"],
        process_counts=tally("process"),
        target_counts=tally("target"),
        asset=d["asset"],
        severity=severity,
        level=peak,
        status=old.get("status", "Open"),
        owner=old.get("owner", "Unassigned"),
        evidence=links,
        alerts=count,
        first_alert=min(s.get(Item, k).at for k in links)
        if not existing
        else min(old["first_alert"], event.at),
        last_alert=max(old.get("last_alert", event.at), event.at),
        reason=why,
        summary=f"{count} Wazuh alert(s) grouped on {d['asset']}. {why}. Verify the activity before containment.",
        asset_risk=None,
    )
    case.data = {**case.data, **classify(case.data)}
    if not existing:
        put(
            s,
            "task",
            "review:" + key,
            "Verify Wazuh evidence · " + event.title,
            case=key,
            origin=d["origin"],
            source=d["source"],
            asset=d["asset"],
            score=None,
            status="Proposed",
        )
        audit(s, actor, "Opened", key, why)
    event.data = {**d, "case": key, "status": "Escalated", "reason": why}
    notify(s, case, old)
    schedule(s, case)
    return case


def ingest(s, row, origin="live"):
    key, stamp, title, data = parse(row, origin)
    if data.get("pattern") == "unverified_probe":
        parent = s.scalar(
            select(Item)
            .where(
                Item.kind == "event",
                Item.at >= (stamp - dt.timedelta(seconds=30)).isoformat(),
                Item.at <= stamp.isoformat(),
                Item.data["asset"].as_string() == data["asset"],
                Item.data["origin"].as_string() == origin,
                Item.data["process_ref"].as_string() == data["process_ref"],
                Item.data["triage"].as_string() == POSSIBLE,
                Item.data["pattern"]
                .as_string()
                .in_(["literal_output", "interpreter_help"]),
            )
            .limit(1)
        )
        if parent:
            data.update(pattern="policy_probe", related_process=parent.id)
    if prior := s.get(Item, key):
        if (
            data.get("pattern")
            and not prior.data.get("pattern")
            and prior.at == stamp.isoformat()
            and prior.data.get("rule") == data["rule"]
        ):
            prior.data = {
                **prior.data,
                **{
                    k: data[k]
                    for k in ("pattern", "process_ref", "related_process")
                    if k in data
                },
            }
            prior.data = {**prior.data, **classify(prior.data)}
            if prior.data.get("case"):
                case = s.get(Item, prior.data["case"], with_for_update=True)
                counts = case.data.get("pattern_counts", {}).copy()
                label = data["pattern"]
                counts[label] = counts.get(label, 0) + 1
                case.data = {**case.data, "pattern_counts": counts}
                case.data = {**case.data, **classify(case.data)}
                case.at = now()
                schedule(s, case)
        if (
            data.get("help_count")
            and not prior.data.get("help_count")
            and prior.at == stamp.isoformat()
            and prior.data.get("rule") == data["rule"]
        ):
            prior.data = {**prior.data, "help_count": 1}
            prior.data = {**prior.data, **classify(prior.data)}
            if prior.data.get("case"):
                case = s.get(Item, prior.data["case"], with_for_update=True)
                case.data = {
                    **case.data,
                    "help_count": case.data.get("help_count", 0) + 1,
                }
                case.data = {**case.data, **classify(case.data)}
                case.at = now()
                schedule(s, case)
        if "process" in data and "process" not in prior.data:
            prior.data = {
                **prior.data,
                **{k: data[k] for k in ("process", "target", "outcome")},
            }
            prior.title = title
            if prior.data.get("case"):
                case = s.get(Item, prior.data["case"], with_for_update=True)
                updated = case.data.copy()
                for field in ("process", "target"):
                    counts = updated.get(field + "_counts", {}).copy()
                    counts[data[field]] = counts.get(data[field], 0) + 1
                    updated[field + "_counts"] = counts
                updated.update(
                    rule=data["rule"],
                    groups=data["groups"],
                    techniques=data["techniques"],
                )
                case.data = updated
                case.at = now()
                case.title = title
                schedule(s, case)
        return False
    data["network"] = enrich(s, row)
    data.update(classify(data))
    if data["network"].get("matches") and data["level"] < 10:
        data["severity"] = "High"
    event = put(s, "event", key, title, at=stamp.isoformat(), **data)
    why = reason(s, event, stamp)
    if why:
        escalate(s, event, why)
    return True


def read_batch(s, path=PATH):
    state = s.get(Item, "wazuh:reader", with_for_update=True)
    old = state.data if state else {}
    accepted = old.get("accepted", 0)
    rejected = old.get("rejected", 0)
    last = old.get("last_alert")
    endpoint = old.get("last_endpoint")
    with path.open("rb") as stream:
        info = os.fstat(stream.fileno())
        offset = old.get("offset", 0) if old.get("schema") == 4 else 0
        rotated = bool(
            offset and (info.st_ino != old.get("inode") or info.st_size < offset)
        )
        if offset and not rotated:
            stream.seek(max(0, offset - 128))
            rotated = hashlib.sha256(
                stream.read(min(128, offset))
            ).hexdigest() != old.get("signature")
        if rotated:
            offset = 0
        stream.seek(offset)
        for _ in range(100):
            line = stream.readline(MAX_LINE + 1)
            if not line:
                break
            if len(line) > MAX_LINE:
                while line and not line.endswith(b"\n"):
                    line = stream.readline(MAX_LINE)
                rejected += 1
                offset = stream.tell()
                continue
            if not line.endswith(b"\n"):
                break
            offset = stream.tell()
            try:
                row = json.loads(line)
                _, stamp, _, meta = parse(row, "live")
            except (
                ValueError,
                TypeError,
                AttributeError,
                KeyError,
                OverflowError,
                RecursionError,
            ):
                rejected += 1
                continue
            if ingest(s, row):
                accepted += 1
                last = stamp.isoformat()
                if meta["asset"] != "wazuh-000":
                    endpoint = last
        stream.seek(max(0, offset - 128))
        signature = hashlib.sha256(stream.read(min(128, offset))).hexdigest()
    if (
        state
        and not rotated
        and offset == old.get("offset")
        and time.time() - old.get("heartbeat", 0) < 15
    ):
        return
    put(
        s,
        "sensor",
        "wazuh:reader",
        "Wazuh manager",
        heartbeat=time.time(),
        schema=4,
        accepted=accepted,
        rejected=rejected,
        offset=offset,
        inode=info.st_ino,
        signature=signature,
        last_alert=last,
        last_endpoint=endpoint,
        rotations=old.get("rotations", 0) + int(rotated),
        backlog=max(0, info.st_size - offset),
    )


def dispatch(s):
    from workers import analyze_record

    jobs = s.scalars(
        select(Item)
        .where(
            Item.kind == "pending",
            Item.data["due"].as_float() <= time.time(),
            Item.data["attempts"].as_integer() < 3,
        )
        .order_by(Item.at)
        .limit(2)
        .with_for_update(skip_locked=True)
    )
    for job in jobs:
        target = job.data["case"]
        review = s.get(Item, "assessment:" + target)
        if review and review.data.get("source_at", "") >= job.data["version"]:
            job.data = {**job.data, "attempts": 3, "done": True}
            continue
        analyze_record.delay(target)
        job.data = {
            **job.data,
            "sent": time.time(),
            "attempts": job.data["attempts"] + 1,
            "due": time.time() + 600,
        }


def replay(path):
    # A bounded sample for connector verification. Never put historical data in live counts.
    sample = []
    with gzip.open(path, "rb") as f:
        for line in f:
            if len(line) > MAX_LINE:
                continue
            row = json.loads(line)
            _, _, _, d = parse(row, "replay")
            if d["level"] >= 10 and "credential_access" in d["groups"]:
                sample.append(row)
                if len(sample) >= 5:
                    break
    with Session(engine) as s:
        count = sum(ingest(s, x, "replay") for x in sample)
        s.commit()
    print("Archived alerts imported:", count)


def run():
    print("Watching Wazuh JSON alerts (read-only)")
    while True:
        try:
            with Session(engine) as s:
                read_batch(s)
                s.commit()
                if enabled():
                    dispatch(s)
                    s.commit()
        except Exception as exc:
            print("Reader retry:", type(exc).__name__)
            time.sleep(8)
        time.sleep(2)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "replay":
        replay(Path(sys.argv[2]))
    else:
        run()
