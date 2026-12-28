import os, secrets, time
from collections import Counter
from fastapi import FastAPI, HTTPException, Depends, Request, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError
from fastapi.security import HTTPBearer
from sqlalchemy import func, cast, or_, String
from incidents import *
from analyst import roles
from copilot import answer
from assurance import snapshot
from feeds import URLS
from risk import correlate
from workers import sync, analyze_record
import local_model as llm
from briefing import latest, source_issues
from db import engine
from redis import Redis
import signals

app = FastAPI(title="TriageLoom", version="1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
)
bearer = HTTPBearer(auto_error=False)
redis = Redis.from_url(os.environ["REDIS_URL"]) if os.getenv("REDIS_URL") else None
counts = Counter()
PUBLIC_KINDS = llm.KINDS | {
    "audit",
    "health",
    "history",
    "notification",
    "report",
    "run",
}


@app.middleware("http")
async def limits(request: Request, call_next):
    if request.method == "POST" and (
        not request.headers.get("content-length", "").isdigit()
        or int(request.headers["content-length"]) > 65536
    ):
        return JSONResponse({"detail": "Expected a body up to 64 KiB"}, 413)
    key = f"limit:{request.client.host}:{int(time.time() / 60)}:{request.url.path == '/ask'}"
    if request.method == "OPTIONS":
        return await call_next(request)
    if redis:
        n = redis.incr(key)
        if n == 1:
            redis.expire(key, 120)
    else:
        counts[key] += 1
        n = counts[key]
    if n > (12 if request.url.path == "/ask" else 240):
        return JSONResponse({"detail": "Retry next minute"}, 429)
    result = await call_next(request)
    result.headers["Cache-Control"] = "no-store"
    result.headers["X-Content-Type-Options"] = "nosniff"
    return result


@app.exception_handler(RequestValidationError)
async def invalid(request, exc):
    return JSONResponse({"detail": "Invalid fields or format"}, 422)


def identity(auth=Depends(bearer)):
    for role in ["view", "analyst", "admin"]:
        expected = os.getenv(role.upper() + "_KEY")
        if (
            expected
            and auth
            and secrets.compare_digest(auth.credentials.encode(), expected.encode())
        ):
            return role
    raise HTTPException(401, "Invalid access key")


def db():
    with Session(engine) as s:
        yield s


def authorize(role, admin=False):
    if role == "view" or (admin and role != "admin"):
        raise HTTPException(403, "Insufficient permissions")


class Message(BaseModel, extra="forbid"):
    text: str = Field(min_length=1, max_length=16000)


class Question(BaseModel, extra="forbid"):
    focus: str | None = Field(None, max_length=180)
    text: str = Field(min_length=1, max_length=500)
    role: str | None = None
    record: str | None = Field(None, max_length=180)


class Command(BaseModel, extra="forbid"):
    key: str = Field(max_length=180)
    action: str = Field(max_length=40)
    value: str = Field("", max_length=1000)


class Asset(BaseModel, extra="forbid"):
    name: str = Field(pattern=r"^[a-zA-Z0-9_-]{1,64}$")
    importance: int | None = Field(None, ge=1, le=5)
    external: bool | None = None
    findings: list[str] = Field(max_length=100)


@app.get("/overview")
def overview(
    days: Literal["7", "14", "30"] = "14",
    scope: Literal["live", "all"] | None = None,
    role=Depends(identity),
    s=Depends(db),
):
    today = dt.datetime.now(dt.timezone.utc).date()
    timeline = {
        (today - dt.timedelta(days=i)).isoformat(): dict(alerts=0, high=0)
        for i in reversed(range(int(days)))
    }
    dist = Counter()
    events = []
    stmt = scoped(
        select(Item).where(
            Item.kind == "event",
            Item.at >= min(timeline),
            Item.at <= (today.isoformat() + "Z"),
        ),
        scope,
    )
    day = func.substr(Item.at, 1, 10)
    severity = Item.data["severity"].as_string()
    for date, level, n in s.execute(
        stmt.with_only_columns(day, severity, func.count()).group_by(day, severity)
    ):
        if date in timeline:
            timeline[date]["alerts"] += n
            if level in ("Critical", "High"):
                timeline[date]["high"] += n
            dist[level] += n
    events = [e.public() for e in s.scalars(stmt.order_by(Item.at.desc()).limit(6))]
    reader = s.get(Item, "wazuh:reader")
    sensor = None
    if scope_default() == "live":
        info = reader.data if reader else {}
        sensor = {
            k: info.get(k)
            for k in (
                "accepted",
                "rejected",
                "last_alert",
                "last_endpoint",
                "backlog",
                "rotations",
            )
        }
        sensor["online"] = time.time() - info.get("heartbeat", 0) < 45
        sensor["signals"] = signals.dashboard(s, min(timeline))

    def count(kind):
        return s.scalar(select(func.count()).select_from(Item).where(Item.kind == kind))

    return dict(
        role=role,
        sensor=sensor,
        scope=scope or scope_default(),
        roles=list(roles),
        timeline=[dict(date=k, **v) for k, v in timeline.items()],
        distribution=dist,
        recent=events[:6],
        alerts=sum(dist.values()),
        assets=count("asset"),
        cves=count("cve"),
        cases=sum(x.data["status"] != "Closed" for x in operational(s, "case", scope)),
        pending=sum(
            x.data["status"] == "Proposed" for x in operational(s, "task", scope)
        ),
        health=[x.public() for x in rows(s, "health")],
        provider=os.getenv("MODEL_PROVIDER", "offline"),
    )


@app.get("/behavior")
def behavior_report(role=Depends(identity), s=Depends(db)):
    from behavior import latest as latest_behavior

    return {"behavior": latest_behavior(s)}


@app.get("/assurance")
def assurance(role=Depends(identity), s=Depends(db)):
    return snapshot(s)


@app.get("/briefing")
def briefing(role=Depends(identity), s=Depends(db)):
    review = latest(s)
    if not review:
        return {"review": None}
    return {
        "review": review.public(),
        "assessment": llm.saved(s, review.id),
        "issues": source_issues(s, dt.datetime.now(dt.timezone.utc)),
    }


@app.get("/list/{kind}")
def listing(
    kind: str,
    scope: Literal["live", "all"] | None = None,
    q: str = Query("", max_length=100),
    page: int = Query(1, ge=1),
    role=Depends(identity),
    s=Depends(db),
):
    if kind not in PUBLIC_KINDS:
        raise HTTPException(404, "Record missing")
    stmt = select(Item).where(Item.kind == kind)
    if kind in ("event", "case", "task"):
        stmt = scoped(stmt, scope)
    if q:
        stmt = stmt.where(
            or_(
                *[
                    x.icontains(q, autoescape=True)
                    for x in [Item.id, Item.title, cast(Item.data, String)]
                ]
            )
        )
    total = s.scalar(select(func.count()).select_from(stmt.subquery()))
    if kind == "task":
        stmt = stmt.order_by(Item.data["score"].as_integer().desc().nulls_last())
    return dict(
        total=total,
        items=[
            x.public()
            for x in s.scalars(
                stmt.order_by(Item.at.desc(), Item.id).offset((page - 1) * 10).limit(10)
            )
        ],
    )


@app.get("/detail/{key}")
def detail(key: str, role=Depends(identity), s=Depends(db)):
    x = s.get(Item, key)
    if not x or x.kind not in PUBLIC_KINDS:
        raise HTTPException(404, "Record missing")
    links = [
        *x.data.get("evidence", []),
        x.data.get("related_process"),
        *x.data.get("findings", []),
        x.data.get("asset") if not x.data.get("origin") else None,
        x.data.get("cve"),
        x.data.get("case"),
    ]
    assessment = llm.saved(s, x.id)
    review_status = None
    if x.kind == "case" and x.data.get("origin"):
        pending = s.get(Item, "pending:" + key)
        if assessment:
            review_status = "Current"
        elif not llm.enabled():
            review_status = "Local model disabled"
        elif not pending or pending.data["version"] != x.at or pending.data.get("done"):
            review_status = "No current review. Request a new assessment."
        elif pending.data["attempts"] >= 3 and pending.data["due"] <= time.time():
            review_status = "Automatic retries exhausted. Request a new assessment."
        elif pending.data["attempts"]:
            review_status = "Submitted to the local model queue"
        else:
            review_status = "Waiting for related alerts"
    return dict(
        record=x.public(),
        mapping=signals.mapping(s, x.data.get("techniques", []))
        if x.data.get("origin")
        else [],
        assessment=assessment,
        review_status=review_status,
        related=[
            y.public()
            for k in links
            if k and (y := s.get(Item, k)) and y.kind in PUBLIC_KINDS
        ],
        history=[a.public() for a in rows(s, "audit") if a.data["target"] == key],
    )


@app.post("/ask")
def ask(body: Question, role=Depends(identity), s=Depends(db)):
    if body.role and body.role not in roles:
        raise HTTPException(422, "Unknown role")
    if body.record:
        if not llm.enabled():
            raise HTTPException(409, "Local LLM is disabled")
        target = s.get(Item, body.record)
        if not target or target.kind not in llm.KINDS:
            raise HTTPException(404, "Unsupported evidence")
        if target.kind == "case" and target.data.get("origin") == "live":
            result = llm.automate(s, target.id)
        else:
            result = llm.assess(
                s,
                [target],
                "Investigate this record and recommend defensive remediation",
            )
    else:
        result = answer(s, body.text, body.role, body.focus)
    s.commit()
    return result


@app.post("/phish")
def phish(body: Message, role=Depends(identity), s=Depends(db)):
    authorize(role)
    item = analyze(s, body.text)
    audit(s, role, "Analyzed", item.id)
    s.commit()
    return item.public()


@app.post("/events")
def events(body: Event, role=Depends(identity), s=Depends(db)):
    authorize(role)
    item = record(s, body)
    audit(s, role, "Imported", item.id)
    s.commit()
    return item.public()


@app.post("/assets")
def assets(body: Asset, role=Depends(identity), s=Depends(db)):
    import re

    authorize(role)
    if any(not re.fullmatch(r"CVE-\d{4}-\d{4,19}", x) for x in body.findings):
        raise HTTPException(422, "Invalid CVE")
    if re.match(r"^(CVE-|LAB-|T\d{4})", body.name, re.I):
        raise HTTPException(422, "Reserved record prefix")
    if s.get(Item, body.name):
        raise HTTPException(409, "Asset already exists")
    item = put(s, "asset", body.name, body.name, **body.model_dump(exclude={"name"}))
    correlate(s)
    audit(s, role, "Imported", item.id)
    s.commit()
    return item.public()


@app.post("/command")
def command(body: Command, role=Depends(identity), s=Depends(db)):
    k, a = body.key, body.action
    authorize(role, a in ("Approved", "Simulated", "Refresh"))
    try:
        if a == "Refresh":
            if k not in URLS or not redis:
                raise ValueError("Feed or queue unavailable")
            sync.delay(k)
            audit(s, role, a, k)
            s.commit()
            return {"status": "Queued"}
        if a == "Report":
            item = report(s)
            audit(s, role, a, item.id)
        elif a == "Investigate":
            item = open_case(s, k, role)
        else:
            item = change(s, k, a, body.value, role)
        s.commit()
        if (
            a == "Investigate"
            and redis
            and llm.enabled()
            and not item.data.get("origin")
        ):
            analyze_record.delay(item.id)
        return item.public()
    except ValueError as exc:
        raise HTTPException(409, str(exc))
