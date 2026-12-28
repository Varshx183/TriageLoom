import os
from datetime import UTC, datetime, timedelta

import local_model as llm
from briefing import build, latest, timestamp
from celery import Celery
from celery.schedules import crontab
from celery.signals import worker_ready
from db import Item, Session, engine, scoped
from feeds import URLS, refresh
from redis.exceptions import LockError
from sqlalchemy import select

app = Celery("triageloom", broker=os.getenv("REDIS_URL", "redis://localhost:6379"))
app.conf.update(
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_time_limit=600,
    beat_schedule={
        "endpoint-behavior": dict(
            task="workers.behavior_scan", schedule=120.0, options={"expires": 115}
        ),
        **{
            name: dict(
                task="workers.sync",
                schedule=crontab(minute=i * 8, hour="*/6"),
                args=[name],
            )
            for i, name in enumerate(URLS)
        },
        "daily": dict(task="workers.daily", schedule=crontab(hour=7, minute=0)),
        "reconcile": dict(task="workers.reconcile", schedule=crontab(minute="*/15")),
    },
)


@app.task(bind=True, max_retries=2, autoretry_for=(LockError,), retry_backoff=90)
def sync(self, name):
    from redis import Redis

    with Redis.from_url(app.conf.broker_url).lock(
        "ingestion", timeout=620, blocking_timeout=60
    ), Session(engine) as s:
        result = refresh(s, name)
        if result != "Cached":
            daily.delay()
        if result.startswith("Error"):
            raise self.retry(countdown=120)
        return result


@app.task(autoretry_for=(Exception,), retry_backoff=True, max_retries=2)
def daily():
    from incidents import report
    from redis import Redis

    with (
        Redis.from_url(app.conf.broker_url).lock(
            "daily-analysis", timeout=600, blocking_timeout=30
        ),
        Session(engine) as s,
    ):
        brief = build(s)
        key = brief.id
        report(s)
        s.commit()
        if llm.enabled():
            analyze_record.delay(key)


@app.task(
    bind=True,
    max_retries=2,
    soft_time_limit=95,
    time_limit=110,
    autoretry_for=(LockError,),
    retry_backoff=20,
)
def analyze_record(self, key):
    from incidents import report
    from redis import Redis

    if not llm.enabled():
        return
    with (
        Redis.from_url(app.conf.broker_url).lock(
            "llm:" + key, timeout=120, blocking_timeout=2
        ),
        Session(engine) as s,
    ):
        item = s.get(Item, key)
        if not item:
            return
        result = llm.automate(s, key)
        if result and result.status == "Generated" and item.kind in ("brief", "case"):
            report(s)
        s.commit()
        if item.kind == "brief" and not self.request.retries:
            for row in item.data["priorities"][:3]:
                analyze_record.delay(row["id"])
            tasks = s.scalars(
                scoped(select(Item))
                .where(
                    Item.kind == "task", Item.data["status"].as_string() == "Proposed"
                )
                .order_by(Item.data["score"].as_integer().desc().nulls_last(), Item.id)
                .limit(2)
            )
            for task in tasks:
                analyze_record.delay(task.id)
            case = s.scalar(
                scoped(select(Item))
                .where(Item.kind == "case", Item.data["status"].as_string() != "Closed")
                .order_by(Item.at.desc())
                .limit(1)
            )
            if case and not llm.saved(s, case.id):
                analyze_record.delay(case.id)
        if result and result.status == "Unavailable":
            raise self.retry(countdown=90)


@app.task
def update_networks():
    from redis import Redis
    from signals import refresh_drop

    with (
        Redis.from_url(app.conf.broker_url).lock(
            "drop-refresh", timeout=180, blocking_timeout=3
        ),
        Session(engine) as s,
    ):
        refresh_drop(s)


@app.task
def refresh_technique_reviews():
    """Revalidate saved open cases after catalog changes or validation upgrades."""
    with Session(engine) as s:
        stmt = select(Item).where(
            Item.kind == "case",
            Item.data["origin"].as_string() == "live",
            Item.data["status"].as_string().in_(["Open", "Investigating"]),
        )
        for case in s.scalars(stmt):
            existing = s.get(Item, "assessment:" + case.id)
            if (
                existing
                and existing.data.get("source_at") == case.at
                and case.data.get("techniques")
                and not llm.saved(s, case.id)
            ):
                analyze_record.delay(case.id)


@app.task
def reconcile():
    if os.getenv("WAZUH_LIVE") == "1":
        update_networks.delay()
        if llm.enabled():
            refresh_technique_reviews.delay()
    clock = datetime.now(UTC)
    with Session(engine) as s:
        last = latest(s)
        if (
            not last
            or clock - timestamp(last.data["generated"]) >= timedelta(hours=1)
            or last.id != "brief:" + clock.date().isoformat()
        ):
            daily.delay()
        elif llm.enabled() and not llm.saved(s, last.id):
            analyze_record.delay(last.id)
        for i, name in enumerate(URLS):
            h = s.get(Item, "feed:" + name)
            attempted = timestamp(h.data.get("attempt")) if h else None
            last = timestamp(h.data.get("success")) if h else None
            if attempted and clock - attempted < timedelta(minutes=30):
                continue
            if (
                not last
                or clock - last >= timedelta(hours=6)
                or (name == "EPSS" and not h.data.get("count"))
            ):
                sync.apply_async(args=[name], countdown=i * 30)


@app.task
def behavior_scan():
    if os.getenv("WAZUH_LIVE") != "1":
        return
    from behavior import analyze
    from redis import Redis

    lock = Redis.from_url(app.conf.broker_url).lock("behavior-scan", timeout=620)
    if not lock.acquire(blocking=False):
        return
    try:
        with Session(engine) as s:
            analyze(s)
            s.commit()
    finally:
        lock.release()


@worker_ready.connect
def recover(**kwargs):
    behavior_scan.delay()
    reconcile.delay()
