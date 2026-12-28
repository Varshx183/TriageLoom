"""Local, evidence-bound intelligence analysis. No raw text leaves this process."""

from collections import Counter, defaultdict
from datetime import datetime, timezone, timedelta
import re
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import IsolationForest
from sqlalchemy import select
from db import Item, now, put, rows
from feeds import URLS


def timestamp(value):
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError, AttributeError):
        return None


def source_issues(s, clock):
    issues = []
    for name in URLS:
        h = s.get(Item, "feed:" + name)
        last = timestamp(h.data.get("success")) if h else None
        if (
            not last
            or h.data.get("status") != "Healthy"
            or (not h.data.get("count") and name != "NVD")
        ):
            issues.append(name + " unavailable")
        elif clock - last > timedelta(hours=8):
            issues.append(name + " stale")
    cursor = s.get(Item, "cursor:NVD")
    if not cursor or clock - timestamp(cursor.data["through"]) > timedelta(hours=8):
        issues.append("NVD coverage incomplete")
    return issues


def related_techniques(candidates, techniques):
    if not candidates or not techniques:
        return []
    model = TfidfVectorizer(
        stop_words="english", ngram_range=(1, 2), sublinear_tf=True, max_features=30000
    )
    try:
        matrix = model.fit_transform(
            [t.title + " " + t.data.get("description", "") for t in techniques]
        )
    except ValueError:
        return []
    queries = model.transform([x["title"] for x in candidates])
    sims = (queries @ matrix.T).toarray()
    vocab = model.get_feature_names_out()
    matches = []
    for i, row in enumerate(sims):
        idx = int(row.argmax())
        if row[idx] < 0.22:
            continue
        overlap = queries[i].multiply(matrix[idx]).tocsr()
        words = [
            str(vocab[j])
            for j in overlap.indices[np.argsort(-overlap.data)]
            if " " not in vocab[j]
        ]
        if len(words) < 2:
            continue
        t = techniques[idx]
        matches.append(
            dict(
                cve=candidates[i]["id"],
                technique=t.id,
                title=t.title,
                similarity=round(float(row[idx]), 3),
                terms=words[:4],
                url=t.data["url"],
            )
        )
    return sorted(matches, key=lambda x: -x["similarity"])[:5]


def anomalies(records):
    # No inference for incomplete samples. Outliers never change the policy score.
    valid = [x for x in records if x["cvss"] is not None and x["epss"] is not None]
    if len(valid) < 30:
        return {}
    features = [[x["cvss"], x["epss"]] for x in valid]
    if len(set(map(tuple, features))) < 10:
        return {}
    model = IsolationForest(random_state=41, n_estimators=80, n_jobs=1)
    scores = model.fit(features).score_samples(features)
    return {
        x["id"]: round(-float(v), 3)
        for x, v in zip(valid, scores)
        if v < min(-0.55, float(np.quantile(scores, 0.05)))
    }


def build(s, clock=None):
    clock = clock or datetime.now(timezone.utc)
    since = clock - timedelta(hours=24)
    assets = defaultdict(list)
    for asset in rows(s, "asset"):
        for key in set(asset.data["findings"]):
            assets[key].append(asset.id)
    records = []
    for cid, title, d in s.execute(
        select(Item.id, Item.title, Item.data).where(Item.kind == "cve")
    ):
        if cid.startswith("CVE-2099-") or d.get("nvd_status") == "Rejected":
            continue
        modified = timestamp(d.get("modified"))
        published = timestamp(d.get("published"))
        added = timestamp(d.get("added"))
        fresh = bool(published and since <= published <= clock)
        revised = bool(modified and since <= modified <= clock)
        # KEV only carries a date. Use today's UTC date and label it separately.
        listed = bool(d.get("kev") and added and added.date() == clock.date())
        if not (fresh or revised or listed):
            continue
        scored = timestamp(d.get("epss_date"))
        probability = (
            d.get("epss")
            if scored and timedelta(0) <= clock - scored < timedelta(days=3)
            else None
        )
        records.append(
            dict(
                id=cid,
                title=title,
                cvss=d.get("cvss"),
                epss=probability,
                kev=d.get("kev"),
                assets=sorted(assets[cid]),
                vector="ADJACENT_NETWORK"
                if d.get("attack_vector") == "ADJACENT"
                else d.get("attack_vector") or "Unknown",
                published=fresh,
                changed=revised,
                listed=listed,
                sources=d.get("sources", {}),
                modified=d.get("modified"),
            )
        )
    unusual = anomalies(records)

    def priority(x):
        return (
            bool(x["assets"]),
            bool(x["kev"]),
            x["cvss"] or 0,
            x["epss"] or 0,
            x["id"],
        )

    records.sort(key=priority, reverse=True)
    for x in records:
        x["outlier"] = unusual.get(x["id"])
        x["review"] = (
            "Verify the finding and review vendor fixes"
            if x["assets"]
            else "Check inventory before assigning exposure"
        )
    techniques = [
        x
        for x in rows(s, "intel")
        if x.data.get("source") == "ATT&CK"
        and re.fullmatch(r"T\d{4}(?:\.\d{3})?", x.id)
    ]
    matches = related_techniques(records[:100], techniques)
    sample = records[:8]
    unusual_rows = [x for x in records if x["outlier"]][:5]
    vectors = dict(Counter(x["vector"] for x in records).most_common())
    new = sum(x["published"] for x in records)
    updated = sum(x["changed"] and not x["published"] for x in records)
    impacted = sum(bool(x["assets"]) for x in records)
    listed = sum(x["listed"] for x in records)
    exploited = sum(bool(x["kev"]) for x in records)
    evidence = list(
        dict.fromkeys(
            [x["id"] for x in sample + unusual_rows]
            + [i for x in matches for i in (x["cve"], x["technique"])]
        )
    )
    issues = source_issues(s, clock)
    summary = f"{new} newly published CVEs and {updated} other NVD updates in the last 24 hours. {listed} KEV additions today (UTC). {impacted} CVEs in this review match imported findings."
    key = "brief:" + clock.date().isoformat()
    brief = put(
        s,
        "brief",
        key,
        "Daily threat review",
        summary=summary,
        window_start=since.isoformat(),
        generated=clock.isoformat(),
        issues=issues,
        published=new,
        updated=updated,
        listed=listed,
        exploited=exploited,
        matched=impacted,
        total=len(records),
        vectors=vectors,
        priorities=sample,
        techniques=matches,
        anomalies=unusual_rows,
        scored=sum(x["epss"] is not None and x["cvss"] is not None for x in records),
        evidence=evidence,
    )
    put(
        s,
        "run",
        "analysis:" + key,
        "Daily threat review",
        adapter="Local · TF-IDF + Isolation Forest",
        status="Partial" if issues else "Completed",
        evidence=evidence,
        trace=[
            "Select public CVEs",
            "Match findings",
            "Detect outliers",
            "Compare ATT&CK text",
            "Publish review",
        ],
        generated=clock.isoformat(),
    )
    return brief


def latest(s):
    return s.scalar(
        select(Item).where(Item.kind == "brief").order_by(Item.id.desc()).limit(1)
    )
