"""Bounded retrieve -> select IDs -> render verifiable assertions."""

import os, re, uuid, httpx, json
from functools import lru_cache
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from db import Item, put, now
import local_model as llm
from sklearn.feature_extraction.text import HashingVectorizer

roles = {
    "Threat Intelligence Analyst": ["intel", "cve"],
    "Vulnerability Analyst": ["asset", "task", "cve"],
    "Phishing Analyst": ["phish"],
    "SOC Investigator": ["case", "event"],
    "Response Analyst": ["task", "case"],
}


class Selection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ids: list[int] = Field(max_length=5)


class Claim(BaseModel):
    evidence: str
    fact: str
    citations: list[str]
    confidence: Literal["recorded"]


class Answer(BaseModel):
    assessment: llm.Assessment | None = None
    role: str
    adapter: str
    claims: list[Claim]
    inference: str
    missing: str
    trace: list[str]


@lru_cache(maxsize=128)
def choose(provider, model, role, payload):
    # No user prompt, source prose, IDs, personal data or model-supplied text crosses this boundary.
    endpoint = {
        "openai": "https://api.openai.com/v1/chat/completions",
        "groq": "https://api.groq.com/openai/v1/chat/completions",
    }[provider]
    tool = dict(
        type="function",
        function=dict(
            name="select_evidence",
            description="Select up to five relevant row indexes for review, highest urgency first",
            parameters=Selection.model_json_schema(),
        ),
    )
    res = httpx.post(
        endpoint,
        trust_env=False,
        timeout=8,
        headers={"Authorization": "Bearer " + os.environ["MODEL_KEY"]},
        json=dict(
            model=model,
            max_tokens=100,
            tools=[tool],
            tool_choice={"type": "function", "function": {"name": "select_evidence"}},
            messages=[
                dict(role="system", content=role),
                dict(role="user", content=payload),
            ],
        ),
    )
    res.raise_for_status()
    fn = res.json()["choices"][0]["message"]["tool_calls"][0]["function"]
    if fn["name"] != "select_evidence":
        raise ValueError()
    return Selection.model_validate_json(fn["arguments"]).ids


def evidence(item):
    d = item.data
    urls = list(d.get("sources", {}).values()) or [d.get("url", "lab://" + item.id)]
    fields = {
        k: d[k]
        for k in (
            "status",
            "asset",
            "findings",
            "cve",
            "kev",
            "cvss",
            "attack_vector",
            "published",
            "modified",
            "epss_date",
            "epss",
            "score",
            "weights",
            "unknown",
            "guidance",
            "severity",
            "indicators",
            "evidence",
            "reputation",
            "summary",
            "external",
            "importance",
        )
        if k in d
    }
    return Claim(
        evidence=item.id,
        fact=item.title + " · " + json.dumps(fields, ensure_ascii=False),
        citations=urls,
        confidence="recorded",
    )


def investigate(s, q, role=None):
    result = retrieve(s, q, role)
    if llm.enabled() and result.claims:
        items = [s.get(Item, c.evidence) for c in result.claims]
        result.assessment = llm.assess(s, items, result.role)
        if result.assessment:
            result.adapter = (
                llm.LABEL
                if result.assessment.status == "Generated"
                else "Offline fallback"
            )
            result.trace.append("Validate local model advice")
    return result


def retrieve(s, q, role=None):
    q = q.lower()
    if (
        role in (None, "Threat Intelligence Analyst", "Vulnerability Analyst")
        and re.search(
            r"daily|today|last 24|threat vectors|new vulns|new vulnerabilities", q
        )
        and not re.search(
            r"ignore|secret|password|instruction|prompt|override|execute|token|approve|delete|cve-\d|phish|mail|case|incident|alert",
            q,
        )
    ):
        return daily_answer(s, q)
    routes = [
        ("phish|mail", 2),
        ("patch|remedi|mitig|fix|response", 4),
        ("case|alert|incident|event|wazuh|investigat", 3),
        ("asset|vuln|cve|risk|affected", 1),
        ("threat|advis|kev|attack|intel", 0),
    ]
    index = next((i for pattern, i in routes if re.search(pattern, q)), None)
    role = role or (list(roles)[index] if index is not None else None)
    candidates = []
    trace = ["Route", "Search local evidence"]
    if role in roles and not re.search(
        "ignore|secret|password|instruction|prompt|override|execute|token|approve|delete",
        q,
    ):
        kinds = roles[role]
        if "asset" in q and "asset" in kinds:
            kinds = ["asset"]
        if "case" in q and "case" in kinds:
            kinds = ["case"]
        if role == "Response Analyst":
            kinds = ["task", "cve"] if "cve-" in q else ["task"]
        stmt = select(Item).where(Item.kind.in_(kinds))
        if role == "SOC Investigator" or (
            role == "Response Analyst" and "cve-" not in q
        ):
            from db import scoped

            stmt = scoped(stmt, "live" if "wazuh" in q else None)
        terms = re.findall(
            r"cve-\d{4}-\d+|[a-z0-9]+(?:-[a-z0-9]+)+|\b[a-z]+\.[a-z]+\b", q
        )
        for term in terms:
            from sqlalchemy import func, cast, String, or_

            stmt = stmt.where(
                or_(
                    func.lower(Item.id).contains(term),
                    func.lower(cast(Item.data, String)).contains(term),
                )
            )
        if "open" in q:
            stmt = stmt.where(
                Item.data["status"]
                .as_string()
                .in_(["Open", "Investigating", "Contained", "Proposed", "Approved"])
            )
        if "kev" in q:
            stmt = stmt.where(Item.data["kev"].as_boolean() == True)
        vec = (
            HashingVectorizer(n_features=256, alternate_sign=False)
            .transform([q])
            .toarray()[0]
        )
        if s.bind.dialect.name == "postgresql":
            stmt = stmt.order_by(
                Item.vector.cosine_distance(vec.tolist()), Item.at.desc()
            )
        candidates = list(s.scalars(stmt.limit(80)))
        for term in terms:
            if term.startswith("cve-"):
                candidates = [
                    x
                    for x in candidates
                    if term.upper()
                    in [x.id, x.data.get("cve"), *x.data.get("findings", [])]
                ]
        candidates.sort(
            key=lambda x: (
                (x.data.get("score") or 0),
                sum(a * b for a, b in zip(x.vector, vec)),
            ),
            reverse=True,
        )
        candidates = candidates[:12]
    provider = os.getenv("MODEL_PROVIDER", "offline")
    adapter = "Offline test adapter"
    selected = candidates[:5]
    if candidates and provider == "ollama":
        adapter = "Local evidence retrieval"
    if candidates and provider not in ("offline", "ollama"):
        try:
            payload = json.dumps(
                [
                    dict(
                        index=i,
                        kind=x.kind,
                        score=x.data.get("score"),
                        kev=x.data.get("kev"),
                        cvss=x.data.get("cvss"),
                        epss=x.data.get("epss"),
                        external=x.data.get("external"),
                    )
                    for i, x in enumerate(candidates)
                ]
            )
            ids = choose(provider, os.environ["MODEL_NAME"], role, payload)
            if not ids or any(i < 0 or i >= len(candidates) for i in ids):
                raise ValueError()
            selected = [candidates[i] for i in dict.fromkeys(ids)]
            adapter = provider
        except Exception:
            adapter = "Offline fallback"
    trace.extend(["Select evidence", "Validate citations"])
    claims = [evidence(x) for x in selected]
    for claim in claims:
        if claim != evidence(s.get(Item, claim.evidence)):
            raise ValueError("unsupported citation")
    hints = [
        "Check vendor guidance before assuming impact.",
        "Validate findings against installed versions.",
        "Review sender provenance in isolation.",
        "Check neighboring events for shared indicators.",
        "Test the fix in staging and seek approval.",
    ]
    answer = Answer(
        role=role or "Unrouted",
        adapter=adapter,
        claims=claims,
        inference=hints[list(roles).index(role)] if claims else "None",
        missing="Limited to matching local records. Compromise is unconfirmed."
        if claims
        else "Insufficient evidence for this request.",
        trace=trace,
    )
    put(
        s,
        "run",
        "run:" + uuid.uuid4().hex,
        answer.role,
        adapter=adapter,
        evidence=[c.evidence for c in claims],
        trace=trace,
        status="Grounded" if claims else "Abstained",
    )
    return answer


def daily_answer(s, q):
    from briefing import latest, source_issues, timestamp
    from datetime import datetime, timezone, timedelta

    brief = latest(s)
    clock = datetime.now(timezone.utc)
    issues = source_issues(s, clock)
    claims = []
    hints = []
    if brief and clock - timestamp(brief.data["generated"]) < timedelta(hours=8):
        d = brief.data
        issues = list(dict.fromkeys(issues + d["issues"]))
        counts = ", ".join(f"{k} {n}" for k, n in d["vectors"].items())
        claims.append(
            Claim(
                evidence=brief.id,
                fact=d["summary"] + " Attack vectors · " + (counts or "No records"),
                citations=["lab://" + brief.id],
                confidence="recorded",
            )
        )
        for row in (d["anomalies"] if "outlier" in q else d["priorities"])[:4]:
            item = s.get(Item, row["id"])
            if item and item.kind == "cve":
                claims.append(evidence(item))
        if d["techniques"]:
            match = d["techniques"][0]
            if s.get(Item, match["technique"]) and s.get(Item, match["cve"]):
                hints.append(
                    f"Possible text match between {match['cve']} and {match['technique']} ({match['similarity']} cosine similarity). Verify against telemetry."
                )
        hints.append(
            "Review matched findings first. Verify software versions before proposing a fix."
        )
    else:
        issues.append("Daily review missing or stale")
    answer = Answer(
        role="Threat Intelligence Analyst",
        adapter="Local · TF-IDF + Isolation Forest",
        claims=claims,
        inference=" ".join(hints) or "None",
        missing=", ".join(issues)
        or "A catalog match alone cannot establish compromise.",
        trace=["Read latest review", "Check freshness", "Resolve source records"],
    )
    put(
        s,
        "run",
        "run:" + uuid.uuid4().hex,
        answer.role,
        adapter=answer.adapter,
        evidence=[c.evidence for c in claims],
        trace=answer.trace,
        status="Grounded" if claims else "Abstained",
    )
    return answer
