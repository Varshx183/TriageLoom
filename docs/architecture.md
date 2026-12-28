# TriageLoom architecture and data flow

[Project home](../README.md) · [Documentation index](README.md) · [Security boundaries](security.md)

## Runtime

The [Compose file](../compose.yaml) defines the service boundaries. The browser talks to the API. Only the web service and API publish loopback ports. PostgreSQL stores application state. Redis carries work between the scheduler and workers.

```mermaid
flowchart TB
    Browser["Next.js dashboard · 3000"] -->|Role key| API["FastAPI · 8000"]
    CLI[Sanitized import] --> API
    subgraph Core
        API <--> DB[(PostgreSQL + pgvector)]
        API --> Queue[(Redis)]
        Beat[Celery Beat] --> Queue
        Queue --> Worker[Celery worker]
        Worker <--> DB
    end
    Feeds[Public intelligence] -->|HTTPS| Worker
    subgraph Optional
        Manager[Wazuh alerts volume] -->|Read only| Reader[Wazuh reader]
        Reader --> DB
        Reader --> Queue
        Model[Ollama + Qwen3 4B]
    end
    Worker -. Local inference .-> Model
    API -. Local inference .-> Model
    Listener[Windows listener] -->|View key| API
```

## Trace one live alert

```mermaid
sequenceDiagram
    participant R as Wazuh reader
    participant D as PostgreSQL
    participant W as Worker
    participant Q as Local Qwen
    participant U as Analyst via API
    R->>D: Deduplicate and store normalized metadata
    opt Escalation rule matches
        R->>D: Open or update case and review task
        R->>D: Record notification and review request
        opt Local inference enabled
            R->>W: Queue review through Redis
            W->>D: Load case and check linked evidence
            W->>Q: Submit bounded metadata
            Q-->>W: Return structured proposal
            W->>D: Record outcome and save validated review
        end
    end
    W->>D: Periodic behavior scan across endpoint events
    U->>D: Inspect evidence and record decisions
```

An alert can contribute to an endpoint baseline without opening a case. The behavior worker compares events in receipt order and retains a separate snapshot. A shared process reference and a timing-only sequence carry different evidentiary weight. See [behavioral detection](ai-analyst.md#behavioral-detection-and-correlation).

## Source map

| Follow this feature | Entry points |
| --- | --- |
| Request, authorization and storage | [API](../backend/api.py) → [database](../backend/db.py) → [migrations](../backend/migrations/) |
| Live investigations | [Reader](../backend/wazuh_stream.py) → [signals](../backend/signals.py) → [triage](../backend/triage.py) → [case operations](../backend/incidents.py) |
| Local analyst | [Chat](../frontend/app/Copilot.tsx) → [routing](../backend/copilot.py) → [retrieval](../backend/analyst.py) → [model validation](../backend/local_model.py) |
| Behavioral analysis | [Schedule](../backend/workers.py) → [Isolation Forest and sequence review](../backend/behavior.py) → [behavior panel](../frontend/app/Behavior.tsx) |
| AI monitoring | [Evidence and coverage checks](../backend/assurance.py) → [health panel](../frontend/app/Assurance.tsx) |
| Vulnerability intelligence | [Feeds](../backend/feeds.py) → [priority calculation](../backend/risk.py) → [daily review](../backend/briefing.py) |
| Dashboard and notifications | [Workspace](../frontend/app/page.tsx) · [notification panel](../frontend/app/Signals.tsx) · [Windows listener](../windows/Notify.ps1) |
| Verification | [Backend tests](../backend/tests/) · [Browser tests](../frontend/tests/) |

## Storage

Alembic revision 001 creates the vector extension and items table. The primary key is a globally unique string. Indexed kind and UTC ISO at identify record type and creation or last change. Title is display text. JSON data holds typed service-specific fields. Nullable vector(256) stores normalized hashed token counts. SQLite uses JSON vectors for tests. Exact predicates precede cosine ranking. This is lexical retrieval with collisions, without a pretrained semantic encoder.

|Kind|Key and references|
|---|---|
|cve|CVE ID, source map, exploitation status, CVSS, EPSS, dates, guidance|
|asset|Lab alias, findings array of exact CVE IDs, exposure and importance|
|task|fix plus asset and CVE or review plus case ID, policy breakdown and state|
|intel|Technique ID or source plus hash, publication date, URL|
|event, phish|Content digest, normalized event or derived indicators|
|case|Origin ID, ordered evidence IDs, owner, status, risk and summary|
|audit, run|Random IDs, action target or role, evidence IDs and trace|
|report|UTC day, snapshot of cases, proposed priorities and intelligence|
|brief, cursor|Latest review per UTC day and last successfully committed NVD window|
|health, history|Feed key and unique attempt IDs, last good timestamp, outcome|
|behavior|Latest per-agent anomaly counts, candidate sequences and constrained AI review|
|sensor, pending|Reader checkpoint, heartbeat and automatic review queue state|
|assessment, inference|Saved record reviews and cached model responses|
|notification|Case notifications for the dashboard and desktop listener|
|meta|Fixture initialization marker|

Logical references are service-managed. The database does not enforce cross-record foreign keys. Last-good recovery uses a transaction per refresh. On failure, all partial changes roll back and a separate attempt record commits. A 15-minute success cache skips duplicate jobs. The scheduler requests feeds every six hours at staggered offsets and a daily snapshot at 07:00 UTC. A Redis lock serializes ingestion. HTTP retries cover transport errors, 429 and server errors with backoff. Other failures are surfaced and can trigger two delayed task retries. A worker hard limit or host loss can interrupt a job before history is written. Requeue from health after checking the worker log.

## API

Use the local [interactive schema](http://127.0.0.1:8000/docs) or [OpenAPI JSON](http://127.0.0.1:8000/openapi.json). Bearer keys are generated in the local .env. All roles can read analyst-facing lab records. The generic record routes return 404 for internal data such as cached model responses and reader checkpoints.

|Route|Contract|
|---|---|
|GET /overview|days is 7, 14 or 30 UTC calendar days for alert charts and recent activity. Other cards are current totals.|
|GET /list/{kind}|q substring, page starts at 1, ten rows. Task scores descending.|
|GET /detail/{key}|record, linked evidence and audit trail|
|GET /briefing|Authenticated latest public CVE review and current feed coverage warnings|
|GET /behavior|Latest live endpoint baselines, outliers and candidate sequences|
|GET /assurance|Reader status, evidence coverage and recent local inference activity|
|POST /ask|Question text, optional role and focus record ID, or explicit record review. Explicit live case reviews save validated advice for the current case version. Case and task status stay unchanged.|
|POST /assets|New alias name, external boolean or null, importance 1–5 or null, findings string array|
|POST /events|source, title, asset, severity, timezone-aware at, optional cve and indicator|
|POST /phish|text only, up to 16,000 characters|
|POST /command|key, action and optional value. Investigate, Assign, Note, Investigating, Contained, Resolved, Closed, Report. Admin also has Approved, Simulated and Refresh.|

Viewer access includes analyst reads with run logging. Analyst adds imports, cases and reports. Admin adds feed refresh and approval. Invalid credentials return 401, insufficient privileges 403, invalid transitions 409, invalid bodies 422 and throttling 429.

## Risk policy

Score = 45 for KEV + round(2 × CVSS) + round(10 × EPSS probability) + 15 for internet exposure + 2 × importance. Unknown inputs contribute zero and appear in unknown. This is a prioritization heuristic, not an incident probability. Missing data can depress a score. The review task for a case inherits the maximum associated asset priority if known. Assigning a CVE requires an imported exact ID. Synthetic 2099 records use lab sources. FCEB due dates apply to covered federal agencies. Consult [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).

## Sources and implementation references

- [NVD API](https://nvd.nist.gov/developers/vulnerabilities) starts with 48 hours of modifications and follows a persisted checkpoint, overlapping five minutes and advancing up to three days per refresh with a 30-page cap. This product uses data from the NVD API but is not endorsed or certified by the NVD.
- [FIRST EPSS](https://www.first.org/epss/api) enriches loaded public IDs in batches of 70. Check the row date before using a probability.
- [MITRE ATT&CK STIX](https://attack.mitre.org/resources/attack-data-and-tools/), [CISA advisories](https://www.cisa.gov/cybersecurity-advisories) and [IC3 RSS](https://www.ic3.gov/PSA/RSS) supply public intelligence. Historical items may remain after a source drops them.
- [Celery Beat](https://docs.celeryq.dev/en/stable/userguide/periodic-tasks.html), [Next.js installation](https://nextjs.org/docs/app/getting-started/installation), [pgvector Python](https://github.com/pgvector/pgvector-python) and [function calling](https://platform.openai.com/docs/guides/function-calling).
