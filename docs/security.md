# Local lab threat model

Assets include role credentials, source integrity, analyst notes, hostnames, message indicators and decisions. Trust boundaries separate the browser, loopback API, Compose network, public feeds and optional inference provider. Never load production logs or actual credentials.

|STRIDE|Threat|Controls and residual risk|
|---|---|---|
|Spoofing|Stolen role key|Random bearer values, constant-time comparison, memory-only browser session and loopback binding. Shared keys identify a role only. Rotate by changing role keys and recreating API.|
|Tampering|Modified feed, replay, approval bypass|Fixed HTTPS destinations, no redirects, constrained inputs, unique IDs, state checks and transaction rollback. A compromised publisher can still mislead an analyst.|
|Repudiation|Approval dispute|Application audit entries include UTC, target and role. The database role has update rights. Logs are neither immutable nor attributable to an individual.|
|Information disclosure|Secrets in prompts, submitted messages or exports|No raw message persistence, no URL fetch, derived hosts only, restricted origins, no key logging in UI, input validation errors omit inputs. Source records, notes and reports can contain sensitive text. Redact before import.|
|Denial of service|Oversized bodies or feeds, queue flooding|64 KiB declared POST length, field limits, per-client Redis buckets, 12 questions and 240 other requests per minute, capped response bytes, HTTP timeouts, page limit and task deadline. Full-table scans and a shared Docker client IP limit scale.|
|Elevation|Injected model command or viewer write|Server checks roles and ordered transitions. SQLAlchemy binds values, React renders plain text, commands require explicit actions. App DB role lacks schema, delete and extension privileges. Redis is private to Compose but unauthenticated.|

## AI and abuse review

The local Ollama profile uses a separate [inference boundary](ollama.md). It receives selected evidence including sanitized source prose on a private network, generates untrusted advisory text, and has no application tools. A model may still propose an inappropriate step, misinterpret evidence or reproduce hostile text. The UI renders text only. Staff must independently validate all recommendations. All authenticated roles can view current advice on a record. The list and detail endpoints exclude internal caches, raw assessment rows, reader checkpoints and review queue entries. Historical reports and chat transcripts capture advice as it appeared when generated.

### Optional remote evidence ranking

The five roles select read-only query scopes. The orchestrator makes at most one provider request on a cache miss. It sends a fixed role name and at most 12 pseudonymous numeric summaries. Free-text questions, URLs, headers, document prose, API keys and notes are excluded from message content. The provider receives its own authentication header. Authorized users of the same role share a local LRU cache of 128 ranking requests. Eight-second HTTP timeouts and 100 completion tokens limit calls. The model may call only select_evidence. Invalid indexes, invalid schema, unsupported tool names and network errors trigger local fallback. The renderer regenerates claims from the selected database records, compares them with the stored evidence and returns source references. This establishes record provenance, not the truth of a publisher's claims.

Prompt filters can be bypassed. The harder boundary is the absence of model-controlled queries, URLs, writes, shells, tools with side effects or model-generated prose. A malicious advisory can still persuade a human. Treat quoted titles as untrusted. Never paste shell commands or follow links from a record. Exact matches and hashed lexical search can miss relevant evidence or retrieve unrelated records. Abstention does not cover every unsupported natural-language question.

## Review before sharing

- Keep .env, local exports, test artifacts, volumes and Docker diagnostics private. Docker administrators can read container environment variables. Do not print expanded Compose configuration into logs.
- The web CSP permits inline scripts and evaluation for framework compatibility. The service uses local HTTP. Before any shared deployment add TLS, individual identity, MFA, audit export, tenant isolation, restricted egress, authenticated Redis, stronger CSP, retention controls, secret storage and backups.
- Review dependencies, container images and CI actions before promotion. This is a local demonstration. No penetration test, external audit or production certification has been performed.
- All approvals only update the local task and audit history. The application cannot enforce containment on another system.
