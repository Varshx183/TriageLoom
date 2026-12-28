# Daily intelligence operations

## What changes automatically

The worker checks for missed work at startup and Beat checks every 15 minutes. KEV, NVD, EPSS, CISA advisories, IC3 and MITRE ATT&CK refresh on staggered six-hour schedules. A refresh records health and triggers analysis, including after a failed ingestion. A current review is regenerated roughly hourly, on UTC day rollover and at 07:00 UTC. Reports and reviews are upserts by UTC date. They are mutable throughout the day. Export a copy to preserve a specific decision.

In Compose, PostgreSQL and the Redis append-only queue have separate persistent volumes. Services restart unless explicitly stopped. This is single-host scheduling. A sleeping computer or stopped Docker engine cannot run jobs. On restart the worker queues stale feeds, observes a 30-minute replay cooldown and regenerates missing reviews. A successful sync has a 15-minute cache. Feed jobs share a Redis lock. The report lock is independent. A lock left by a terminated worker expires after roughly ten minutes. The 11-minute shutdown grace period allows running tasks to finish.

## Reading the review

- **Published** counts public CVEs whose NVD publication timestamp is within the rolling 24 hours ending at generation.
- **Other updates** counts modified NVD records outside that publication group. Missing publication timestamps are eligible only as updates. Rejected records and synthetic CVE-2099 IDs are excluded.
- **KEV additions** use the current UTC date because the catalog gives a day. A CVE can appear in both KEV and NVD. The vector breakdown deduplicates IDs. This count can change at midnight even while the 24-hour window remains nearly unchanged.
- **Matched CVEs** counts distinct IDs appearing in imported asset findings. Affected versions and compromise still require human verification. Assets with only demo findings may have no public matches.
- **Attack vectors** come from available CVSS metrics, preferring v4, v3.1, v3.0 and then v2 access vector. An absent vector remains unknown. These metadata describe vulnerability conditions, not observed incidents.
- **Priority CVEs** shows eight candidates, ordered by exact inventory match, known exploitation, CVSS, recent EPSS and ID. This separate review order leaves remediation scores and approvals untouched.

The dashboard polls the review once a minute while Overview or Threat Intelligence is open. The report export includes the review at generation. AI Analyst reads the same snapshot, resolves the top source records and abstains if the snapshot is missing or over eight hours old. Feed warnings mean partial evidence. A zero during an outage does not establish an absence of threats.

## Local AI and security boundaries

1. TF-IDF fits unigram and bigram features on loaded ATT&CK technique names and descriptions. It compares the first 100 priority descriptions. Each may contribute its closest match with cosine similarity of at least 0.22 and two overlapping individual terms. Review up to five suggestions and their shared terms. Confirm the proposed technique against independent telemetry. Lexical matches are especially susceptible to boilerplate and language differences.
2. Isolation Forest uses 80 trees and a fixed random seed over pairs of CVSS and EPSS. Only scores dated within the previous 72 hours qualify. It requires at least 30 complete records and ten distinct pairs. It returns up to five low-density examples below both the fifth percentile and a score-samples threshold of −0.55. An outlier can have low absolute risk. This is unsupervised triage, without a labeled detection benchmark.
3. Daily processing never calls a remote model. Raw source text is treated as untrusted input to local feature extraction. The existing optional remote ranker remains separate. The new workflow cannot execute commands, submit links, approve actions, block accounts or send external notifications. Role keys are required for the briefing endpoint. Only administrators can manually trigger feeds.
4. The public catalog, local text matches and model results should be verified before a response. Do not treat a score, similarity or title as a confirmed incident.

## Coverage and recovery

The initial NVD request covers 48 hours of modifications. Subsequent queries overlap the prior committed checkpoint by five minutes. They advance at most three days per job, up to 30 pages of 500 records each. A failed page rolls back the batch. A long outage can need multiple refreshes. If a window exceeds the cap, the checkpoint stays put and operator intervention is required. The first import is not the complete historical catalog.

EPSS rotates through up to 3,500 public records per job in batches of 70, taking unchecked or oldest attempts first. An empty response across all batches is an error. Health reflects job success, not full probability coverage. The brief excludes old scores, while the existing remediation queue uses stored last-known values. Inspect score dates. A large catalog can outgrow this sampling budget.

1. Open Source & Agent Health and check attempt timestamps and counts. Check Agent runs for Daily threat review.
2. Inspect service status with `docker compose ps` and recent application errors with `docker compose logs --tail 60 worker beat`. Do not share secrets or expanded Docker configuration.
3. After resolving a failed feed, request a refresh from its detail panel. Wait for the job to complete before checking the review. Respect provider restrictions and rate limits.
4. Run `python -m pytest -q` from backend in the project environment. From frontend, `npx playwright test briefing.spec.ts` exercises the viewer flow without approving a task. The full suite also changes synthetic cases and approvals.

## Deployment scope

The supplied stack is a local enterprise workflow prototype. Shared role keys, mutable history, a single database, a single broker and client-IP throttling remain. Before organizational use require individual SSO/MFA, tenant and data isolation, TLS, managed secrets, protected audit retention, monitored backups with restore drills, availability targets, data governance and model validation on representative cases. No public service, real fleet integration or paid model was enabled.
