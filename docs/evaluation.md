# Local evidence and limitations

## Verification

- Python 3.13, Windows. 22 pytest cases passed in 9.10 s in the recorded run. The Starlette TestClient emitted one deprecation warning for httpx support. Re-run from backend with python -m pytest -q.
- Docker Desktop ran the Alembic initialization and PostgreSQL with pgvector, Redis, FastAPI, Celery worker, Beat and production Next.js. The first build attempted during setup had no pages. The completed production build passed.
- Chromium Playwright ran the twelve views, mobile width assertion at 390 pixels, range change, CVE filtering, exact-ID question, phishing triage, assignment, all four case transitions, explicit approval, simulated action and JSON download parsing. An initial assertion missed the owner text nested alongside its label. The corrected test passed against the production stack. Browser testing creates persistent synthetic cases and queue history. Replayed UI tests explain differences from a fresh seed.
- The local npm production dependency audit reported zero known vulnerabilities at the time of the check. This does not cover Python, OS packages, development tools or future disclosures. GitHub-hosted Actions and AWS have not been run.

## AI evaluation

The offline fixture in backend/tests/test_eval.py routed five of five example questions to the expected roles, returned records of the expected type, and reconstructed each claim from an existing record with at least one citation. All three negative prompts in that test abstained. Separate checks cover exact-ID prefix collisions, output validation, invalid provider settings and a canary in untrusted text. Four simulated provider responses attempted an unauthorized function, negative index, out-of-range index or extra prose. All four fell back without changing proposed tasks.

These tests verify application behavior. They do not establish general retrieval precision, factual correctness beyond stored fields, semantic entailment of publisher prose or real remote model quality. No live model API was called. The offline adapter uses templates and lexical ranking. Remote models only rank candidates. Confidence is marked recorded and uncertainty is explicit. Risk is computed by the policy, never inferred from a model.

## ML benchmark

The original synthetic corpus is included in backend/phishing.py. Thirty training items and sixteen held-out items are balanced by class and separated by batch. URL-bearing rows use disjoint generated training and holdout hostnames. The classifier has eight binary language, header and URL features. It does not learn domain identity. The positive threshold is 0.5. Run python phishing.py to reproduce.

|Metric|Measured|
|---|---:|
|Precision|85.71%|
|Recall|75.00%|
|F1|80.00%|
|False-positive rate|12.50%|
|True negatives / false positives|7 / 1|
|False negatives / true positives|2 / 6|

The tiny authored phrases share language patterns and feature combinations. Host separation cannot remove that bias. Class balance, simple text matching and reserved domains do not represent a mail stream. Probabilities are uncalibrated. Review each submission manually. Never auto-quarantine based on this score.

## Public feed checks

The Compose database received 1,863 CISA KEV entries, five FBI IC3 items and 30 CISA advisory items through Celery. A separate Windows HTTP request to CISA advisories returned 403. No restriction was bypassed. Availability varies by client and network. The original scheduler ran EPSS before any public IDs were present and recorded zero records. The updated adapter reports missing prerequisites as an error. Refresh after loading KEV or NVD.

A separate in-memory adapter exercise read 3,961 modified NVD records. These checks use moving public snapshots. They do not assert full historical coverage. Source timestamps, counts and current availability can change. Synthetic 2099 IDs are excluded from EPSS.
The same isolated adapter exercise returned 2,852 EPSS scores for the NVD set and 706 active ATT&CK techniques. Missing EPSS values remain unknown. These records were measured in a temporary SQLite session and do not appear in the persistent dashboard unless refreshed there.

## Automated intelligence upgrade

Local verification passed 31 backend tests. New coverage includes rolling windows, CVSS vector normalization, timestamp and ID matching, checkpoint rollback, EPSS outage recovery, malformed scores, startup reconciliation, stale-answer abstention, deterministic anomalies and technique similarity. The existing httpx TestClient deprecation warning remains.

Both Chromium workflows passed against the production Compose stack. The viewer test opens the daily review, checks a CVE when available, switches model tabs, verifies mobile width and asks AI Analyst for cited daily evidence. The admin test creates synthetic case activity and a local simulation. The original worker failed to resolve a deferred import. Setting the application module path fixed it and the worker subsequently wrote a review and daily report to PostgreSQL.

The persistent database ingested 3,995 records in its initial NVD modification window and 3,157 EPSS scores from the first rotating batch. The first successful rolling review covered 2,180 unique public CVEs. It contained 1,384 newly published CVEs, 796 other modifications, no exact matches to the synthetic assets and no qualifying ATT&CK suggestions. Isolation Forest evaluated 463 complete pairs and surfaced five examples. These counts are observations from one run. No accuracy claim is made for the outlier or similarity model. See [daily operations](daily-intelligence.md) for refresh limits and missed-job recovery.

## Live local LLM verification

The GPU profile ran Ollama 0.13.5 with Qwen3 4B (359d7dd4bcda). Ollama reported 100% GPU placement and 3.5 GB loaded. The production worker saved a daily review, three priority CVE assessments, two task assessments and an incident review. The daily export included the model review. An early single-CVE prompt expanded to another finding on the same asset. The context builder now scopes linked findings to the chosen CVE. A rejected generated text response was withheld. Revised prompt instructions retained the output guard and the three priority reviews subsequently succeeded.

The local run passed 41 backend tests and three Chromium workflows. The offline tests mock inference failures, invalid references, unwanted commands, missing evidence, cache behavior and restricted context. The live viewer test checked the response, its evidence scope and record analysis. These checks demonstrate integration only. They do not measure factual accuracy, operational safety, real incident detection or model robustness against adversarial inputs.
