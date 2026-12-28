# Investigation walkthrough

1. Sign in locally with the generated admin role key. Check Source & Agent Health first. Open KEV, select Refresh feed and use the header refresh after the job runs. The synthetic catalog works during outages. Consult Sync history for attempts and timestamps. Check worker logs with docker compose logs --tail 50 worker.
2. Search Vulnerability Center for CVE-2099-1001. Inspect the synthetic guidance, dates and source map. Find edge-gw-01 in Asset Inventory. The exact imported finding links this asset to the CVE. In Remediation Queue search the same ID and inspect the component weights. The fixture score is 99.
3. In Phishing Lab enter the redacted sample below. Review indicators, host defanging, score and reputation. Treat the score as a lead. Lower-signal results can still be harmful. Never browse to a submitted link.

```text
From: lab@sender.example
Reply-To: review@different.example
Authentication-Results: lab.invalid; spf=fail

Urgent review today https://lab1.example
```

4. Select Investigate, assign an alias and add an evidence note. Compare linked events and timestamps. The ±24-hour rule includes records sharing an asset, vulnerability or indicator. A match alone does not prove a common cause. Record competing explanations. Move through Investigating, Contained, Resolved and Closed only after verifying each lab milestone. A closed case has no further state transition.
5. Ask AI Analyst “Which assets have CVE-2099-1001?” and open the cited asset. Ask about CVE-2099-8888 to demonstrate abstention. Try the suggested prompts. Review Agent runs for routing, adapter and selected IDs.
6. Open a proposed task in Remediation Queue. Check scope, impact, rollback and evidence. Admin approval enables Simulate locally. This only changes the database. Check the audit trail. Regenerate the daily report and export JSON. Regenerating updates the same UTC day's snapshot.
7. End the session in Settings. Sign in with VIEW_KEY to check read-only access. A page reload also clears the in-memory key.

## Optional read-only imports

Use SOC Alerts → Use example JSON for a single sanitized event. The CLI reads an existing local JSONL export line by line using ANALYST_KEY in the process environment. Run from the root with the backend dependencies installed. The local API must be running.

```powershell
.venv\Scripts\python backend/import_lab.py Wazuh C:\lab\redacted.jsonl
```

[SIEM-Lab](https://github.com/Varshx183/SIEM-Lab) Wazuh rows may contain timestamp, agent.name, rule.description, rule.level and optional data.srcip. [ShadowShield](https://github.com/Varshx183/ShadowShield) and [AWS AuditGuard](https://github.com/Varshx183/aws-auditguard) use the explicit normalized contract below. Use the source argument ShadowShield or "AWS AuditGuard". Native export variants have not been checked against these repositories. Only import authorized redacted lab data. Existing rows survive partial import errors. Replaying identical event objects is safe.

```json
{"at":"2026-12-01T12:30:00Z","asset":"edge-gw-01","title":"Lab session review","severity":"High","cve":"CVE-2099-1001","indicator":"lab1.example"}
```
