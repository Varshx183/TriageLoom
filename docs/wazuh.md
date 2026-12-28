# Wazuh investigations

## Start this lab

1. Run Docker Desktop and the existing Wazuh manager. Its Docker volume must contain `alerts/alerts.json`. TriageLoom needs no Wazuh dashboard password.
2. Run the [launcher](../README.md#quick-start) once to generate a private `.env`. For optional Qwen inference, run `py demo.py --llm` before enabling Wazuh. Set `WAZUH_LIVE=1` and use a single `COMPOSE_PROFILES=wazuh` line, or `COMPOSE_PROFILES=llm,wazuh` for both. The default volume is `docker_wazuh_logs` and the reader group is 999. Override with `WAZUH_LOG_VOLUME` and `WAZUH_LOG_GID` if needed. Run `py demo.py` again.
3. Start the monitored endpoint in VirtualBox when memory permits. Check its status in Wazuh. A healthy reader can still have disconnected agents.
4. Open [TriageLoom](http://127.0.0.1:3000). Use `VIEW_KEY` from the local file for read-only access. In **SOC Alerts**, select **Live Wazuh**, open an escalated alert and choose **Open linked investigation**. **Investigations** shows grouped cases, the trigger, alert count, evidence and AI review status. Use **All including demo** to find earlier training records.

## What triggers a case

- A public source or destination IP matching an active DROP network. A match raises the event to at least High and is a reason to investigate.

- A Wazuh level of 10 or higher.
- Level 6 or higher for credential access, privilege escalation, persistence, malware, ransomware or defense evasion.
- Five authentication failure alerts on one agent within five minutes. This counts alert records, regardless of username or source address.

Open and investigating cases group matching alerts by agent and rule within 30 minutes of the last alert. Authentication failures share one group. Cases link to the latest 50 events. Individual events remain in the database. Review the original event in Wazuh before acting. A service accessing an account file can be routine. Verify the executable, parent process, schedule and expected baseline.

Qwen receives selected metadata including agent number, rule level, allowed categories, technique IDs and selected process and file labels. The reader excludes raw logs, hostnames, account names and IP addresses. The model offers advice. The review task requires human evaluation and does not change endpoints.

## Mapping and network intelligence

On Overview, SOC Alerts and Investigations, select **Live Wazuh**. The ATT&CK panel counts unique technique IDs per event in the latest 5,000 alerts for the selected period. It shows the top 30 IDs. Select a row to open the latest associated investigation or event. The linked technique in the detail view opens MITRE. Wazuh supplies the identifiers. The [MITRE Enterprise STIX catalog](https://github.com/mitre-attack/attack-stix-data) supplies names and tactics. Missing tags remain unmapped. These counts measure observed tags, not detection coverage or confirmed compromise.

The worker downloads the [Spamhaus DROP lists](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) for IPv4 and IPv6 using HTTPS without a key. See [DROP terms](https://www.spamhaus.org/drop/terms/). Recovery runs on worker startup and every 15 minutes. It requests new lists after six hours or retries failed downloads after an hour. A failed refresh keeps the previous pair until the older publication is seven days old. An expired list cannot trigger a new investigation.

The reader checks public addresses in Wazuh data.srcip, data.dstip and data.destip locally at ingestion. Only the result, lookup time and matched direction and SBL reference are retained for new alerts. No IP is sent for reputation lookup. The timestamp under the range count is the last successful sync. The lists cover selected networks only. A non-match does not establish safety. Missing IPs, unavailable feeds and older unchecked alerts are counted separately from matches. Feed changes do not reclassify historical events.

## Notifications

The bell in the workspace header shows the latest 50 live case updates, including new investigations, severity increases and the first network match on an existing case. Simultaneous changes produce one update. Select an entry to open the case. Read state is local to the browser profile. The server records updates even when the dashboard is closed.

### Native Windows alerts

Run the following commands from the repository in PowerShell. The installer starts a limited, per-user scheduled task named **TriageLoom Desktop Notifications** and registers **TriageLoom** as a Windows notification sender. It restarts at sign-in. Keep the project directory and private `.env` in place.

```powershell
powershell.exe -NoProfile -File .\windows\Install-Notifications.ps1
Get-ScheduledTask -TaskName 'TriageLoom Desktop Notifications'
Get-Content "$env:LOCALAPPDATA\TriageLoom\listener-status.json"
```

The listener reads the local API every five seconds using VIEW_KEY. No browser is required. It skips existing notices on first connection, stores a local cursor and groups bursts into one toast. On reconnect it checks up to the newest 200 notices. The status file records changes and the last toast submitted. The inbox remains the source of record. Windows notification preferences and Do Not Disturb can suppress banners. Check **Win + N** for recent notifications. The desktop must be signed in, with the computer awake and the API running for immediate delivery.

To send a test notification or check this application's Windows notification history, run

```powershell
powershell.exe -NoProfile -File .\windows\Notify.ps1 -Test
powershell.exe -NoProfile -File .\windows\Notify.ps1 -History
```

To stop the listener and remove the sign-in task and app registration, run

```powershell
powershell.exe -NoProfile -File .\windows\Install-Notifications.ps1 -Remove
```

This leaves the local cursor and status files under `%LOCALAPPDATA%\TriageLoom` so reinstalls can resume. The browser's optional **Enable desktop alerts** setting is independent. Leave it off when using the native listener to avoid duplicate banners.

## ATT&CK validation and false positives

For a tagged Wazuh case or event, TriageLoom resolves the source tags against the local enterprise catalog. Qwen selects an evidence-linked hypothesis and verification steps from constrained choices. The application validates those choices and supplies the technique names from the catalog. Missing names are displayed as unavailable. The mapping identifies what the rule targets. It does not prove the behavior occurred.

The first false-positive check covers Windows Sysmon process creation events for Task Scheduler rules 100103 and 100104. The reader checks the expected image, original filename, T1053.005 tag and exact help-only arguments locally. It keeps a count instead of storing the raw command line. The case receives **Likely false positive** only when every grouped alert qualifies and no conflicting network match exists. Missing information, additional arguments or mixed events require review. Severity, notifications and case status remain unchanged. Verify the task registration history before closing the case.

The reader also checks three Windows Sysmon patterns. These checks describe this lab's monitored configurations and do not establish trust in a binary or a user.

| Alert | Evidence required for a likely false positive |
| --- | --- |
| PowerShell execution | Expected system image, original filename and parent, plus a narrowly matched built-in help or single literal output request. Extra arguments or script expressions do not qualify. |
| File creation | A temporary policy-test filename and expected interpreter, linked by a hashed process GUID to an already observed qualifying PowerShell event on the same agent and origin within 30 seconds. Missing or late process evidence leaves the file under review. |
| Credential access | A SYSTEM inventory operation matching the Wazuh agent path, target, access profile and expected inventory modules in the Sysmon trace. Broader access, unrecognized modules and incomplete evidence require review. Check binary integrity and agent logs before closing. |

All grouped events must qualify and the case must have no DROP match. Raw command lines, usernames, stack traces and temporary paths are excluded from the stored classification and model input. These checks do not suppress notices, change severity or close investigations. The local classifier identifies a pattern and Qwen selects a constrained review. Its agreement is not independent confirmation.

The upgrade rereads the active alert file using the existing event IDs. It can annotate matching historical records that are still present. Open cases with older saved technique reviews are queued for revalidation during reconciliation.

## Verified exercise closure

The local utility `close_exercise.py` closes reviewed Windows lab cases and their proposed review tasks in one database transaction. It requires an explicit list of verified event IDs and a reason. It is not a background policy. Inspect the original logs first. Confirm each action was part of the authorized exercise, including any linked process and file records.

Provide a local JSON file with an `events` array of complete event IDs and a `reason` string describing the verification. From PowerShell, preview using `Get-Content -Raw exercise.json | docker compose exec -T api python close_exercise.py`. Append `--apply` to commit the reviewed set. The command limits eligibility to the tested rule families, checks for a current generated assessment and complete case evidence, and skips assigned cases, analyst notes, non-proposed review tasks and network matches. It records the closure rationale in the audit history and preserves the original triage. It executes no remediation.

## Health and recovery

If Qwen returns an invalid Wazuh assessment, TriageLoom requests one fresh review within the remaining inference budget. It passes only the original evidence and trusted instructions. For alerts tagged T1059.001 the second attempt uses a limited menu of hypotheses and verification steps. Qwen selects the checks and evidence references. The run trace records the automatic rewrite. Invalid results remain unavailable and follow the queue retry policy. A current review means it covers the latest case version. It does not establish malicious intent.

The reader checks the read-only alerts directory about every two seconds. The UI refreshes about every ten seconds. The banner reports reader heartbeat, rejected records and last endpoint alert. An hour of silence prompts a connectivity check. Quiet agents can be healthy.

AI work waits for eight quiet seconds, with a 90-second burst limit and at least a minute between submissions per case. The reader retries missing results up to three total submissions, ten minutes apart. A new case version hides outdated automatic advice. Check `docker compose logs --tail 30 wazuh-reader worker` and `docker compose exec ollama ollama ps` for delays.

The initial read includes the current JSON file. A persisted checkpoint handles restarts and detects rotation. Alerts rotated away during downtime can be missed. There is no automatic historical archive import or retention limit. Monitor disk use. The lab stops collecting when the Docker host is off. Continuous coverage needs an always-on host and running monitored systems.
