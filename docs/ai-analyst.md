# AI Analyst

Open **AI Analyst** and choose **Auto route** or **SOC Investigator** for live Wazuh case review. Try “Review Linux alerts”, then “Has this happened before?” and “Show the timeline”. Try “Investigate LSASS access” in a new chat. You can also paste a full TriageLoom case ID, event ID, Wazuh rule number, agent such as wazuh-002, or an ATT&CK sub-technique.

## What the analyst checks

- A broad search selects the most recently updated matching case. Expand other matches to switch cases. The endpoint panel shows up to three additional cases from the same UTC day. Timing alone does not establish a relationship.
- The timeline uses the Wazuh receipt timestamp, displayed in the browser's local time. Delayed alerts can describe older activity. All linked live events count toward the total. Above 100 events, the timeline shows the first and last 50.
- The analyst looks up earlier closed cases with the same agent, rule and technique set and a recorded verified service false-positive resolution with a reason. It shows up to three examples. Exercises are excluded. This is retrieval at question time. Model weights and detection rules stay unchanged.
- Qwen receives a structured review intent, the case, aggregate counts, up to four event samples and at most one historical match. The browser displays recorded decisions separately from the model's advisory review. Guided ATT&CK reviews use validated options and cite the case. Open the timeline to inspect individual records. An unavailable model leaves the recorded evidence accessible.
- The chat cannot close cases or execute remediation. The existing case workflow remains separate.

## Memory and data handling

The current tab retains up to eight chats with twelve turns each on localhost or HTTPS with session storage enabled. Chat history contains questions and evidence snapshots. Avoid entering secrets. Clear history removes these chats. Signing out clears the tab's analyst history. Each supported follow-up sends the last focused record ID and the new question to the API, which retrieves the current record. Earlier messages are snapshots. This is focused record memory, not unrestricted recall of the transcript.

## Verification

Run the Python tests from backend with the project environment using `python -m pytest -q`. The optional Playwright test in frontend/tests/copilot.spec.ts requires this lab's retained Linux and LSASS cases and the local Ollama profile. In PowerShell from frontend, set `$env:TRIAGELOOM_LIVE_REVIEW='1'` and run `npm test -- tests/copilot.spec.ts`. It uses the view key from the project environment and a separate browser context.

## Monitoring quality

Open **Source & Agent Health** or ask **AI health** in chat. Both use the authenticated /assurance endpoint. The health page refreshes every minute. Chat answers and downloaded JSON files are point-in-time snapshots. Exports contain endpoint and record identifiers. Treat them as internal data.

- A reader heartbeat within 45 seconds indicates the reader is reporting. Endpoint timestamps show the latest retained alert per observed agent, excluding manager 000. A one-hour quiet flag does not establish agent downtime. Agents that never reported cannot be discovered from this history.
- Up to 200 recently updated live cases are checked against linked alerts, including the total, retained reference IDs, source, rule and agent. A current cited review must match the case version and validation profile and cite only the case or its linked alerts. This check cannot detect alerts that never arrived.
- A live case with incomplete or inconsistent evidence blocks AI advice on that case and its linked tasks and alerts. Failed logins can span multiple rule IDs in the same authentication group on one agent. Check the original records and reader status before requesting a new assessment. Validated live case reviews persist across refreshes. No incidents are automatically closed.
- Qwen metrics cover recorded, uncached runs across all workflows over the preceding 24 hours. A recovered run passed validation after an automatic rewrite. The response-time percentile uses only runs with timing data since instrumentation was installed. Review failures can include earlier attempts on cases that later succeeded. These counts measure operational reliability, not factual accuracy.

## Behavioral detection and correlation

Open **Investigations → Endpoint behavior** with Live Wazuh selected. Ask AI Analyst “Show attack chains” or “Behavioral anomalies” for a snapshot across endpoints. Expand a sequence to inspect rule links and receipt times. Clear **Include closed cases** to hide known exercises and closed reviews. The dashboard polls every 30 seconds. A scan older than five minutes is marked stale. Chat results remain snapshots.

- The worker runs on startup and the scheduler requests a scan every two minutes while the live stack is running. The latest 5,000 normalized Wazuh endpoint alerts over 30 days are eligible. Manager 000, imports and replays are excluded. Times are manager receipt times. Verify original times for resumed VMs or delayed logs.
- A separate scikit-learn Isolation Forest per agent uses rule level, elapsed time, recent alert volume, relative frequency of the rule and normalized behavior, and technique count. Counts use up to 128 preceding alerts. The first 32 build a baseline. Each subsequent block of up to 64 alerts is scored against up to 512 earlier alerts using 64 trees and a fixed seed. A score at or above 0.60 is a review signal, not a threat probability. This starting threshold has not been calibrated against labeled incidents. Short histories, maintenance and lab exercises affect the baseline.
- Correlation first checks explicit process links with matching normalized references, new ATT&CK tactics and a gap of at most 30 seconds. Secondary candidates join distinct rules with new tactics within ten minutes on one endpoint. Each temporal stage requires level 9 or above or an outlier score. Sequences have two to four stages. The two methods keep different case dispositions separate. A shared reference does not establish causality. Time-only links are weaker.
- The worker excludes incomplete case groups from correlation, including groups cut by the scan window. The anomaly view can still show these observations. The display is limited to 100 outliers and 10 candidate chains, prioritized before the local filters. Qwen compares those candidates, chooses one for review, and selects a hypothesis and verification check from constrained options. TriageLoom resolves citations locally and rejects invalid choices. Unavailable inference leaves the recorded candidates available. Reviews of unchanged sequences are reused. The worker retries failed inference for up to three attempts on an unchanged snapshot.
- The authenticated /behavior endpoint serves the last snapshot. No new response actions, notifications, case openings or closures are triggered by the behavior score. Existing Wazuh rules and incident automation still apply.
