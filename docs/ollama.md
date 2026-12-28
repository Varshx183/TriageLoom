# Local LLM investigations

TriageLoom runs [Qwen3 4B](https://ollama.com/library/qwen3:4b) with [Ollama in Docker](https://docs.ollama.com/docker). No provider account, hosted inference or API key is required. Local computation consumes electricity, GPU memory, disk space and bandwidth during installation. This profile uses NVIDIA GPU passthrough and Docker Compose with GPU support. The initial model download is approximately 2.5 GB plus the Ollama image.

## Start and stop

On a fresh Windows checkout with Docker Desktop running and Python 3.13 installed, use the following command in the project folder.

```powershell
py -3.13 demo.py --llm
```

The bootstrap service downloads the model from the Ollama registry and stores it in the models volume. The launcher preserves existing role keys and writes COMPOSE_PROFILES=llm and MODEL_PROVIDER=ollama to .env. If either already has a different setting, the launcher stops and identifies the conflict. The normal restart command is `py -3.13 demo.py`. After initial installation no model download is needed unless the volume is removed. Do not use down -v to stop the stack.

Check `docker compose ps` and `docker compose exec -T ollama ollama list`. During a review, `docker compose exec -T ollama ollama ps` shows GPU allocation. Model weights are released after about five idle minutes. Initial loading can take tens of seconds. If Docker is rebuilt on a different host, rerun the bootstrap command to populate the new volume.

To switch back, run `docker compose down` while the llm profile is enabled. Remove the COMPOSE_PROFILES line and set MODEL_PROVIDER=offline in .env, then run the normal launcher. Stored reviews remain in PostgreSQL, including previously exported reports. The ordinary seed-only installation and offline CI do not require a GPU.

## Use the model

When the local Ollama profile is configured, the launcher requests a model warm-up after the web and API services start. Wait for the Qwen readiness message before the first review. A cold GPU can take longer to initialize than the normal investigation timeout. If warm-up fails, the dashboard remains available. Inspect the Ollama logs and retry after the model has loaded.

- **AI Analyst** routes questions to read-only retrieval. Try “How should we remediate CVE-2099-1001?” for a synthetic example. The selected role and evidence drive generation. This is a bounded workflow. The model never receives the arbitrary user question or full conversation.
- **Threat Intelligence** shows the saved daily model review. Each generated briefing schedules a review, followed by three priority CVEs, two proposed tasks and the latest open case if it lacks a current assessment. Identical requests reuse stored results.
- **SOC Alerts or Phishing Lab** opens a case through Investigate. A worker generates the case review asynchronously. Reopen the record after a few seconds to see it. If the model was unavailable, select Analyze with Qwen3 to request a fresh assessment.
- **Record details** supports on-demand review of CVEs, advisories, assets, alerts, phishing evidence, cases, briefs and tasks. Linked IDs open the underlying records. A generated review cannot approve tasks or change a case.
- **Reports** includes the latest saved daily assessment and case reviews at generation time. **Source & Agent Health → Agent runs** lists generation outcomes, evidence and token counts. A cache hit can reuse a previous run.

## Data and safety

The serving container uses only the internal inference network. No model port is published. The download container is separate. API and worker code use a fixed internal destination with redirects and environment proxies disabled. The model has no tools, shell, database credentials, outbound actions or host mounts.

At most six evidence rows are supplied. These include selected CVE or advisory descriptions, vendor guidance, numerical signals, CVE IDs, event categories, timestamps, status, source coverage and derived phishing indicators. Raw email bodies, analyst notes, asset names, case owners, original URLs and credentials are excluded by design. Redaction is best-effort. Sanitize all imports before use.

[Ollama structured output](https://docs.ollama.com/capabilities/structured-outputs) and strict Pydantic validation enforce an advisory schema. References must resolve to supplied indexes. CVE identifiers in model text must occur in referenced rows. Output screening rejects selected command, link and markup patterns. Validation cannot establish semantic correctness or eliminate indirect prompt injection. Treat every hypothesis and proposed step as unverified. Review the original advisory, installed version, affected scope, rollback plan and authorization before any external action.

Generation is capped at 520 output tokens with a 4,096-token context, 3-second connect timeout and 65-second HTTP read timeout. A failed request preserves recorded evidence. Automatic jobs retry twice after 90 seconds. Positive results are cached in PostgreSQL by model, prompt, evidence and focus. Cache and trace retention are currently unbounded. A changed primary record timestamp hides its previous attached review. Linked evidence may change before a new review is generated.

## Verification

Run backend pytest for mocked failure, privacy, cache and validation tests. With the GPU profile active, run `npx playwright test llm.spec.ts` from frontend for live browser verification. The test uses the viewer key and a synthetic CVE. No paid API calls are made.
