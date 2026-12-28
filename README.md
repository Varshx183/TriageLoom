# <img src="frontend/public/loom.svg" alt="" width="36" align="left"> TriageLoom

**Security operations and threat intelligence with local AI**

TriageLoom connects Wazuh alerts, endpoint behavior and vulnerability intelligence in one investigation workspace. Follow a lead from an ATT&CK technique to the underlying alerts, compare it with earlier cases and review Qwen’s recommendations.

[Quick start](#quick-start) · [Architecture](docs/architecture.md) · [AI Analyst](docs/ai-analyst.md) · [Live Wazuh](docs/wazuh.md) · [Testing](docs/development.md) · [Security](docs/security.md)

![Synthetic lab overview with alert volume, severity and daily vulnerability intelligence](docs/images/overview.png)

## Quick start

Install Python 3 and Docker with Linux containers and Compose v2. Start Docker and run the launcher from the project root.

| Platform | Command |
| --- | --- |
| Windows PowerShell | `py demo.py` |
| Linux or macOS | `python3 demo.py` |

1. The launcher generates private keys in `.env`, builds the services, migrates PostgreSQL and seeds a demo workspace. The first run needs internet access.
2. Open [TriageLoom](http://127.0.0.1:3000). Copy the value of `VIEW_KEY` from your local `.env` into the sign-in field. Use `ANALYST_KEY` for case work or `ADMIN_KEY` for simulated approvals.
3. Ask **AI Analyst** “Which assets have CVE-2099-1001?” Open a cited asset and compare its findings with the **Remediation Queue**. The 2099 CVEs are synthetic fixtures.

Stop with `docker compose down`. Run the launcher again to restart. Keep the generated `.env` paired with its database volume. [Configuration reference](.env.example) lists optional settings.

## What runs in each mode

| Mode | What to explore | Setup |
| --- | --- | --- |
| Default demo | Synthetic incidents, public feeds, phishing analysis, cited search and approval simulation | [Walkthrough](docs/runbook.md) |
| Local Qwen | Evidence-based hypotheses and verification steps using Ollama and an NVIDIA GPU | [Model setup](docs/ollama.md) |
| Live Wazuh | Read-only alert ingestion, ATT&CK mapping, case grouping and Windows notifications | [Lab connection](docs/wazuh.md) |
| Wazuh with Qwen | Automatic reviews, endpoint behavior, correlated sequences and AI review health | [Analyst guide](docs/ai-analyst.md) |

The demo works without a model or a SIEM. Public feeds refresh while the stack runs. The default analyst retrieves records locally. The optional Qwen profile adds generation without a hosted model account.

## How an investigation works

```mermaid
flowchart LR
    A[Wazuh alerts] --> B[Read-only reader]
    B --> C[(PostgreSQL)]
    D[Public feeds] --> E[Celery workers]
    E <--> C
    E --> F[Endpoint baselines and correlation]
    F --> C
    E -. Optional review .-> G[Local Qwen]
    C <--> H[FastAPI]
    H <--> I[Next.js dashboard]
    H -. Analyst questions .-> G
```

The reader groups qualifying alerts into cases. A background worker scores unusual activity per endpoint and distinguishes shared process references from timing-only links. Qwen can prioritize a candidate sequence and suggest a check. Analysts can inspect each source event before making a decision.

**Scope**

This is a defensive lab. Anomaly scores are review signals. Remediation simulations update local records only. Keep the dashboard and API on loopback. Review the [trust boundaries](docs/security.md) before connecting sensitive systems.

## Project map

| Path | Responsibility |
| --- | --- |
| [demo.py](demo.py) and [compose.yaml](compose.yaml) | Bootstrap, profiles, service wiring and persistent volumes |
| [backend/](backend/) | FastAPI, Wazuh ingestion, AI analysis, scheduled jobs, migrations and tests |
| [frontend/](frontend/) | Next.js dashboard, analyst chat and browser tests |
| [docs/](docs/README.md) | Architecture, setup guides, operating procedures and evaluation |
| [infra/](infra/) | PostgreSQL initialization and optional AWS lab template |
| [windows/](windows/) | Optional per-user desktop notification listener |
| [.github/workflows/](.github/workflows/) | Automated verification and tagged source archives |

Start with the [architecture and source map](docs/architecture.md) to trace a request. See the [development guide](docs/development.md) for local tests and the [evaluation notes](docs/evaluation.md) for limitations.

## Sole project contributor

**[Varshith Reddy](https://github.com/Varshx183)** · [Contributor record](CONTRIBUTORS.md)

TriageLoom integrates third-party software and public intelligence sources. See [sources and implementation references](docs/architecture.md#sources-and-implementation-references) for attribution.
