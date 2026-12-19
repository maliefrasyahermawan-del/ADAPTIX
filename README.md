<div align="center">
  <img src="src/adaptix/web/static/logo.png" alt="" width="88" height="81">
  <h1>ADAPTIX</h1>
  <p><strong>Web security assessments and source code audits</strong></p>
  <p>Track what was checked, see the evidence behind findings, and review what still needs attention.</p>
  <p>
    <a href="https://adaptix-agent.duckdns.org/">
      <img src="https://img.shields.io/badge/Website-ADAPTIX-eeeeee?style=for-the-badge&amp;labelColor=555555" alt="Visit the ADAPTIX website">
    </a>
    <a href="#overview">
      <img src="https://img.shields.io/badge/Source_Audit-Static-475569?style=for-the-badge" alt="Static source code audit">
    </a>
    <a href="#run-artifacts">
      <img src="https://img.shields.io/badge/Reports-Markdown_%2B_JSON-475569?style=for-the-badge" alt="Reports in Markdown and JSON">
    </a>
  </p>
  <p>
    <a href="https://www.python.org/">
      <img src="https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&amp;logo=python&amp;logoColor=white" alt="Python 3.11 or newer">
    </a>
    <a href="https://pypi.org/project/Flask/">
      <img src="https://img.shields.io/badge/Flask-3.x-22577A?style=for-the-badge&amp;logo=flask&amp;logoColor=white" alt="Flask 3.x">
    </a>
    <a href="https://pypi.org/project/langgraph/">
      <img src="https://img.shields.io/badge/LangGraph-1.x-285B61?style=for-the-badge&amp;logo=langgraph&amp;logoColor=white" alt="LangGraph 1.x">
    </a>
  </p>
  <p>
    <a href="#quick-start">Quick Start</a> ·
    <a href="#configuration">Configuration</a> ·
    <a href="#run-adaptix">Run ADAPTIX</a> ·
    <a href="#overview">Overview</a> ·
    <a href="#review-a-run">Review a run</a> ·
    <a href="#run-artifacts">Run artifacts</a> ·
    <a href="#repository-guide">Repository guide</a>
  </p>
</div>

## Quick Start

Clone, install, and configure — the same `.env` serves all three run modes (CLI, TUI, web GUI).

```bash
git clone https://github.com/maliefrasyahermawan-del/ADAPTIX.git
cd ADAPTIX

python3 -m venv .venv
source .venv/bin/activate
pip install -e .

# optional extras:
#   pip install -e ".[test]"   # pytest
#   pip install -e ".[web]"    # Flask web GUI
#   pip install -e ".[dev]"    # langgraph-cli (langgraph dev)
#   pip install -e ".[scan]"   # bandit + semgrep for source code audit

cp .env.example .env           # then edit .env (see Configuration)
```

After `pip install -e .`, the `adaptix` and `adaptix-web` entry points are available inside `.venv/bin/`.

## Configuration

Everything is configured through `.env` (loaded automatically at startup; real environment variables always win). The minimal setup is the provider block — the model prefix decides which LiteLLM provider is used:

```dotenv
# default: local Ollama (free, no API key)
ADAPTIX_LLM_MODEL=ollama_chat/qwen3:14b

# hosted provider example:
# ADAPTIX_LLM_MODEL=openai/gpt-4o-mini
# ADAPTIX_API_BASE=https://api.openai.com/v1
# ADAPTIX_API_KEY=sk-...

# run budgets (finite number or "unlimited")
ADAPTIX_TIME_BUDGET=1800
ADAPTIX_TOOL_CALL_BUDGET=20
ADAPTIX_TOKEN_BUDGET=600000
```

Other relevant variables: `ADAPTIX_MODEL_CONTEXT_TOKENS`, `ADAPTIX_LLM_TIMEOUT`, `ADAPTIX_REASONING_EFFORT`, `ADAPTIX_NATIVE_JSON`, `ADAPTIX_WEB_HOST` / `ADAPTIX_WEB_PORT` (default `127.0.0.1:8420`), `ADAPTIX_TUI_TARGET`, and `LANGSMITH_*` for tracing. `.env.example` documents every option.

**Always preflight the provider before a long run:**

```bash
adaptix --check-model              # or: python -m src.adaptix.main --check-model
./scripts/use-provider.sh --verify-only   # preflight only, no scan
```

`PASS` means the model can answer a valid planner decision — only then start an assessment.

## Run ADAPTIX

Three modes, one engine — the TUI and the web GUI both drive the same `ui.runner.Runner` that the CLI wraps, so behavior is identical across all three.

| Mode | Command | Description |
|------|---------|-------------|
| **Command (CLI)** | `adaptix --target ...` | Non-interactive, scripting and CI |
| **TUI (terminal)** | `adaptix` (no arguments) | Curses screen: live token meter, findings, run resume |
| **GUI (local web)** | `adaptix-web` | Flask dashboard at `http://127.0.0.1:8420`, login/register |

### Mode 1 — Command (CLI)

```bash
adaptix --target http://127.0.0.1:3000 \
  --instruction "Uji akses kontrol dan injeksi pada target lab" \
  --time-budget 3600 --tool-call-budget 60
```

Equivalent without the entry point:

```bash
python -m src.adaptix.main --target http://127.0.0.1:3000 --instruction "..."
```

Key flags:

```
--target          host / IP / CIDR / domain (repeatable)   --run-id        run identity for replay/resume
--instruction     natural-language objective               --resume        continue a run stopped at a checkpoint
--check-model     provider preflight                       --check-tools   dump tool registry
--model           LiteLLM model string                     --assessment    Nuclei vulnerability-assessment templates
--no-baseline     disable deterministic discovery          --no-scanner    disable the Nuclei phase
--no-report-model render the report without model prose    --wordlist      wordlist profile (common, raft-small-dirs, api, backup)
```

Full list: `adaptix --help`.

### Mode 2 — TUI (terminal screen)

```bash
adaptix            # no arguments + a TTY → interactive screen
```

A curses screen: header (target, model, run status), one block per finding (severity, CWE, endpoint, payload, cause, mitigation), a live token meter from the provider ledger, and an `adaptix>` prompt.

In-screen commands:

```
Enter              start a run with the typed line as the objective
/target URL        set the lab target
/model ID          switch model
/budget            show budgets; /budget tokens=600000 | tokens=unlimited | time=N tools=N context=N
/identity FILE     identity file (IDOR scenarios)
/resume [ID|last]  continue a run saved in a checkpoint
/clear  /help      clear the log / show help
/quit              quit (Ctrl-C during a run cancels it)
```

The default target can also be set in `.env` with `ADAPTIX_TUI_TARGET=http://127.0.0.1:3000`.

### Mode 3 — GUI (local web dashboard)

```bash
adaptix-web                 # default http://127.0.0.1:8420
adaptix-web 0.0.0.0 9000    # custom host & port
```

Flask dashboard with register/login, per-account data isolation, and a Settings page with API tokens:

1. Open the URL above, then register/login.
2. Pick the provider and model in **Settings → API Tokens** (overrides `.env`), or keep the `.env` default.
3. Set target and budgets, press **Start** — one run at a time, with findings, evidence, and the token ledger appearing live in the dashboard.

## Overview

ADAPTIX is a Python application for authorized security assessments. Its web dashboard organizes assessments and audits into **Flows**, where reviewers can follow progress, inspect findings, and reopen saved runs. The project also includes a command-line interface and a terminal dashboard for the web assessment workflow.

| Workflow | What you can review |
| --- | --- |
| **Web assessment** | Scope decisions, verified findings and their evidence, coverage gaps, and the reason a run stopped. The LangGraph workflow records time, tool-call, and model-token usage against its configured budgets. |
| **Source code audit** | Findings tied to source files, remediation guidance, and details about included and excluded files. The audit accepts a ZIP archive or an allowed local directory. Review its static findings before treating them as confirmed issues. |

```mermaid
flowchart LR
    A["Web assessment"] --> B["Observations and verification"]
    C["Source code audit"] --> D["Source evidence and static findings"]
    B --> E["Findings, coverage, and run reports"]
    D --> E
    E --> F["Review in Flows"]
```

## Review a run

1. In the web dashboard, open **Flows** and select a saved run.
2. For a web assessment, review each finding's supporting evidence and the report's coverage and stopping reason. For a source code audit, review the cited source locations, remediation guidance, and excluded files.
3. Open the Markdown report for review or the JSON report for downstream processing. The file patterns are listed below.

### Verify a saved web assessment bundle

From the repository root, with the project's Python dependencies available, pass the saved evidence index to the local checker. Replace `RUN_ID` and `HASH` with the values from the run directory and filename.

```sh
python -m src.adaptix.evidence.audit --index artifacts/scans/RUN_ID/evidence-index-HASH.json
```

For a run saved by the web dashboard, set `ADAPTIX_DATA_ROOT` to `work/users/ACCOUNT_ID` and use that account's index path. Keep the indexed files in their original locations.

The checker returns `integrity_verified` when every listed file matches its SHA-256 hash. It reads local files without contacting the assessed application or calling a model.

## Run artifacts

CLI runs use `artifacts/scans/<run-id>/` by default. Web runs use `work/users/<account-id>/artifacts/scans/<run-id>/`. The `*` in a filename represents a generated suffix.

| Artifact | Contents |
| --- | --- |
| `report-*.md`, `report-*.json` | Web assessment report with findings, coverage, and run status. |
| `evidence-*.json`, `evidence-index-*.json` | Verification records and the file hashes used by the integrity checker. |
| `run-config-*.json`, `approval-audit-*.json` | Assessment scope, recorded settings, budgets, and action approvals. |
| `events-*.json`, `decisions-*.json`, `token-ledger-*.json` | Assessment events, planning decisions, and model usage. |
| `code-report.md`, `code-report.json` | Source audit findings, evidence, limitations, and remediation guidance. |

## Repository guide

| Path | Purpose |
| --- | --- |
| [`src/adaptix/web/`](src/adaptix/web/) | Flask dashboard, sign-in, and run history. |
| [`src/adaptix/workflow/`](src/adaptix/workflow/) | LangGraph assessment state, budgets, and progress tracking. |
| [`src/adaptix/code_audit/`](src/adaptix/code_audit/) | Source intake, static analysis, and audit reports. |
| [`src/adaptix/security/`](src/adaptix/security/) | Scope policy, authorization, and request controls. |
| [`src/adaptix/evidence/`](src/adaptix/evidence/) | Evidence storage, checkpoints, and integrity checks. |
| [`src/adaptix/reporting/`](src/adaptix/reporting/) | Finding aggregation, coverage summaries, and report rendering. |
| [`tests/`](tests/) | Regression tests for assessment, audit, reporting, and the dashboard. |

## More docs

- [`docs/PROVIDER.md`](docs/PROVIDER.md) — switching providers (base URL + API key)
- [`docs/UI.md`](docs/UI.md) — TUI screen details
- [`docs/budgets.md`](docs/budgets.md) — the budget model
- [`.env.example`](.env.example) — every configuration variable

## Authorized use

Use ADAPTIX only on systems and code you own or have explicit permission to assess. Review saved reports and evidence before sharing them, since they can contain sensitive application or source details.