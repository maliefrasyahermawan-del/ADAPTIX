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
    <a href="#overview">Overview</a> ·
    <a href="#review-a-run">Review a run</a> ·
    <a href="#run-artifacts">Run artifacts</a> ·
    <a href="#repository-guide">Repository guide</a>
  </p>
</div>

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

From the repository root, with the project’s Python dependencies available, pass the saved evidence index to the local checker. Replace `RUN_ID` and `HASH` with the values from the run directory and filename.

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

## Authorized use

Use ADAPTIX only on systems and code you own or have explicit permission to assess. Review saved reports and evidence before sharing them, since they can contain sensitive application or source details.
