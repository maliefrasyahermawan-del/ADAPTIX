"""ADAPTIX web UI: a PentAGI-style dashboard served locally with Flask.

Reuses the exact same run controller as the curses TUI (``ui.runner.Runner``), so
this is a second skin on the same engine, never a second implementation. One run
at a time, same as the TUI and the CLI it wraps.
"""
from __future__ import annotations

import glob
import datetime
import json
import os
import re
import secrets
import subprocess
import time
from urllib.parse import urlsplit
from pathlib import Path

from flask import (Flask, abort, jsonify, redirect, request, send_from_directory,
                   session)
from werkzeug.utils import secure_filename

from src.adaptix.code_audit.runner import details as code_details
from src.adaptix.code_audit.runner import start_code
from src.adaptix.code_audit.sources import directory_bundle
from src.adaptix.config import ROOT, load_dotenv
from src.adaptix.opencode_runner import (DEFAULT_OPENCODE_MODEL, TERMINALS, opencode_models,
                                          peek_opencode_models)
from src.adaptix import provider_keys
from src.adaptix.ui.runner import Runner, configured_model, env_budget, resumable_runs
from src.adaptix.ui.state import LiveView, view_from_report, view_from_state
from src.adaptix.web import auth

load_dotenv()

STATIC_DIR = os.path.join(os.path.dirname(__file__), 'static')
CWD = os.getcwd()


def _preferred_model(store=None) -> str:
    """Model chosen in Settings → API Tokens, else the `.env` model."""
    for row in provider_keys.status_rows(store):
        if row['key_set'] and row['model_saved']:
            return row['model']
    return configured_model()


def _default_view() -> LiveView:
    view = LiveView()
    view.model = _preferred_model()
    view.context_tokens = int(os.getenv('ADAPTIX_MODEL_CONTEXT_TOKENS') or 32768)
    view.time_budget = env_budget('ADAPTIX_TIME_BUDGET', 2400)
    view.tool_budget = env_budget('ADAPTIX_TOOL_CALL_BUDGET', 90)
    view.token_budget = env_budget('ADAPTIX_TOKEN_BUDGET', 5000000)
    view.max_iterations = int(os.getenv('ADAPTIX_MAX_ITERATIONS') or 40)
    return view


runner = Runner(_default_view())


def _current_uid():
    raw = session.get('uid') if session else None
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def _fallback_root():
    return str(ROOT)


def _scans_dir():
    uid = _current_uid()
    if uid:
        path = auth.scans_dir(uid)
        path.mkdir(parents=True, exist_ok=True)
        return str(path)
    return os.path.join(CWD, 'artifacts', 'scans')


def _web_data_dir():
    uid = _current_uid()
    if uid:
        path = auth.web_data_dir(uid)
        path.mkdir(parents=True, exist_ok=True)
        return str(path)
    return os.path.join(CWD, 'work', 'web_data')


def _resources_dir():
    uid = _current_uid()
    if uid:
        path = auth.resources_dir(uid)
        path.mkdir(parents=True, exist_ok=True)
        return str(path)
    return os.path.join(_web_data_dir(), 'resources')


def _provider_store():
    uid = _current_uid()
    if uid:
        path = auth.provider_store(uid)
        path.parent.mkdir(parents=True, exist_ok=True)
        return str(path)
    return None


def _data_root():
    uid = _current_uid()
    return str(auth.user_dir(uid)) if uid else CWD


def _runner_visible():
    """True when the in-memory runner belongs to the signed-in account."""
    return runner.owner_uid in (None, _current_uid())


def _token_json(meter):
    return {
        'calls': meter.calls, 'provider_calls': meter.provider_calls,
        'cache_hits': meter.cache_hits, 'failed_calls': meter.failed_calls,
        'prompt_tokens': meter.prompt_tokens, 'completion_tokens': meter.completion_tokens,
        'charged': meter.charged, 'total': meter.total, 'budget': meter.budget,
        'remaining': meter.remaining, 'used_fraction': meter.used_fraction,
        'summary': meter.summary(),
    }


def _run_dir(run_id):
    return os.path.join(_scans_dir(), run_id)


_PRICE_TABLE = None


def _price_table():
    """litellm's bundled model price table, read as JSON so this dashboard does
    not import litellm just to price rows. Missing/corrupt table is treated as
    "prices unknown", which the UI renders as ``-``."""
    global _PRICE_TABLE
    if _PRICE_TABLE is None:
        _PRICE_TABLE = {}
        try:
            import litellm
            path = os.path.join(os.path.dirname(litellm.__file__),
                                'model_prices_and_context_window_backup.json')
            with open(path, encoding='utf-8') as handle:
                table = json.load(handle)
            if isinstance(table, dict):
                _PRICE_TABLE = table
        except Exception:
            _PRICE_TABLE = {}
    return _PRICE_TABLE


def _model_prices(model):
    table = _price_table()
    name = str(model or '')
    for key in (name, name.split('/')[-1]):
        row = table.get(key) if key else None
        if isinstance(row, dict) and row.get('input_cost_per_token') is not None:
            return row
    return {}


def _aggregate_usage(rows, key):
    groups = {}
    for row in rows:
        name = str(row.get(key) or 'unknown')
        group = groups.setdefault(name, {'name': name, 'calls': 0, 'tokens_in': 0, 'tokens_out': 0,
                                         'cache_in': 0, 'cache_out': 0, 'cost_in': 0.0,
                                         'cost_out': 0.0, 'cost_known': True})
        group['calls'] += 1
        group['tokens_in'] += row['prompt_tokens']
        group['tokens_out'] += row['completion_tokens']
        group['cache_in'] += row['cache_in']
        group['cache_out'] += row['cache_out']
        if row['total_cost'] is None:
            group['cost_known'] = False
        else:
            group['cost_in'] += row['cost_in']
            group['cost_out'] += row['cost_out']
    return sorted(groups.values(), key=lambda g: g['tokens_in'] + g['tokens_out'], reverse=True)


def _tool_call_rows(run_ids):
    """Per-function tool call counts and the durations that were actually
    recorded: ADAPTIX native runs record counts only (``execution_metrics``),
    opencode runs record a duration per activity row. A function with no
    recorded durations is returned with ``duration_known: false``."""
    groups = {}
    for run_id in run_ids:
        base = _run_dir(run_id)
        state = _checkpoint_state(base)
        metrics = state.get('execution_metrics') or {}
        for tool, count in (metrics.get('by_tool') or {}).items():
            group = groups.setdefault(str(tool), {'name': str(tool), 'type': 'Tool', 'count': 0,
                                                   'total_ms': 0, 'duration_known': False})
            group['count'] += int(count or 0)
        activity = os.path.join(base, 'external', 'pentest', 'activity.ndjson')
        if not os.path.isfile(activity):
            continue
        try:
            with open(activity, encoding='utf-8', errors='replace') as handle:
                for line in handle:
                    try:
                        row = json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(row, dict):
                        continue
                    tool = str(row.get('tool') or row.get('agent') or '').strip()
                    if not tool:
                        continue
                    group = groups.setdefault(tool, {'name': tool,
                                                     'type': 'Agent' if not row.get('tool') else 'Tool',
                                                     'count': 0, 'total_ms': 0,
                                                     'duration_known': False})
                    group['count'] += 1
                    if row.get('duration_ms') is not None:
                        group['total_ms'] += int(row.get('duration_ms') or 0)
                        group['duration_known'] = True
        except OSError:
            continue
    return sorted(groups.values(), key=lambda g: g['count'], reverse=True)


def _run_seconds(base, state):
    external = state.get('external_engine') or {}
    try:
        elapsed = float(external.get('elapsed_seconds') or 0)
    except (TypeError, ValueError):
        elapsed = 0.0
    if elapsed > 0:
        return elapsed
    try:
        created = os.path.getctime(base)
        stamps = [os.path.getmtime(path) for path in glob.glob(os.path.join(base, '*.json'))]
    except OSError:
        return 0.0
    return max(0.0, max(stamps) - created) if stamps else 0.0


def _checkpoint_state(base):
    """The newest saved state for one run directory: its checkpoint, or its
    final report once the checkpoint is gone. Read once, reused by every
    per-flow tab instead of re-parsing the same file for each one."""
    checkpoints = sorted(glob.glob(os.path.join(base, 'checkpoint-*.json')), key=os.path.getmtime)
    if checkpoints:
        try:
            with open(checkpoints[-1], encoding='utf-8') as handle:
                return json.load(handle)
        except (OSError, ValueError):
            pass
    return Runner._latest_json(base, 'report-*.json') or {}


def _ledger_from_state(state):
    """Raw per-call token_ledger rows, enriched with provider, agent purpose and
    cost. Cost comes from litellm's bundled price table (the same table the
    provider integration uses), never from a hard-coded guess; a model with no
    table entry reports ``None`` and the dashboard shows ``-`` instead of $0."""
    rows = [r for r in (state.get('token_ledger') or []) if isinstance(r, dict)]
    out = []
    for row in rows:
        model = str(row.get('model') or 'unknown')
        prompt = int(row.get('prompt_tokens') or 0)
        completion = int(row.get('completion_tokens') or 0)
        failed = row.get('result') in ('failed', 'reasoning_starvation') or bool(row.get('error_type'))
        prices = _model_prices(model)
        cost_in = cost_out = None
        if prices and not failed:
            cost_in = prompt * float(prices.get('input_cost_per_token') or 0)
            cost_out = completion * float(prices.get('output_cost_per_token') or 0)
        out.append({'model': model,
                    'provider': model.split('/', 1)[0] if '/' in model else model,
                    'agent': str(row.get('purpose') or 'planner'),
                    'prompt_tokens': prompt,
                    'completion_tokens': completion,
                    'charged': int(row.get('tokens_charged') or 0),
                    'cache_in': int(row.get('cache_read_input_tokens') or 0),
                    'cache_out': int(row.get('cache_creation_input_tokens') or 0),
                    'cost_in': cost_in,
                    'cost_out': cost_out,
                    'total_cost': None if cost_in is None else cost_in + cost_out,
                    'cache_hit': row.get('source') == 'cache',
                    'failed': failed})
    return out


def _hypotheses_from_state(state):
    """Vulnerability categories the planner decided to investigate and why —
    ADAPTIX's real equivalent of a task checklist (it plans one adaptive
    hypothesis at a time, not a fixed named-subtask breakdown)."""
    rows = [r for r in (state.get('hypotheses') or []) if isinstance(r, dict)]
    return [{'category': str(r.get('category') or ''), 'target': str(r.get('target') or ''),
             'rationale': str(r.get('rationale') or '')} for r in rows]


def _screenshots_from_state(state, run_id):
    """Playwright evidence pages that have a saved screenshot, newest first."""
    rows = [r for r in (state.get('browser_evidence') or []) if isinstance(r, dict) and r.get('screenshot')]
    out = []
    for r in rows:
        name = os.path.basename(str(r['screenshot']))
        if os.path.isfile(os.path.join(_run_dir(run_id), name)):
            out.append({'file': name, 'url': str(r.get('url') or ''), 'title': str(r.get('title') or '')})
    return out


def _searches_from_state(state):
    """Pages ADAPTIX's browser tool actually visited during recon — the closest
    real equivalent to a "search log" ADAPTIX has; it has no web-search tool."""
    rows = [r for r in (state.get('browser_evidence') or []) if isinstance(r, dict)]
    return [{'url': str(r.get('url') or ''), 'title': str(r.get('title') or ''),
             'api_endpoints': len(r.get('api_endpoints') or []), 'links': len(r.get('links') or [])}
            for r in rows]


# Real, persisted data for the Templates/Resources/Knowledges pages — plain
# JSON lists and a plain upload folder, not a database, but genuinely saved
# to disk and genuinely usable, not a mock. Paths are per signed-in account.


def _store_path(name):
    return os.path.join(_web_data_dir(), f'{name}.json')


def _load_store(name):
    try:
        with open(_store_path(name), encoding='utf-8') as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return []


def _save_store(name, items):
    os.makedirs(_web_data_dir(), exist_ok=True)
    with open(_store_path(name), 'w', encoding='utf-8') as handle:
        json.dump(items, handle, indent=2)


def _settings_json():
    """The signed-in operator's display profile.

    This is a real record saved per account in ``work/users/<id>/web_data/settings.json``.
    Authentication lives in ``web/auth.py``; this stores only display preferences.
    """
    data = _load_store('settings')
    if not isinstance(data, dict):
        data = {}
    username = str(session.get('username') or '').strip() or 'operator'
    changed = False
    if not str(data.get('created_at') or '').strip():
        data['created_at'] = datetime.date.today().isoformat()
        changed = True
    # A brand-new account must not inherit the generic "admin" placeholder.
    display = str(data.get('display_name') or '').strip()
    if not display or (display.lower() == 'admin' and username.lower() != 'admin'):
        data['display_name'] = username
        changed = True
    email = str(data.get('email') or '').strip()
    if not email or (email.lower() == 'admin@adaptix.local' and username.lower() != 'admin'):
        data['email'] = f'{username}@adaptix.local'
        changed = True
    if changed:
        _save_store('settings', data)
    return data


def _git(args):
    try:
        out = subprocess.run(['git', *args], cwd=ROOT, capture_output=True, text=True, timeout=5)
        return out.stdout.strip() if out.returncode == 0 else ''
    except (OSError, subprocess.SubprocessError):
        return ''


_VERSION_INFO = None


def version_info():
    """Real local build info: the version pyproject.toml declares, and the git
    commit this checkout is on, if it's a git checkout. Never a fabricated
    "up to date" verdict — ADAPTIX has no update server to check against."""
    global _VERSION_INFO
    if _VERSION_INFO is not None:
        return _VERSION_INFO
    version = ''
    try:
        with open(os.path.join(ROOT, 'pyproject.toml'), encoding='utf-8') as handle:
            for line in handle:
                if line.strip().startswith('version'):
                    version = line.split('=', 1)[1].strip().strip('"\'')
                    break
    except OSError:
        pass
    commit = _git(['rev-parse', '--short', 'HEAD'])
    commit_date = _git(['log', '-1', '--format=%cI'])
    remote = _git(['remote', 'get-url', 'origin'])
    repo_url = remote[:-4] if remote.endswith('.git') else remote
    _VERSION_INFO = {'version': version, 'commit': commit, 'commit_date': commit_date, 'repo_url': repo_url}
    return _VERSION_INFO


def _flow_titles():
    data = _load_store('flow_titles')
    return data if isinstance(data, dict) else {}  # {run_id: title}


def _flow_favorites():
    return _load_store('flow_favorites')  # [run_id, ...]


def _finding_marks(run_id=None):
    data = _load_store('finding_marks')
    data = data if isinstance(data, dict) else {}  # {run_id: {finding_key: verified|pending|ignored}}
    return data if run_id is None else (data.get(run_id) or {})


def _flow_groups():
    data = _load_store('flow_groups')
    return data if isinstance(data, dict) else {}  # {run_id: custom group name}


def _flow_title_for(run_id, fallback):
    titles = _flow_titles()
    return titles.get(run_id) if isinstance(titles, dict) and titles.get(run_id) else fallback


def _run_ids():
    base = _scans_dir()
    try:
        names = [name for name in os.listdir(base) if not name.startswith('.')]
    except OSError:
        return []

    def recency(name):
        try:
            return (os.path.getctime(os.path.join(base, name)), name)
        except OSError:
            return (0, name)

    # Run IDs are wall-clock-only (code-105202), so lexicographic order puts
    # yesterday's afternoon runs above today's morning runs. Sort by creation
    # time instead so "Recent flows" and the flows table show the latest runs.
    return sorted(names, key=recency, reverse=True)


def _opencode_workspace(run_id):
    return os.path.join(_run_dir(run_id), 'external', 'pentest')


def _read_jsonl(path, limit=300):
    rows = []
    try:
        with open(path, encoding='utf-8', errors='replace') as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except ValueError:
                    continue
                if len(rows) > limit:
                    rows.pop(0)
    except OSError:
        return []
    return rows


def _tail_text(path, max_lines=600, max_bytes=400_000):
    """Last N lines of a log file, bounded so a huge opencode log cannot stall a poll."""
    try:
        size = os.path.getsize(path)
        with open(path, 'rb') as handle:
            if size > max_bytes:
                handle.seek(size - max_bytes)
                handle.readline()
            data = handle.read()
    except OSError:
        return ''
    text = data.decode('utf-8', 'replace')
    lines = text.splitlines()
    if len(lines) > max_lines:
        lines = lines[-max_lines:]
    return '\n'.join(lines)


def _opencode_terminals(run_id):
    base = _opencode_workspace(run_id)
    out = []
    activity_path = os.path.join(base, 'activity.ndjson')
    if os.path.isfile(activity_path):
        try:
            stat = os.stat(activity_path)
            out.append({'key': 'commands', 'label': 'Tool commands · readable',
                        'size': stat.st_size, 'mtime': stat.st_mtime})
        except OSError:
            pass
    for key, label, relative in TERMINALS:
        path = os.path.join(base, *relative.split('/'))
        if not os.path.isfile(path):
            continue
        try:
            stat = os.stat(path)
            out.append({'key': key, 'label': label, 'size': stat.st_size,
                        'mtime': stat.st_mtime})
        except OSError:
            continue
    return out


def _activity_text(run_id, max_rows=400):
    """The SQLite bridge's NDJSON rendered as a readable command terminal."""
    rows = _read_jsonl(os.path.join(_opencode_workspace(run_id), 'activity.ndjson'),
                       limit=max_rows)
    lines = []
    for row in rows:
        stamp = str(row.get('created_at') or '')[11:19]
        tool = row.get('tool') or row.get('agent') or 'event'
        summary = str(row.get('summary') or '').strip()
        lines.append(f'{stamp} [{tool}] {summary}')
        command = str(row.get('command') or '').strip()
        if command:
            lines.append(f'  $ {command}')
        exit_code = row.get('exit_code')
        if exit_code not in (None, ''):
            lines.append(f'  exit {exit_code}')
        excerpt = str(row.get('output_excerpt') or '').strip()
        if excerpt:
            for line in excerpt.splitlines()[:8]:
                lines.append(f'  | {line[:300]}')
        lines.append('')
    return '\n'.join(lines)


def _external_details(rows):
    """Map opencode-pentester findings onto the UI's finding detail shape."""
    return [{
        'endpoint': str(row.get('evidence_file') or ''),
        'parameter': '',
        'payload': '',
        'url': str(row.get('evidence_file') or ''),
        'class': 'external',
        'severity': str(row.get('severity') or 'info'),
        'status': 'external',
        'title': str(row.get('title') or ''),
        'cwe': str(row.get('cwe') or ''),
        'cause': str(row.get('description') or '')[:600],
        'mitigation': '',
        'impact': str(row.get('poc_output') or '')[:300],
        'extracted': [],
        'impact_proven': False,
    } for row in rows]


def _opencode_snapshot(run_id, base) -> LiveView:
    """Rebuild an external run from its own on-disk artifacts.

    A finished oc-* run has no LangGraph checkpoint, so the generic snapshot path
    showed an empty flow. Everything here is read from what the engine wrote: the
    report, the SQLite bridge's state.json, and the NDJSON activity/findings.
    """
    workspace = _opencode_workspace(run_id)
    report = Runner._latest_json(base, 'report-*.json') or {}
    view = view_from_report(report) if report else LiveView()
    try:
        with open(os.path.join(workspace, 'state', 'state.json'), encoding='utf-8') as handle:
            engine_state = json.load(handle)
    except (OSError, ValueError):
        engine_state = {}
    findings = _read_jsonl(os.path.join(workspace, 'findings.ndjson'))
    activity = _read_jsonl(os.path.join(workspace, 'activity.ndjson'), limit=300)
    insights = _read_jsonl(os.path.join(workspace, 'insights.jsonl'), limit=80)
    view.engine = 'opencode'
    view.run_id = run_id
    view.model = str(report.get('llm_model') or engine_state.get('model') or view.model)
    if not view.model:
        try:
            with open(os.path.join(workspace, 'run.sh'), encoding='utf-8') as handle:
                match = re.search(r"^MODEL='?([^'\n]+)'?$", handle.read(), re.M)
            if match:
                view.model = match.group(1).strip()
        except (OSError, ValueError):
            pass
    try:
        with open(os.path.join(workspace, 'exit-code'), encoding='utf-8') as handle:
            code = int((handle.read() or '0').strip() or 0)
        view.status = 'completed' if code == 0 else 'completed_with_errors'
        view.stop_reason = 'external_exit'
    except (OSError, ValueError):
        # No exit code yet. A run supervised by another process (or one that
        # outlived a UI restart) is still active while its poller keeps writing
        # state.json; without this the flow looked idle while it was scanning.
        try:
            age = time.time() - os.path.getmtime(os.path.join(workspace, 'state', 'state.json'))
            if age < 90:
                view.status = 'running'
        except OSError:
            pass
    target = report.get('target') or ([engine_state['target']] if engine_state.get('target') else [])
    if target:
        view.target = list(target) if isinstance(target, (list, tuple)) else [str(target)]
    view.full_offensive = bool((report.get('external_engine') or {}).get('full_offensive'))
    external = {
        'engine': 'opencode-pentester',
        'state': engine_state,
        'activity': activity,
        'findings': findings,
        'insights': insights,
        'workspace': workspace,
    }
    if report.get('external_metrics'):
        external['metrics'] = report['external_metrics']
    view.external = external
    view.details = _external_details(findings or (report.get('external_findings') or []))
    if report.get('status'):
        view.status = str(report['status'])
    return view


CODE_TERMINALS = (
    ('worker', 'Audit worker · log', 'logs/worker.log'),
    ('activity', 'Audit activity (NDJSON)', 'code-activity.ndjson'),
    ('report', 'Report (Markdown)', 'code-report.md'),
    ('bundle', 'Source bundle metadata', 'code-meta.json'),
)


def _is_code_run(run_id):
    base = _run_dir(run_id)
    return str(run_id).startswith('code-') or os.path.isfile(os.path.join(base, 'code-meta.json'))


def _code_terminals(run_id):
    base = _run_dir(run_id)
    out = []
    activity_path = os.path.join(base, 'code-activity.ndjson')
    if os.path.isfile(activity_path):
        try:
            stat = os.stat(activity_path)
            out.append({'key': 'commands', 'label': 'Audit activity · readable',
                        'size': stat.st_size, 'mtime': stat.st_mtime})
        except OSError:
            pass
    for key, label, relative in CODE_TERMINALS:
        path = os.path.join(base, *relative.split('/'))
        if not os.path.isfile(path):
            continue
        try:
            stat = os.stat(path)
            out.append({'key': key, 'label': label, 'size': stat.st_size,
                        'mtime': stat.st_mtime})
        except OSError:
            continue
    return out


def _flow_terminals(run_id):
    if _is_code_run(run_id):
        return _code_terminals(run_id)
    return _opencode_terminals(run_id)


def _code_activity_text(run_id, max_rows=400):
    rows = _read_jsonl(os.path.join(_run_dir(run_id), 'code-activity.ndjson'),
                       limit=max_rows)
    lines = []
    for row in rows:
        stamp = str(row.get('created_at') or '')[11:19]
        tool = row.get('tool') or 'audit'
        lines.append(f'{stamp} [{tool}] {row.get("status") or ""} {row.get("summary") or ""}'.rstrip())
        if row.get('target'):
            lines.append(f'  -> {row["target"]}')
        if row.get('id'):
            lines.append(f'  id {row["id"]}')
        lines.append('')
    return '\n'.join(lines)


_EXCLUDED_BACKFILL_CACHE = {}


def _backfill_excluded_files(meta) -> list:
    """Reconstruct per-file exclusion reasons for older runs.

    Early code-audit runs stored only the excluded *count*, not the per-file
    breakdown. When the source still exists as a local folder, re-scan it
    read-only to rebuild the breakdown. The result is accepted only if its size
    matches the recorded count, and it is cached per (hash, path) so polling
    does not re-scan the folder every couple of seconds.
    """
    try:
        if str(meta.get('source_kind') or '') != 'folder':
            return []
        path = str(meta.get('source_path') or '')
        expected = int(meta.get('excluded') or 0)
        if not path or expected <= 0 or not os.path.isdir(path):
            return []
        key = (str(meta.get('source_sha256') or ''), path, expected)
        if key in _EXCLUDED_BACKFILL_CACHE:
            return _EXCLUDED_BACKFILL_CACHE[key]
        limits = meta.get('source_limits') or {}
        kwargs = {k: limits[k] for k in ('max_file', 'max_files', 'max_total')
                  if isinstance(limits, dict) and isinstance(limits.get(k), int)}
        bundle = directory_bundle(path, oversize='skip', **kwargs)
        rows = bundle.get('excluded_files') or []
        if len(rows) != expected:
            rows = []
        _EXCLUDED_BACKFILL_CACHE[key] = rows
        return rows
    except Exception:
        return []


def _code_snapshot(run_id, base) -> LiveView:
    """Rebuild a static audit from its own artifacts (no checkpoint exists)."""
    view = LiveView()
    view.engine = 'code'
    view.run_id = run_id
    meta = Runner._latest_json(base, 'code-meta.json') or {}
    progress = Runner._latest_json(base, 'code-progress.json') or {}
    report = Runner._latest_json(base, 'code-report.json') or {}
    if meta:
        view.objective = str(meta.get('instruction') or '')
        view.target = [str(meta.get('source_name') or 'source.zip')]
        view.model = str(meta.get('model') or '')
        view.max_iterations = int((meta.get('budgets') or {}).get('max_iterations') or 0)
    if report:
        view.status = str(report.get('status') or 'completed')
        view.stop_reason = str(report.get('stop_reason') or 'model_reported')
        view.model = str(report.get('llm_model') or view.model)
        view.details = code_details(report)
    elif progress:
        view.status = str(progress.get('status') or 'idle')
        view.stop_reason = str(progress.get('stop_reason') or '')
        view.iteration = int(progress.get('iterations') or 0)
        view.max_iterations = int(progress.get('max_iterations') or view.max_iterations)
        view.workflow_phase = str(progress.get('node') or 'audit')
        view.elapsed = float(progress.get('elapsed_seconds') or 0)
        # tokens surface for header (A: "menunggu model …")
        try:
            view.tokens.prompt_tokens = int(progress.get('tokens_used') or 0)
        except Exception:
            pass
        view.tokens.completion_tokens = 0
    else:
        view.status = 'idle'
    view.workflow_node = 'code_audit'
    # A: scanner + progress + excluded reasons go to the UI poller.
    # Need code-bundle.json for excluded_files (worker writes it at pack time,
    # but progress.json may not be updated yet)
    _bundle = Runner._latest_json(base, 'code-bundle.json') or {}
    _excluded = (_bundle.get('excluded_files') or []) if isinstance(_bundle, dict) else []
    if not _excluded and meta:
        # Older runs may not keep code-bundle.json, but code-meta.json (and
        # code-request.json) record excluded_files at pack time — reuse them so
        # the per-file breakdown is still available for past runs.
        _excluded = meta.get('excluded_files') or []
    if not _excluded:
        _request = Runner._latest_json(base, 'code-request.json') or {}
        if isinstance(_request, dict):
            _excluded = _request.get('excluded_files') or []
    if not _excluded and meta:
        _excluded = _backfill_excluded_files(meta)
    view.external = {
        'engine': 'code-audit',
        'meta': meta,
        'progress': progress,
        'report': report,
        'source': {'name': meta.get('source_name'), 'sha256': meta.get('source_sha256'),
                   'files': meta.get('files'), 'excluded': meta.get('excluded')} if meta else {},
        'scanner': (progress or {}).get('verified_findings') or (report or {}).get('verified_findings') or [],
        'scanner_live': (progress or {}).get('scanner_findings') or [],
        'evaluation': (report or {}).get('evaluation') or {},
        'excluded_files': _excluded,
        'activity': _read_jsonl(os.path.join(base, 'code-activity.ndjson'), limit=200),
        'bundle_files': sorted((_bundle.get('files') or {}).keys()) if isinstance(_bundle, dict) else [],
    }
    if progress and progress.get('status'):
        # progress wins over a stale report/status
        view.status = str(progress.get('status') or view.status)
        if progress.get('event'):
            view.elapsed = float(progress.get('elapsed_seconds') or view.elapsed)
    try:
        view.log = _tail_text(os.path.join(base, 'logs', 'worker.log'), max_lines=200).splitlines()
    except OSError:
        view.log = []
    return view


def _run_snapshot(run_id) -> LiveView:
    """A read-only view of one run's latest saved state: its final report if it
    finished, otherwise its newest checkpoint. Never starts or touches a process."""
    base = _run_dir(run_id)
    if _is_code_run(run_id):
        return _code_snapshot(run_id, base)
    if run_id.startswith('oc-') or os.path.isdir(_opencode_workspace(run_id)):
        return _opencode_snapshot(run_id, base)
    report = Runner._latest_json(base, 'report-*.json')
    if report:
        view = view_from_report(report)
    else:
        view = LiveView()
        checkpoints = sorted(glob.glob(os.path.join(base, 'checkpoint-*.json')), key=os.path.getmtime)
        if checkpoints:
            try:
                with open(checkpoints[-1], encoding='utf-8') as handle:
                    state = json.load(handle)
                view = view_from_state(state, view)
            except (OSError, ValueError):
                pass
    view.run_id = run_id
    return view


def _view_json(view: LiveView, running: bool, total_runs=None):
    state = _checkpoint_state(_run_dir(view.run_id)) if view.run_id else {}
    if total_runs is None:
        total_runs = len(_run_ids())
    return {
        'running': running,
        'engine': getattr(view, 'engine', 'adaptix'),
        'full_offensive': bool(getattr(view, 'full_offensive', False)),
        'external': getattr(view, 'external', {}) or {},
        'terminals': _flow_terminals(view.run_id) if view.run_id else [],
        'target': view.target,
        'model': (getattr(view, 'opencode_model', '') or view.model)
                 if getattr(view, 'engine', 'adaptix') == 'opencode' else view.model,
        'run_id': view.run_id,
        'title': _flow_title_for(view.run_id, ''),
        'favorite': view.run_id in _flow_favorites(),
        'marks': _finding_marks(view.run_id) if view.run_id else {},
        'objective': view.objective,
        'status': view.status,
        'stop_reason': view.stop_reason,
        'iteration': view.iteration,
        'max_iterations': view.max_iterations,
        'elapsed': view.elapsed,
        'workflow_node': view.workflow_node,
        'workflow_phase': view.workflow_phase,
        'log': view.log[-500:],
        'details': view.details,
        'tokens': _token_json(view.tokens),
        'ledger': _ledger_from_state(state),
        'hypotheses': _hypotheses_from_state(state),
        'screenshots': _screenshots_from_state(state, view.run_id) if view.run_id else [],
        'searches': _searches_from_state(state),
        'tool_calls_used': int((state.get('execution_metrics') or {}).get('tool_calls_used') or 0),
        'total_runs': total_runs,
        'budgets': {'time': view.time_budget, 'tools': view.tool_budget,
                    'tokens': view.token_budget, 'context': view.context_tokens},
    }


def create_app() -> Flask:
    app = Flask(__name__, static_folder=None)
    # The code-audit upload is the only large body this UI accepts (4 MB ZIP plus
    # multipart overhead). Bounding it at the server prevents an unbounded read.
    app.config['MAX_CONTENT_LENGTH'] = 6_000_000
    app.config['SECRET_KEY'] = auth.session_secret()
    app.config['SESSION_COOKIE_HTTPONLY'] = True
    app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
    app.config['SESSION_COOKIE_SECURE'] = os.getenv('ADAPTIX_COOKIE_SECURE', '0') == '1'
    auth.init_db()

    @app.before_request
    def require_login():
        path = request.path
        if (path == '/login' or path.startswith('/static/')
                or path.startswith('/api/auth/') or path == '/api/version'):
            return None
        if _current_uid():
            return None
        if path.startswith('/api/'):
            return jsonify({'error': 'authentication required'}), 401
        return redirect('/login')

    @app.get('/login')
    def login_page():
        if _current_uid():
            return redirect('/')
        return send_from_directory(STATIC_DIR, 'auth.html')

    @app.post('/api/auth/register')
    def auth_register():
        body = request.get_json(force=True, silent=True) or {}
        try:
            user = auth.create_user(body.get('username'), body.get('password'))
        except ValueError as exc:
            return jsonify({'error': str(exc)}), 400
        session.clear()
        session['uid'] = user['id']
        session['username'] = user['username']
        session.permanent = True
        return jsonify({'user': {'id': user['id'], 'username': user['username']}})

    @app.post('/api/auth/login')
    def auth_login():
        body = request.get_json(force=True, silent=True) or {}
        user = auth.verify(body.get('username'), body.get('password'))
        if not user:
            return jsonify({'error': 'username atau password salah'}), 401
        session.clear()
        session['uid'] = user['id']
        session['username'] = user['username']
        session.permanent = True
        return jsonify({'user': {'id': user['id'], 'username': user['username']}})

    @app.post('/api/auth/logout')
    def auth_logout():
        session.clear()
        return jsonify({'ok': True})

    @app.get('/api/auth/me')
    def auth_me():
        uid = _current_uid()
        user = auth.get_user(uid) if uid else None
        return jsonify({'user': user})

    @app.get('/')
    def index():
        return send_from_directory(STATIC_DIR, 'index.html')

    @app.errorhandler(413)
    def upload_too_large(_error):
        return jsonify({'error': 'unggahan terlalu besar (ZIP maksimal 4 MB)'}), 413

    @app.get('/static/<path:filename>')
    def static_files(filename):
        return send_from_directory(STATIC_DIR, filename)

    @app.get('/api/version')
    def version():
        return jsonify(version_info())

    @app.get('/api/settings')
    def settings_get():
        account = _settings_json()
        model = configured_model()
        provider = model.split('/', 1)[0] if '/' in model else model
        context_tokens = str(os.getenv('ADAPTIX_MODEL_CONTEXT_TOKENS') or '').strip()
        timeout = str(os.getenv('ADAPTIX_LLM_TIMEOUT') or '').strip()
        return jsonify({
            'account': {
                'display_name': account['display_name'],
                'email': account['email'],
                'created_at': account['created_at'],
                'kind': 'Local account',
            },
            'providers': {
                'model': model or '(unset)',
                'provider': provider or '(unset)',
                'api_base': os.getenv('ADAPTIX_API_BASE') or '',
                'api_key': 'set' if os.getenv('ADAPTIX_API_KEY') else 'unset',
                'ollama_base': os.getenv('ADAPTIX_OLLAMA_BASE_URL') or '',
                'context_tokens': int(context_tokens) if context_tokens.isdigit() else '',
                'timeout': int(timeout) if timeout.isdigit() else '',
                'reasoning_effort': os.getenv('ADAPTIX_REASONING_EFFORT') or 'model default',
            },
            'tokens': provider_keys.status_rows(_provider_store()),
            'prompts': [
                {'name': 'Planner',
                 'purpose': 'Chooses the next action and evidence-grounded hypotheses on every pass.',
                 'source': 'src/adaptix/agents/planner.py'},
                {'name': 'Provider probe',
                 'purpose': 'One-per-run JSON contract check before the first planning call.',
                 'source': 'src/adaptix/agents/provider_probe.py'},
                {'name': 'Report narrative',
                 'purpose': 'Turns verified findings into the final report prose.',
                 'source': 'src/adaptix/reporting/narrative.py'},
            ],
        })

    @app.post('/api/settings')
    def settings_save():
        body = request.get_json(force=True, silent=True) or {}
        data = _settings_json()
        if 'display_name' in body:
            name = str(body.get('display_name') or '').strip()[:60]
            if not name:
                return jsonify({'error': 'display name cannot be empty'}), 400
            data['display_name'] = name
        if 'email' in body:
            email = str(body.get('email') or '').strip()[:120]
            if not email or '@' not in email:
                return jsonify({'error': 'a valid email is required'}), 400
            data['email'] = email
        _save_store('settings', data)
        return jsonify({'account': {
            'display_name': data['display_name'], 'email': data['email'],
            'created_at': data['created_at'], 'kind': 'Local account',
        }})

    @app.get('/api/settings/tokens')
    def tokens_get():
        return jsonify({'tokens': provider_keys.status_rows(_provider_store())})

    @app.post('/api/settings/tokens')
    def tokens_save():
        body = request.get_json(force=True, silent=True) or {}
        provider = str(body.get('provider') or '').strip().lower()
        if not provider_keys.valid_provider(provider):
            return jsonify({'error': 'provider tidak dikenal'}), 400
        try:
            provider_keys.set_token(provider, body.get('token'), body.get('model'),
                                    store=_provider_store())
        except ValueError as exc:
            return jsonify({'error': str(exc)}), 400
        return jsonify({'tokens': provider_keys.status_rows(_provider_store())})

    @app.get('/api/settings/tokens/<provider>/models')
    def tokens_models(provider):
        if not provider_keys.valid_provider(provider):
            return jsonify({'error': 'provider tidak dikenal'}), 404
        return jsonify(provider_keys.live_models(provider, _provider_store()))

    @app.delete('/api/settings/tokens/<provider>')
    def tokens_delete(provider):
        if not provider_keys.valid_provider(provider):
            return jsonify({'error': 'provider tidak dikenal'}), 404
        provider_keys.delete_token(provider, _provider_store())
        return jsonify({'tokens': provider_keys.status_rows(_provider_store())})

    @app.post('/api/settings/tokens/<provider>/test')
    def tokens_test(provider):
        if not provider_keys.valid_provider(provider):
            return jsonify({'error': 'provider tidak dikenal'}), 404
        result = provider_keys.test_token(provider, _provider_store())
        return jsonify(result), (200 if result.get('ok') else 400)

    @app.get('/api/status')
    def status():
        if not _runner_visible():
            return jsonify(_view_json(_default_view(), False))
        if runner.running:
            runner.poll_artifacts(_data_root())
        return jsonify(_view_json(runner.view, runner.running))

    @app.get('/api/runs')
    def runs():
        return jsonify({'runs': resumable_runs(_data_root(), limit=20)})

    @app.get('/api/analytics')
    def analytics():
        """Aggregate across every saved flow, not just the live one — real
        numbers read off each run's own checkpoint, nothing estimated."""
        import datetime
        ledger, daily, findings_total, tool_calls_total = [], {}, 0, 0
        hypotheses_total, duration_total = 0, 0.0
        run_ids = _run_ids()
        for run_id in run_ids:
            base = _run_dir(run_id)
            try:
                day = datetime.date.fromtimestamp(os.path.getctime(base)).isoformat()
            except OSError:
                day = None
            if day:
                daily[day] = daily.get(day, 0) + 1
            state = _checkpoint_state(base)
            ledger.extend(_ledger_from_state(state))
            findings_total += len(_run_snapshot(run_id).details)
            tool_calls_total += int((state.get('execution_metrics') or {}).get('tool_calls_used') or 0)
            hypotheses_total += len([row for row in (state.get('hypotheses') or []) if isinstance(row, dict)])
            duration_total += _run_seconds(base, state)
        charged = sum(r['charged'] for r in ledger)
        tokens_in = sum(r['prompt_tokens'] for r in ledger)
        tokens_out = sum(r['completion_tokens'] for r in ledger)
        cache_in = sum(r['cache_in'] for r in ledger)
        cache_out = sum(r['cache_out'] for r in ledger)
        total_cost = sum(r['total_cost'] for r in ledger if r['total_cost'] is not None)
        cost_known = all(r['total_cost'] is not None for r in ledger if r['prompt_tokens'] or r['completion_tokens'])
        return jsonify({
            'total_runs': len(run_ids),
            'llm_calls': len(ledger),
            'failed_calls': sum(1 for r in ledger if r['failed']),
            'cache_hits': sum(1 for r in ledger if r['cache_hit']),
            'total_tokens': charged,
            'tokens_in': tokens_in,
            'tokens_out': tokens_out,
            'cache_in': cache_in,
            'cache_out': cache_out,
            'total_cost': total_cost,
            'cost_known': cost_known,
            'tool_calls_used': tool_calls_total,
            'hypotheses': hypotheses_total,
            'duration_seconds': round(duration_total, 1),
            'findings': findings_total,
            'ledger': ledger,
            'providers': _aggregate_usage(ledger, 'provider'),
            'models': _aggregate_usage(ledger, 'model'),
            'agents': _aggregate_usage(ledger, 'agent'),
            'tools': _tool_call_rows(run_ids),
            'daily': [{'date': d, 'count': c} for d, c in sorted(daily.items())],
        })

    @app.get('/api/flows')
    def flows():
        resumable = set(resumable_runs(_data_root(), limit=200))
        out = []
        for run_id in _run_ids()[:50]:
            is_live = run_id == runner.run_id and _runner_visible()
            view = runner.view if is_live else _run_snapshot(run_id)
            try:
                started_at = os.path.getctime(_run_dir(run_id))
            except OSError:
                started_at = 0
            out.append({'run_id': run_id, 'title': _flow_title_for(run_id, ''),
                        'favorite': run_id in _flow_favorites(),
                        'group': _flow_groups().get(run_id, ''),
                        'target': view.target, 'status': view.status,
                        'model': view.model, 'findings': len(view.details),
                        'verified': sum(1 for v in _finding_marks(run_id).values() if v == 'verified'),
                        'objective': view.objective, 'started_at': started_at,
                        'resumable': run_id in resumable,
                        'live': run_id == runner.run_id and runner.running})
        return jsonify({'flows': out})

    @app.get('/api/flows/<run_id>')
    def flow_detail(run_id):
        if not os.path.isdir(_run_dir(run_id)):
            return jsonify({'error': 'no such flow'}), 404
        is_live = run_id == runner.run_id and _runner_visible()
        view = runner.view if is_live else _run_snapshot(run_id)
        return jsonify(_view_json(view, is_live and runner.running))

    @app.post('/api/flows/<run_id>/title')
    def flow_rename(run_id):
        if not os.path.isdir(_run_dir(run_id)):
            return jsonify({'error': 'no such flow'}), 404
        title = str((request.get_json(force=True, silent=True) or {}).get('title') or '').strip()[:120]
        titles = _flow_titles()
        if title:
            titles[run_id] = title
        else:
            titles.pop(run_id, None)
        _save_store('flow_titles', titles)
        return jsonify({'title': title})

    @app.post('/api/flows/<run_id>/favorite')
    def flow_favorite(run_id):
        if not os.path.isdir(_run_dir(run_id)):
            return jsonify({'error': 'no such flow'}), 404
        favorites = _flow_favorites()
        if run_id in favorites:
            favorites.remove(run_id)
            favorite = False
        else:
            favorites.append(run_id)
            favorite = True
        _save_store('flow_favorites', favorites)
        return jsonify({'favorite': favorite})

    @app.post('/api/flows/<run_id>/group')
    def flow_group(run_id):
        """Assign a flow to a custom group (empty name removes it from its group)."""
        if not os.path.isdir(_run_dir(run_id)):
            return jsonify({'error': 'no such flow'}), 404
        body = request.get_json(force=True, silent=True) or {}
        group = re.sub(r'\s+', ' ', str(body.get('group') or '')).strip()[:40]
        groups = _flow_groups()
        if group:
            groups[run_id] = group
        else:
            groups.pop(run_id, None)
        _save_store('flow_groups', groups)
        return jsonify({'group': group})

    @app.post('/api/flows/<run_id>/findings/mark')
    def flow_finding_mark(run_id):
        """Operator decision on one finding: verified, pending (re-verify) or ignored."""
        if not os.path.isdir(_run_dir(run_id)):
            return jsonify({'error': 'no such flow'}), 404
        body = request.get_json(force=True, silent=True) or {}
        key, state = str(body.get('key') or ''), str(body.get('state') or '')
        if not re.fullmatch(r'[0-9a-z]{1,32}', key) or state not in ('verified', 'pending', 'ignored'):
            return jsonify({'error': 'invalid finding key or state'}), 400
        allmarks = _finding_marks()
        marks = allmarks.setdefault(run_id, {})
        marks[key] = state
        _save_store('finding_marks', allmarks)
        return jsonify({'marks': marks})

    @app.delete('/api/flows/<run_id>')
    def flow_delete(run_id):
        base = _run_dir(run_id)
        if not os.path.isdir(base):
            return jsonify({'error': 'no such flow'}), 404
        if run_id == runner.run_id and runner.running:
            return jsonify({'error': 'cannot delete a running flow; finish or cancel it first'}), 409
        import shutil
        shutil.rmtree(base)
        titles = _flow_titles(); titles.pop(run_id, None); _save_store('flow_titles', titles)
        groups = _flow_groups()
        if groups.pop(run_id, None) is not None:
            _save_store('flow_groups', groups)
        allmarks = _finding_marks()
        if allmarks.pop(run_id, None) is not None:
            _save_store('finding_marks', allmarks)
        favorites = _flow_favorites()
        if run_id in favorites:
            favorites.remove(run_id); _save_store('flow_favorites', favorites)
        return jsonify({'ok': True})

    @app.get('/api/flows/<run_id>/files')
    def flow_files(run_id):
        base = _run_dir(run_id)
        if not os.path.isdir(base):
            return jsonify({'error': 'no such flow'}), 404
        out = []
        for name in sorted(os.listdir(base)):
            path = os.path.join(base, name)
            if os.path.isfile(path):
                out.append({'name': name, 'size': os.path.getsize(path), 'mtime': os.path.getmtime(path)})
        return jsonify({'files': out})

    @app.get('/api/opencode/models')
    def opencode_model_list():
        """Models the local opencode install reports, for the flow dropdown."""
        models = opencode_models(refresh=True) if request.args.get('refresh') == '1' else peek_opencode_models()
        default = (os.getenv('ADAPTIX_OPENCODE_MODEL') or DEFAULT_OPENCODE_MODEL).strip()
        if default not in models:
            default = models[0] if models else ''
        return jsonify({'models': models, 'default': default})

    @app.get('/api/audit/scanners')
    def audit_scanners():
        """Status scanner deterministik: installed / vendor-bundled / missing.

        UI memakai ini untuk badge per scanner dan hint install
        (pip install -e .[scan] untuk bandit/semgrep).
        """
        import shutil as _sh
        from pathlib import Path as _P

        from src.adaptix.code_audit.scanner import _resolve, _scanner_cmd, _load_config

        cfg = _load_config()
        blocks = cfg.get('scanners') or {}
        out = []
        for name in ('bandit', 'semgrep', 'gitleaks', 'osv-scanner', 'fallback-regex'):
            block = blocks.get(name) or {}
            enabled = bool(block.get('enabled', True))
            cmd_cfg = str(block.get('command') or name)
            resolved = None
            source = 'missing'
            if name == 'fallback-regex':
                resolved = 'in-process'
                source = 'builtin'
            else:
                try:
                    resolved = _resolve(name, cmd_cfg)
                except Exception:
                    resolved = None
                if resolved:
                    if 'vendor' in str(resolved).replace('\\', '/'):
                        source = 'vendor'
                    elif resolved == 'in-process':
                        source = 'builtin'
                    else:
                        source = 'path'
                else:
                    hint = {
                        'bandit': 'pip install bandit  (atau pip install -e .[scan])',
                        'semgrep': 'pip install semgrep (atau pip install -e .[scan])',
                        'gitleaks': 'python scripts/vendor-scanners.py',
                        'osv-scanner': 'python scripts/vendor-scanners.py',
                    }.get(name, '')
                    out.append({'name': name, 'enabled': enabled, 'installed': False,
                                'path': None, 'source': source, 'hint': hint})
                    continue
            out.append({'name': name, 'enabled': enabled, 'installed': True,
                        'path': resolved, 'source': source, 'hint': ''})
        # vendor binaries yang ada tapi tidak di config order tetap ditampilkan
        return jsonify({'scanners': out})

    @app.get('/api/audit/models')
    def audit_model_list():
        """LiteLLM model choices for the static code audit.

        Every provider catalog is listed (not only those with a key saved) so
        the operator can pick the model first and paste the key in Settings.
        Ids are UI ids; the worker maps them to LiteLLM ids (OpenRouter
        ``openrouter/<id>`` -> ``openai/<id>`` against the OpenRouter base).
        """
        configured = (os.getenv('ADAPTIX_LLM_MODEL') or '').strip()
        provider_models = []
        for row in provider_keys.status_rows(_provider_store()):
            provider_models.append(row['model'])
            provider_models.extend(m for m in row['models'] if m != row['model'])
        models = [m for m in (configured, *provider_models, 'deepseek/deepseek-chat',
                              'deepseek/deepseek-reasoner', 'ollama_chat/qwen3:14b') if m]
        models = list(dict.fromkeys(models))
        default = _preferred_model(_provider_store()) or (models[0] if models else 'deepseek/deepseek-chat')
        return jsonify({'models': models, 'default': default})

    FILE_LIMIT_KB = (200, 500, 1024, 2048)
    # Preflight warn: extension root files that a 200KB default would skip.
    _CODE_EXTENSIONS = frozenset({'.py', '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx',
                                  '.php', '.go', '.java', '.rb', '.rs', '.cs', '.c',
                                  '.cpp', '.h', '.hpp', '.swift', '.kt', '.sql',
                                  '.yaml', '.yml', '.json', '.toml', '.html', '.sh',
                                  '.xml', '.vue', '.svelte'})

    @app.get('/api/audit/preflight')
    def audit_preflight():
        """Lightweight preview: which code files would be skipped at current limit?
        Does not persist anything; answers 200/204/400 with JSON of oversized root files."""
        source_path = str(request.args.get('source_path') or '').strip()
        if not source_path:
            return jsonify({'error': 'isi path folder source dulu'}), 400
        try:
            kb = int(str(request.args.get('max_file_kb') or 1024))
        except (TypeError, ValueError):
            kb = 1024
        if kb not in FILE_LIMIT_KB:
            kb = 1024
        limit = kb * 1000
        from pathlib import Path as _P

        root = _P(source_path).expanduser().resolve()
        if not root.is_dir():
            return jsonify({'error': 'Folder source tidak ditemukan atau bukan direktori.'}), 400
        oversized = []
        for child in sorted(root.iterdir(), key=lambda p: p.name.lower()):
            if not child.is_file():
                continue
            if child.suffix.lower() not in _CODE_EXTENSIONS:
                continue
            try:
                size = child.stat().st_size
            except OSError:
                continue
            if size > limit:
                oversized.append({'name': child.name, 'size_kb': round(size / 1000),
                                  'size': size, 'limit_kb': kb})
        warnings = []
        if oversized:
            names = ', '.join(o['name'] for o in oversized[:3])
            more = f' (+{len(oversized)-3} lainnya)' if len(oversized) > 3 else ''
            warnings.append(f'{len(oversized)} file utama >{kb} KB akan di-skip: {names}{more}')
        return jsonify({'limit_kb': kb, 'oversized': oversized, 'warnings': warnings})

    def _source_limits():
        try:
            kb = int(str(request.form.get('max_file_kb') or 1024))
        except (TypeError, ValueError):
            kb = 1024
        if kb not in FILE_LIMIT_KB:
            kb = 1024
        oversize = str(request.form.get('oversize') or 'skip').strip().lower()
        if oversize not in ('skip', 'fail'):
            oversize = 'skip'
        return {'max_file': kb * 1000, 'oversize': oversize}

    @app.post('/api/audit/code')
    def audit_code():
        if runner.running:
            return jsonify({'error': 'a run is already active'}), 409
        upload = request.files.get('file')
        source_path = str(request.form.get('source_path') or '').strip()
        archive = None
        filename = ''
        if upload is not None and upload.filename:
            filename = secure_filename(upload.filename)
            if not filename.lower().endswith('.zip'):
                return jsonify({'error': 'hanya arsip .zip yang diterima'}), 400
            archive = upload.read(4_500_001)
            if len(archive) > 4_500_000:
                return jsonify({'error': 'ZIP maksimal 4 MB'}), 400
        elif not source_path:
            return jsonify({'error': 'unggah file ZIP atau isi path folder source'}), 400
        auto_patch = str(request.form.get('auto_patch') or '').lower() in ('1', 'true', 'on', 'yes')
        if auto_patch and not source_path:
            return jsonify({'error': 'patch otomatis hanya tersedia untuk folder lokal'}), 400
        instruction = str(request.form.get('instruction') or '').strip()
        if not instruction:
            return jsonify({'error': 'tuliskan tujuan audit kode'}), 400
        if len(instruction) > 12000:
            return jsonify({'error': 'tujuan audit maksimal 12000 karakter'}), 400
        model = (str(request.form.get('model') or '').strip()
                 or _preferred_model(_provider_store()) or 'ollama_chat/qwen3:14b')
        def _budget(name, default, low, high):
            try:
                value = int(request.form.get(name) or default)
            except (TypeError, ValueError):
                value = default
            return max(low, min(high, value))
        budgets = {
            'time_budget': _budget('time_budget', 900, 30, 10800),
            'token_budget': _budget('token_budget', 50000, 1000, 2_000_000),
            'max_iterations': _budget('max_iterations', 8, 1, 30),
        }
        limits = _source_limits()
        uid = _current_uid()
        if runner.owner_uid not in (None, uid):
            runner.view = _default_view()
        runner.data_root = auth.user_dir(uid) if uid else None
        runner.provider_store = _provider_store()
        runner.owner_uid = uid
        try:
            if source_path:
                run_id = start_code(runner, instruction, None, os.path.basename(source_path),
                                    model, budgets, source_path=source_path,
                                    auto_patch=auto_patch, source_limits=limits)
            else:
                run_id = start_code(runner, instruction, archive, filename, model, budgets,
                                    source_limits=limits)
        except ValueError as exc:
            return jsonify({'error': str(exc)}), 400
        runner.engine = 'code'
        return jsonify(_view_json(runner.view, True))

    @app.get('/api/flows/<run_id>/terminals')
    def flow_terminals(run_id):
        if not os.path.isdir(_run_dir(run_id)):
            return jsonify({'error': 'no such flow'}), 404
        return jsonify({'terminals': _flow_terminals(run_id)})

    @app.get('/api/flows/<run_id>/terminal/<key>')
    def flow_terminal(run_id, key):
        if not os.path.isdir(_run_dir(run_id)):
            return jsonify({'error': 'no such flow'}), 404
        if key == 'commands':
            text = (_code_activity_text(run_id) if _is_code_run(run_id)
                    else _activity_text(run_id))
            return jsonify({'key': key, 'label': 'Activity · readable',
                            'exists': bool(text), 'size': len(text.encode('utf-8')),
                            'text': text})
        if _is_code_run(run_id):
            entry = next((row for row in CODE_TERMINALS if row[0] == key), None)
            base = _run_dir(run_id)
        else:
            entry = next((row for row in TERMINALS if row[0] == key), None)
            base = _opencode_workspace(run_id)
        if entry is None:
            return jsonify({'error': 'unknown terminal'}), 404
        path = os.path.join(base, *entry[2].split('/'))
        if not os.path.isfile(path):
            return jsonify({'key': key, 'label': entry[1], 'exists': False, 'text': ''})
        try:
            lines = max(50, min(2000, int(request.args.get('lines') or 600)))
        except ValueError:
            lines = 600
        return jsonify({'key': key, 'label': entry[1], 'exists': True,
                        'size': os.path.getsize(path),
                        'text': _tail_text(path, max_lines=lines)})

    @app.get('/api/flows/<run_id>/file/<path:filename>')
    def flow_file(run_id, filename):
        base = _run_dir(run_id)
        if not os.path.isdir(base):
            return abort(404)
        # send_from_directory itself rejects any path that escapes `base`.
        return send_from_directory(base, filename)

    # ---------------------------------------------------------- templates ---
    @app.get('/api/templates')
    def templates_list():
        return jsonify({'templates': _load_store('templates')})

    @app.post('/api/templates')
    def templates_create():
        body = request.get_json(force=True, silent=True) or {}
        name = str(body.get('name') or '').strip()
        objective = str(body.get('objective') or '').strip()
        if not name or not objective:
            return jsonify({'error': 'name and objective are required'}), 400
        item = {'id': secrets.token_hex(4), 'name': name, 'objective': objective,
                'target': str(body.get('target') or '').strip(),
                'model': str(body.get('model') or '').strip()}
        items = _load_store('templates')
        items.insert(0, item)
        _save_store('templates', items)
        return jsonify(item)

    @app.delete('/api/templates/<item_id>')
    def templates_delete(item_id):
        items = [t for t in _load_store('templates') if t.get('id') != item_id]
        _save_store('templates', items)
        return jsonify({'ok': True})

    # ---------------------------------------------------------- knowledge ---
    @app.get('/api/knowledge')
    def knowledge_list():
        return jsonify({'knowledge': _load_store('knowledge')})

    @app.post('/api/knowledge')
    def knowledge_create():
        body = request.get_json(force=True, silent=True) or {}
        title = str(body.get('title') or '').strip()
        content = str(body.get('content') or '').strip()
        if not title or not content:
            return jsonify({'error': 'title and content are required'}), 400
        item = {'id': secrets.token_hex(4), 'title': title, 'content': content}
        items = _load_store('knowledge')
        items.insert(0, item)
        _save_store('knowledge', items)
        return jsonify(item)

    @app.delete('/api/knowledge/<item_id>')
    def knowledge_delete(item_id):
        items = [k for k in _load_store('knowledge') if k.get('id') != item_id]
        _save_store('knowledge', items)
        return jsonify({'ok': True})

    # ---------------------------------------------------------- resources ---
    @app.get('/api/resources')
    def resources_list():
        try:
            names = sorted(os.listdir(_resources_dir()))
        except OSError:
            names = []
        out = []
        for name in names:
            path = os.path.join(_resources_dir(), name)
            if os.path.isfile(path):
                out.append({'name': name, 'size': os.path.getsize(path), 'mtime': os.path.getmtime(path)})
        return jsonify({'resources': out})

    @app.post('/api/resources')
    def resources_upload():
        file = request.files.get('file')
        if not file or not file.filename:
            return jsonify({'error': 'no file given'}), 400
        name = secure_filename(file.filename)
        if not name:
            return jsonify({'error': 'invalid filename'}), 400
        os.makedirs(_resources_dir(), exist_ok=True)
        file.save(os.path.join(_resources_dir(), name))
        return jsonify({'name': name})

    @app.get('/api/resources/<path:filename>')
    def resources_download(filename):
        return send_from_directory(_resources_dir(), filename)

    @app.delete('/api/resources/<path:filename>')
    def resources_delete(filename):
        name = secure_filename(filename)
        path = os.path.join(_resources_dir(), name)
        if os.path.isfile(path):
            os.remove(path)
        return jsonify({'ok': True})

    @app.post('/api/start')
    def start():
        if runner.running:
            return jsonify({'error': 'a run is already active'}), 409
        body = request.get_json(force=True, silent=True) or {}
        engine = str(body.get('engine') or 'adaptix').strip().lower()
        if engine not in ('adaptix', 'opencode'):
            return jsonify({'error': 'unknown engine'}), 400
        instruction = str(body.get('instruction') or '').strip()
        target = str(body.get('target') or '').strip()
        if not instruction and engine == 'adaptix':
            return jsonify({'error': 'instruction is required'}), 400
        if not target and not body.get('resume'):
            return jsonify({'error': 'target is required'}), 400
        if not instruction:
            instruction = f'Authorized security assessment of {target}'
        if engine == 'opencode' and body.get('full_offensive'):
            host = urlsplit(target if '://' in target else 'http://' + target).hostname or ''
            if not body.get('authorized'):
                return jsonify({'error': 'full offensive requires the written-authorization confirmation'}), 400
            if str(body.get('confirm_target') or '').strip() != host:
                return jsonify({'error': f'type the target host "{host}" to confirm full offensive'}), 400
        knowledge_ids = body.get('knowledge_ids') or []
        if knowledge_ids:
            notes = [k for k in _load_store('knowledge') if k.get('id') in knowledge_ids]
            if notes:
                prefix = '\n\n'.join(f"[{n['title']}] {n['content']}" for n in notes)
                instruction = prefix + '\n\n' + instruction
        uid = _current_uid()
        if runner.owner_uid not in (None, uid):
            runner.view = _default_view()
        view = runner.view
        view.details = []
        view.external = {}
        view.target = [target] if target else view.target
        view.model = str(body.get('model') or view.model)
        view.engine = engine
        view.full_offensive = bool(body.get('full_offensive')) if engine == 'opencode' else False
        view.focus = str(body.get('focus') or '').strip()
        view.opencode_model = str(body.get('opencode_model') or '').strip()
        view.reviewer = body.get('reviewer', True) is not False
        view.external = {}
        runner.engine = engine
        resource_name = str(body.get('identity_resource') or '').strip()
        view.identity = os.path.join(_resources_dir(), secure_filename(resource_name)) if resource_name else str(body.get('identity') or view.identity)
        for key, attr in (('time_budget', 'time_budget'), ('tool_budget', 'tool_budget'),
                          ('token_budget', 'token_budget'), ('context_tokens', 'context_tokens')):
            if key in body:
                setattr(view, attr, None if body[key] in (None, 'unlimited') else int(body[key]))
        runner.resume_run_id = str(body.get('resume') or '') if engine == 'adaptix' else ''
        uid = _current_uid()
        runner.data_root = auth.user_dir(uid) if uid else None
        runner.provider_store = _provider_store()
        runner.owner_uid = uid
        runner.start(instruction, _data_root())
        return jsonify(_view_json(runner.view, runner.running))

    @app.post('/api/cancel')
    def cancel():
        uid = _current_uid()
        if runner.running and runner.owner_uid not in (None, uid):
            return jsonify({'error': 'a run owned by another account is active'}), 409
        runner.cancel()
        return jsonify({'ok': True})

    return app


def main(host='127.0.0.1', port=8420):
    app = create_app()
    # Resolve the worker interpreter now (real import probe, ~7s) so the operator's
    # first Start press does not pay for it on the request thread.
    Runner.warm_interpreter()
    print(f'ADAPTIX web UI: http://{host}:{port}')
    app.run(host=host, port=port, debug=False, threaded=True)


if __name__ == '__main__':
    main()
