"""Accounts for the ADAPTIX web UI.

A small SQLite store (``work/web_data/users.db``) holds one row per registered
operator. Pages and API routes are gated by a Flask session; data that used to
be global (artifacts, provider tokens, templates/resources/knowledge) is moved
under ``work/users/<id>/`` so two accounts never see each other's work.

Passwords are salted hashes (werkzeug), never stored or logged in clear text.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import sqlite3
import time
from pathlib import Path

from werkzeug.security import check_password_hash, generate_password_hash

from src.adaptix.config import ROOT

DATA_DIR = ROOT / 'work' / 'web_data'
DB_PATH = DATA_DIR / 'users.db'
USERS_DIR = ROOT / 'work' / 'users'
SECRET_PATH = DATA_DIR / 'session.key'

USERNAME_RE = re.compile(r'^[A-Za-z0-9_.-]{3,32}$')
MIN_PASSWORD = 8

# Files/dirs the single-operator build wrote into work/web_data. The first
# account inherits them so existing flows, templates and keys are not lost.
_LEGACY_FILES = (
    'provider_tokens.json', 'templates.json', 'knowledge.json', 'settings.json',
    'flow_titles.json', 'flow_favorites.json', 'flow_groups.json', 'finding_marks.json',
)
_LEGACY_DIRS = ('resources',)


def _ensure_data_dir() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)


def _connect() -> sqlite3.Connection:
    _ensure_data_dir()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with _connect() as conn:
        conn.execute(
            'CREATE TABLE IF NOT EXISTS users ('
            'id INTEGER PRIMARY KEY AUTOINCREMENT,'
            'username TEXT NOT NULL UNIQUE COLLATE NOCASE,'
            'password_hash TEXT NOT NULL,'
            'created_at REAL NOT NULL)'
        )
        conn.commit()
    try:
        os.chmod(DB_PATH, 0o600)
    except OSError:
        pass


def user_dir(user_id) -> Path:
    return USERS_DIR / str(int(user_id))


def scans_dir(user_id) -> Path:
    return user_dir(user_id) / 'artifacts' / 'scans'


def web_data_dir(user_id) -> Path:
    return user_dir(user_id) / 'web_data'


def resources_dir(user_id) -> Path:
    return web_data_dir(user_id) / 'resources'


def provider_store(user_id) -> Path:
    return web_data_dir(user_id) / 'provider_tokens.json'


def ensure_user_dirs(user_id) -> Path:
    root = user_dir(user_id)
    for path in (root / 'artifacts' / 'scans', web_data_dir(user_id) / 'resources'):
        path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(root, 0o700)
    except OSError:
        pass
    return root


def _row_to_dict(row) -> dict | None:
    if row is None:
        return None
    return {'id': int(row['id']), 'username': str(row['username']),
            'created_at': float(row['created_at'])}


def get_user(user_id) -> dict | None:
    try:
        with _connect() as conn:
            row = conn.execute('SELECT * FROM users WHERE id = ?', (int(user_id),)).fetchone()
    except sqlite3.Error:
        return None
    return _row_to_dict(row)


def user_count() -> int:
    try:
        with _connect() as conn:
            return int(conn.execute('SELECT COUNT(*) FROM users').fetchone()[0])
    except (sqlite3.Error, TypeError):
        return 0


def create_user(username: str, password: str) -> dict:
    name = str(username or '').strip()
    secret = str(password or '')
    if not USERNAME_RE.match(name):
        raise ValueError('username 3-32 karakter: huruf, angka, titik, garis bawah, strip')
    if len(secret) < MIN_PASSWORD:
        raise ValueError(f'password minimal {MIN_PASSWORD} karakter')
    init_db()
    first = user_count() == 0
    password_hash = generate_password_hash(secret)
    try:
        with _connect() as conn:
            cur = conn.execute(
                'INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)',
                (name, password_hash, time.time()))
            conn.commit()
            user_id = int(cur.lastrowid)
    except sqlite3.IntegrityError:
        raise ValueError('username sudah dipakai')
    ensure_user_dirs(user_id)
    if first:
        migrate_legacy(user_id)
    return {'id': user_id, 'username': name, 'first': first}


def verify(username: str, password: str) -> dict | None:
    name = str(username or '').strip()
    secret = str(password or '')
    if not name or not secret:
        return None
    try:
        with _connect() as conn:
            row = conn.execute('SELECT * FROM users WHERE username = ?', (name,)).fetchone()
    except sqlite3.Error:
        return None
    if row is None or not check_password_hash(row['password_hash'], secret):
        return None
    user = _row_to_dict(row)
    ensure_user_dirs(user['id'])
    return user


def session_secret() -> bytes:
    """Stable signing key for Flask sessions, generated once and persisted."""
    _ensure_data_dir()
    try:
        raw = SECRET_PATH.read_bytes()
        if raw:
            return raw
    except OSError:
        pass
    raw = secrets.token_bytes(48)
    fd = os.open(SECRET_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'wb') as handle:
        handle.write(raw)
    return raw


def migrate_legacy(user_id) -> None:
    """Give the first account the single-operator artifacts, keys and stores."""
    root = ensure_user_dirs(user_id)
    # Artifacts: move the old shared scans tree into the first account.
    legacy_artifacts = ROOT / 'artifacts'
    target_artifacts = root / 'artifacts'
    if legacy_artifacts.is_dir() and not any(target_artifacts.glob('scans/*')):
        for child in legacy_artifacts.iterdir():
            if child.name == 'scans':
                (target_artifacts / 'scans').mkdir(parents=True, exist_ok=True)
                for scan in child.iterdir():
                    dest = target_artifacts / 'scans' / scan.name
                    if not dest.exists():
                        try:
                            shutil.copytree(scan, dest)
                        except OSError:
                            pass
            else:
                dest = target_artifacts / child.name
                if not dest.exists():
                    try:
                        if child.is_dir():
                            shutil.copytree(child, dest)
                        else:
                            shutil.copy2(child, dest)
                    except OSError:
                        pass
    # Provider tokens + the UI stores.
    target_web = web_data_dir(user_id)
    target_web.mkdir(parents=True, exist_ok=True)
    for name in _LEGACY_FILES:
        src = DATA_DIR / name
        dst = target_web / name
        if src.is_file() and not dst.exists():
            try:
                shutil.copy2(src, dst)
            except OSError:
                pass
    for name in _LEGACY_DIRS:
        src = DATA_DIR / name
        dst = target_web / name
        if src.is_dir() and not dst.exists():
            try:
                shutil.copytree(src, dst)
            except OSError:
                pass
