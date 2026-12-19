"""SQLite WAL storage for ShipCheck reports, paid API keys, per-IP free quota & metrics."""
from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import json
import os
import secrets
import sqlite3
import threading
from pathlib import Path
from typing import Any

FREE_DAILY_LIMIT = 10


def _h(val: str) -> str:
    return hashlib.sha256(val.encode('utf-8')).hexdigest()


def _utc_day() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%d')


class Store:
    def __init__(self, state_dir: str | Path):
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.state_dir / 'shipcheck.db'
        self.metrics_path = self.state_dir / 'metrics.json'
        self._lock = threading.Lock()
        self._init_db()

    @contextlib.contextmanager
    def _connect(self):
        conn = sqlite3.connect(self.db_path, timeout=15)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute('PRAGMA journal_mode=WAL')
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS reports (
                    id TEXT PRIMARY KEY,
                    target TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    grade TEXT NOT NULL,
                    overall INTEGER NOT NULL,
                    security INTEGER NOT NULL,
                    seo_perf INTEGER NOT NULL,
                    ai_readiness INTEGER NOT NULL,
                    is_public INTEGER NOT NULL DEFAULT 1,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS orders (
                    session_id TEXT PRIMARY KEY,
                    sku TEXT NOT NULL,
                    plan TEXT NOT NULL,
                    amount_cents INTEGER NOT NULL,
                    currency TEXT NOT NULL,
                    email TEXT NOT NULL,
                    api_key TEXT NOT NULL,
                    key_hash TEXT NOT NULL,
                    credits INTEGER NOT NULL,
                    used INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS daily_quota (
                    day TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    used INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (day, actor)
                );
                CREATE TABLE IF NOT EXISTS events (
                    day TEXT NOT NULL,
                    metric TEXT NOT NULL,
                    count INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (day, metric)
                );
                """
            )
        self._flush_metrics()

    def bump(self, metric: str, delta: int = 1) -> None:
        day = _utc_day()
        with self._lock, self._connect() as conn:
            conn.execute(
                'INSERT INTO events(day, metric, count) VALUES (?, ?, ?) '
                'ON CONFLICT(day, metric) DO UPDATE SET count = count + excluded.count',
                (day, metric, delta),
            )
        self._flush_metrics()

    def consume_quota(self, actor_ip: str, api_key: str | None = None) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            if api_key and api_key.strip():
                kh = _h(api_key.strip())
                row = conn.execute('SELECT * FROM orders WHERE key_hash = ?', (kh,)).fetchone()
                if not row:
                    return {'allowed': False, 'reason': 'invalid_api_key', 'remaining': 0}
                if row['credits'] <= 0:
                    return {'allowed': False, 'reason': 'credits_exhausted', 'remaining': 0}
                conn.execute('UPDATE orders SET credits = credits - 1, used = used + 1 WHERE key_hash = ?', (kh,))
                return {'allowed': True, 'tier': row['plan'], 'remaining': row['credits'] - 1}
            day = _utc_day()
            ah = _h(actor_ip or 'unknown')
            row = conn.execute('SELECT used FROM daily_quota WHERE day = ? AND actor = ?', (day, ah)).fetchone()
            used = row['used'] if row else 0
            if used >= FREE_DAILY_LIMIT:
                return {'allowed': False, 'reason': 'free_quota_exceeded', 'remaining': 0, 'limit': FREE_DAILY_LIMIT}
            conn.execute(
                'INSERT INTO daily_quota(day, actor, used) VALUES (?, ?, 1) '
                'ON CONFLICT(day, actor) DO UPDATE SET used = used + 1',
                (day, ah),
            )
            return {'allowed': True, 'tier': 'free', 'remaining': FREE_DAILY_LIMIT - (used + 1), 'limit': FREE_DAILY_LIMIT}

    def save_report(self, report: dict[str, Any], *, is_public: bool = True, source: str = 'web') -> str:
        rid = secrets.token_hex(6)
        now_iso = dt.datetime.now(dt.timezone.utc).isoformat()
        scores = report['scores']
        payload = {**report, 'reportId': rid, 'isPublic': is_public}
        with self._lock, self._connect() as conn:
            conn.execute(
                'INSERT INTO reports(id, target, domain, grade, overall, security, seo_perf, ai_readiness, is_public, payload_json, created_at) '
                'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                (
                    rid, report['target'], report.get('domain') or '', scores['grade'], scores['overall'],
                    scores['security'], scores['seoAndPerf'], scores['aiReadiness'],
                    1 if is_public else 0, json.dumps(payload, ensure_ascii=False), now_iso,
                ),
            )
        self.bump(f'audits_{source}')
        self.bump('audits_total')
        return rid

    def get_report(self, rid: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute('SELECT payload_json FROM reports WHERE id = ?', (rid,)).fetchone()
            return json.loads(row['payload_json']) if row else None

    def leaderboard(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                'SELECT id, target, domain, grade, overall, security, seo_perf, ai_readiness, created_at '
                'FROM reports WHERE is_public = 1 ORDER BY created_at DESC LIMIT ?',
                (limit,),
            ).fetchall()
        seen = set()
        out = []
        for r in rows:
            if r['domain'] in seen:
                continue
            seen.add(r['domain'])
            out.append({
                'reportId': r['id'], 'target': r['target'], 'domain': r['domain'],
                'grade': r['grade'], 'overall': r['overall'], 'security': r['security'],
                'seoAndPerf': r['seo_perf'], 'aiReadiness': r['ai_readiness'], 'createdAt': r['created_at'],
            })
        return out

    def save_order(self, *, session_id: str, sku: str, plan: str, amount_cents: int, currency: str, email: str, credits: int) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            existing = conn.execute('SELECT * FROM orders WHERE session_id = ?', (session_id,)).fetchone()
            if existing:
                return dict(existing)
            key = 'sc_live_' + secrets.token_urlsafe(24)
            now_iso = dt.datetime.now(dt.timezone.utc).isoformat()
            conn.execute(
                'INSERT INTO orders(session_id, sku, plan, amount_cents, currency, email, api_key, key_hash, credits, used, created_at) '
                'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)',
                (session_id, sku, plan, amount_cents, currency, email, key, _h(key), credits, now_iso),
            )
            row = conn.execute('SELECT * FROM orders WHERE session_id = ?', (session_id,)).fetchone()
        self.bump('paid_orders')
        return dict(row)

    def get_order(self, session_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute('SELECT * FROM orders WHERE session_id = ?', (session_id,)).fetchone()
            return dict(row) if row else None

    def summary(self) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            o = conn.execute('SELECT COUNT(*) AS cnt, COALESCE(SUM(amount_cents),0) AS vol FROM orders').fetchone()
            r = conn.execute('SELECT COUNT(*) AS cnt FROM reports').fetchone()
            rows = conn.execute('SELECT day, metric, count FROM events ORDER BY day DESC LIMIT 120').fetchall()
        days: dict[str, dict[str, int]] = {}
        for row in rows:
            days.setdefault(row['day'], {})[row['metric']] = int(row['count'])
        return {
            'updatedAt': dt.datetime.now(dt.timezone.utc).isoformat(),
            'totalReports': int(r['cnt']),
            'paidOrders': int(o['cnt']),
            'paidVolumeCents': int(o['vol']),
            'daysUTC': days,
        }

    def _flush_metrics(self) -> None:
        try:
            tmp = self.metrics_path.with_suffix('.tmp')
            tmp.write_text(json.dumps(self.summary(), indent=2) + '\n', encoding='utf-8')
            os.replace(tmp, self.metrics_path)
        except OSError:
            pass
