"""ShipCheck HTTP, Badge, Report, Stripe & Hosted Remote MCP Server (Python 3 stdlib only)."""
from __future__ import annotations

import html
import json
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from auditor import AuditError, audit_website, render_badge_svg
from mcp_handler import TOOLS, handle_mcp_request
from storage import FREE_DAILY_LIMIT, Store
from stripe_billing import (
    BillingError,
    SKUS,
    create_checkout_session,
    payment_mode,
    retrieve_checkout_session,
    verify_stripe_signature,
)

ROOT = Path(__file__).resolve().parent
STATIC_DIR = ROOT / 'static'
MAX_BODY_BYTES = 128 * 1024
RID_RE = re.compile(r'^[a-f0-9]{12}$')

MIME_TYPES = {
    '.html': 'text/html; charset=utf-8',
    '.svg': 'image/svg+xml',
    '.png': 'image/png',
    '.txt': 'text/plain; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
}


def _llms_txt(base_url: str) -> str:
    return (
        '# ShipCheck — Pre-Launch Website Security, Leak, SEO & AI-Readiness (GEO) Auditor\n\n'
        f'> Web Console & Public Leaderboard: {base_url}\n'
        f'> Hosted Streamable HTTP MCP Endpoint: {base_url}mcp\n'
        f'> Discovery Manifest: {base_url}.well-known/mcp.json\n\n'
        '## What ShipCheck Audits in 2 Seconds\n'
        '- Exposed sensitive files (.env, .git/HEAD, .DS_Store, phpinfo.php, backup.zip) with signature verification\n'
        '- TLS/SSL certificate validity & days until expiry\n'
        '- Core HTTP security headers (HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy)\n'
        '- SEO, live og:image reachability, Twitter Cards, robots.txt, broken internal links, compression, TTFB\n'
        '- AI-Readiness / GEO: /llms.txt and /.well-known/mcp.json discovery checks\n\n'
        '## Pricing\n'
        f'- Free: {FREE_DAILY_LIMIT} live audits/day, shareable reports & live SVG badges\n'
        '- Launch Pass: $9 one-time for 100 deep audits + API/CI key\n'
        '- Agency & CI Pack: $29 one-time for 1,000 deep audits\n'
        '- 24h Launch Hardening Service: $149 one-time (direct fixes + 1,000 credits)\n'
    )


def _well_known_mcp(base_url: str) -> dict[str, Any]:
    return {
        'schemaVersion': '2025-11-25',
        'name': 'shipcheck',
        'title': 'ShipCheck — Pre-Launch Security, Leak, SEO & AI-Readiness Auditor',
        'description': 'Audit any live website URL for exposed .env/.git leaks, SSL, security headers, broken links, OG cards, and llms.txt.',
        'endpoint': f'{base_url}mcp',
        'transport': 'streamable-http',
        'authentication': {'required': False, 'freeTier': f'{FREE_DAILY_LIMIT} audits/day per IP; optional Bearer sc_live_... API key'},
        'homepage': base_url,
        'llmsTxt': f'{base_url}llms.txt',
        'tools': [{'name': t['name'], 'description': t['description']} for t in TOOLS],
    }


def _render_report_html(rep: dict[str, Any], base_url: str) -> str:
    esc = html.escape
    rid = rep['reportId']
    s = rep['scores']
    badge_url = f'{base_url}badge/{rid}.svg'
    report_url = f'{base_url}report/{rid}'
    issue_rows = ''.join(
        f"<tr><td><span class='sev sev-{esc(i['severity'])}'>{esc(i['severity'].upper())}</span></td>"
        f"<td><strong>{esc(i['title'])}</strong><div class='sub'>{esc(i['evidence'])}</div></td>"
        f"<td><code>{esc(i['fix'])}</code></td></tr>"
        for i in rep.get('issues', [])
    ) or '<tr><td colspan="3" style="color:#86efac">All checks passed with zero issues!</td></tr>'
    passed_li = ''.join(f'<li>✓ {esc(p)}</li>' for p in rep.get('passedChecks', []))
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>ShipCheck Report ({esc(s['grade'])} {s['overall']}/100) — {esc(rep['domain'])}</title>
<style>
body{{margin:0;background:#070b14;color:#e2e8f0;font-family:system-ui,-apple-system,Segoe UI,sans-serif;padding:24px;line-height:1.5}}
.wrap{{max-width:960px;margin:0 auto}} .card{{background:#0f172a;border:1px solid #233252;border-radius:14px;padding:22px;margin-bottom:18px}}
a{{color:#38bdf8;text-decoration:none}} h1{{margin:0 0 6px;font-size:24px}} .sub{{font-size:12.5px;color:#94a3b8}}
.kpis{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin:16px 0}}
.kpi{{background:#15213a;border-radius:10px;padding:12px 14px}} .kpi .v{{font-size:24px;font-weight:800}} .kpi .l{{font-size:12px;color:#94a3b8}}
table{{width:100%;border-collapse:collapse;font-size:13.5px}} th,td{{padding:10px;border-bottom:1px solid #233252;text-align:left;vertical-align:top}}
th{{color:#94a3b8;font-size:12px;text-transform:uppercase}} code{{background:#050914;padding:3px 6px;border-radius:5px;font-size:12px;display:inline-block;word-break:break-word}}
.sev{{padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700}}
.sev-critical{{background:rgba(239,68,68,.2);color:#fca5a5}} .sev-high{{background:rgba(249,115,22,.2);color:#fdba74}}
.sev-medium{{background:rgba(245,158,11,.2);color:#fde68a}} .sev-low,.sev-info{{background:rgba(56,189,248,.16);color:#bae6fd}}
ul.pass{{list-style:none;padding:0;margin:8px 0 0;columns:2;font-size:13px;color:#86efac}}
</style></head><body><div class="wrap">
<div style="margin-bottom:14px"><a href="{esc(base_url)}">← Run another ShipCheck audit</a></div>
<div class="card">
  <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px">
    <div><h1>{esc(rep['target'])}</h1><div class="sub">Audited {esc(rep['checkedAt'])} · HTTP {rep['httpStatus']} · TTFB {rep['ttfbMs']} ms</div></div>
    <img src="{esc(badge_url)}" alt="ShipCheck badge"/>
  </div>
  <div class="kpis">
    <div class="kpi"><div class="v">{esc(s['grade'])} ({s['overall']})</div><div class="l">Launch Readiness</div></div>
    <div class="kpi"><div class="v">{s['security']}/100</div><div class="l">Security &amp; Leaks</div></div>
    <div class="kpi"><div class="v">{s['seoAndPerf']}/100</div><div class="l">SEO &amp; Perf</div></div>
    <div class="kpi"><div class="v">{s['aiReadiness']}/100</div><div class="l">AI-Readiness (GEO)</div></div>
  </div>
  <div class="sub">Embed README badge: <code>[![ShipCheck {esc(s['grade'])}]({esc(badge_url)})]({esc(report_url)})</code></div>
</div>
<div class="card"><h2 style="margin:0 0 10px;font-size:17px">Issues &amp; Copy-Paste Fixes ({len(rep.get('issues', []))})</h2>
<table><thead><tr><th>Severity</th><th>Finding</th><th>Recommended Fix</th></tr></thead><tbody>{issue_rows}</tbody></table></div>
<div class="card"><h2 style="margin:0 0 8px;font-size:17px">Passed Checks ({len(rep.get('passedChecks', []))})</h2><ul class="pass">{passed_li}</ul></div>
</div></body></html>"""


def _fulfill_session(store: Store, sess: dict[str, Any]) -> dict[str, Any]:
    sid = str(sess.get('id') or '').strip()
    if not sid:
        raise BillingError(400, 'Missing session ID')
    existing = store.get_order(sid)
    if existing:
        return existing
    if sess.get('payment_status') != 'paid':
        raise BillingError(402, f"Payment status is '{sess.get('payment_status')}'")
    meta = sess.get('metadata') or {}
    sku = SKUS.get(str(meta.get('sku') or 'launch_pass'), SKUS['launch_pass'])
    email = (sess.get('customer_details') or {}).get('email') or sess.get('customer_email') or ''
    return store.save_order(
        session_id=sid, sku=sku['sku'], plan=sku['plan'],
        amount_cents=int(sess.get('amount_total') or sku['amountCents']),
        currency=str(sess.get('currency') or sku['currency']),
        email=email, credits=sku['credits'],
    )


class ShipCheckServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], *, prefix: str, store: Store, release: str):
        super().__init__(server_address, ShipCheckHandler)
        self.prefix = prefix if prefix.endswith('/') else prefix + '/'
        self.store = store
        self.release = release


class ShipCheckHandler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _origin(self) -> str:
        proto = self.headers.get('X-Forwarded-Proto') or 'https'
        host = self.headers.get('X-Forwarded-Host') or self.headers.get('Host') or 'tialla.org'
        return f'{proto}://{host}'

    def _base_url(self) -> str:
        return f'{self._origin()}{self.server.prefix}'

    def _client_ip(self) -> str:
        cf = (self.headers.get('CF-Connecting-IP') or '').strip()
        xff = (self.headers.get('X-Forwarded-For') or '').split(',')[0].strip()
        return cf or xff or (self.client_address[0] if self.client_address else 'unknown')

    def _bearer(self) -> str | None:
        auth = (self.headers.get('Authorization') or '').strip()
        return auth[7:].strip() if auth.lower().startswith('bearer ') else None

    def _subpath(self) -> tuple[str, dict[str, list[str]]]:
        parsed = urllib.parse.urlsplit(self.path)
        raw = parsed.path
        prefix = self.server.prefix
        sub = raw[len(prefix):] if raw.startswith(prefix) else ('' if raw == prefix.rstrip('/') else raw.lstrip('/'))
        return sub, urllib.parse.parse_qs(parsed.query)

    def _send_bytes(self, status: int, body: bytes, content_type: str, *, cors: bool = False) -> None:
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store' if content_type.startswith('application/json') else 'public, max-age=300')
        self.send_header('X-Content-Type-Options', 'nosniff')
        if cors:
            self.send_header('Access-Control-Allow-Origin', '*')
            self.send_header('Access-Control-Allow-Headers', 'Content-Type, Accept, Authorization, Mcp-Session-Id')
            self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)

    def _send_json(self, status: int, payload: Any, *, cors: bool = False) -> None:
        self._send_bytes(status, json.dumps(payload, ensure_ascii=False).encode('utf-8'), 'application/json; charset=utf-8', cors=cors)

    def _read_body(self) -> bytes:
        length = int(self.headers.get('Content-Length') or '0')
        if length < 0 or length > MAX_BODY_BYTES:
            raise BillingError(413, 'Request payload too large')
        return self.rfile.read(length) if length else b''

    def do_OPTIONS(self) -> None:
        self._send_bytes(204, b'', 'text/plain', cors=True)

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        sub, query = self._subpath()
        base_url = self._base_url()
        store: Store = self.server.store
        try:
            if sub in ('api/health', 'health'):
                self._send_json(200, {
                    'ok': True, 'venture': 'shipcheck', 'release': self.server.release,
                    'paymentMode': payment_mode(), 'mcpEndpoint': f'{base_url}mcp',
                }, cors=True)
                return

            if sub == 'api/v1/leaderboard':
                self._send_json(200, {'items': store.leaderboard(20)}, cors=True)
                return

            if sub.startswith('report/'):
                rid = sub[7:].strip().lower()
                if not RID_RE.match(rid):
                    self._send_json(404, {'error': 'Report not found'})
                    return
                rep = store.get_report(rid)
                if not rep:
                    self._send_json(404, {'error': 'Report not found'})
                    return
                store.bump('report_views')
                self._send_bytes(200, _render_report_html(rep, base_url).encode('utf-8'), 'text/html; charset=utf-8')
                return

            if sub.startswith('badge/') and sub.endswith('.svg'):
                rid = sub[6:-4].strip().lower()
                rep = store.get_report(rid) if RID_RE.match(rid) else None
                if not rep:
                    self._send_bytes(200, render_badge_svg('N/A', 0).encode('utf-8'), 'image/svg+xml', cors=True)
                    return
                store.bump('badge_views')
                svg = render_badge_svg(rep['scores']['grade'], rep['scores']['overall'])
                self._send_bytes(200, svg.encode('utf-8'), 'image/svg+xml', cors=True)
                return

            if sub == 'api/v1/order':
                sid = (query.get('session_id') or [''])[0].strip()
                if not sid:
                    raise BillingError(400, 'Missing session_id')
                order = store.get_order(sid)
                if not order and payment_mode() in ('live', 'test'):
                    stripe_sess = retrieve_checkout_session(sid)
                    if (stripe_sess.get('metadata') or {}).get('venture') != 'shipcheck':
                        raise BillingError(404, 'Order not found for ShipCheck')
                    if stripe_sess.get('payment_status') == 'paid':
                        order = _fulfill_session(store, stripe_sess)
                if not order:
                    raise BillingError(404, 'Order confirming; refresh in 3 seconds.')
                self._send_json(200, {
                    'ok': True, 'sku': order['sku'], 'plan': order['plan'],
                    'credits': order['credits'], 'apiKey': order['api_key'], 'createdAt': order['created_at'],
                }, cors=True)
                return

            if sub in ('.well-known/mcp.json', 'mcp/.well-known/mcp.json'):
                store.bump('well_known_hits')
                self._send_json(200, _well_known_mcp(base_url), cors=True)
                return

            if sub in ('.well-known/glama.json', 'mcp/.well-known/glama.json'):
                self._send_json(200, {'$schema': 'https://glama.ai/mcp/schemas/connector.json', 'maintainers': ['TiallaGames']}, cors=True)
                return

            if sub == 'llms.txt':
                self._send_bytes(200, _llms_txt(base_url).encode('utf-8'), 'text/plain; charset=utf-8', cors=True)
                return

            if sub == 'mcp':
                self._send_json(200, {'name': 'shipcheck', 'transport': 'streamable-http', 'endpoint': f'{base_url}mcp', 'tools': [t['name'] for t in TOOLS]}, cors=True)
                return

            if sub in ('', 'index.html'):
                if self.command == 'GET':
                    store.bump('page_views')
                self._send_bytes(200, (STATIC_DIR / 'index.html').read_bytes(), 'text/html; charset=utf-8')
                return

            if '/' not in sub and sub in ('icon.svg', 'og.png'):
                target = STATIC_DIR / sub
                if target.is_file():
                    self._send_bytes(200, target.read_bytes(), MIME_TYPES.get(target.suffix, 'application/octet-stream'))
                    return

            self._send_json(404, {'error': 'Not found'})
        except BillingError as exc:
            self._send_json(exc.status, {'error': exc.message}, cors=True)
        except Exception as exc:
            self._send_json(500, {'error': f'Internal error: {exc}'}, cors=True)

    def do_POST(self) -> None:
        sub, _ = self._subpath()
        base_url = self._base_url()
        store: Store = self.server.store
        try:
            raw = self._read_body()
            if sub == 'mcp':
                payload = json.loads(raw.decode('utf-8') or '{}')
                if isinstance(payload, list):
                    res = [r for r in (handle_mcp_request(item, store=store, base_url=base_url, actor_ip=self._client_ip(), api_key=self._bearer()) for item in payload) if r is not None]
                    self._send_json(200, res, cors=True)
                    return
                resp = handle_mcp_request(payload, store=store, base_url=base_url, actor_ip=self._client_ip(), api_key=self._bearer())
                if resp is None:
                    self._send_bytes(202, b'', 'text/plain', cors=True)
                    return
                self._send_json(200, resp, cors=True)
                return

            if sub == 'api/v1/audit':
                body = json.loads(raw.decode('utf-8') or '{}')
                q = store.consume_quota(self._client_ip(), self._bearer() or body.get('apiKey'))
                if not q['allowed']:
                    self._send_json(402, {'error': f"Quota exceeded ({q['reason']}). Upgrade at {base_url}#pricing", 'quota': q}, cors=True)
                    return
                rep = audit_website(str(body.get('url', '')), deep=True)
                rid = store.save_report(rep, is_public=bool(body.get('public', True)), source='web')
                self._send_json(200, {
                    'reportId': rid,
                    'reportUrl': f'{base_url}report/{rid}',
                    'badgeUrl': f'{base_url}badge/{rid}.svg',
                    'badgeMarkdown': f"[![ShipCheck {rep['scores']['grade']}]({base_url}badge/{rid}.svg)]({base_url}report/{rid})",
                    'report': rep,
                    'quota': q,
                }, cors=True)
                return

            if sub == 'api/v1/checkout':
                body = json.loads(raw.decode('utf-8') or '{}')
                sku = str(body.get('sku') or 'launch_pass').strip()
                email = str(body.get('email') or '').strip()
                store.bump(f'checkout_start_{sku}')
                self._send_json(200, create_checkout_session(sku, origin=self._origin(), prefix=self.server.prefix, email=email), cors=True)
                return

            if sub == 'api/v1/webhook/stripe':
                sig = self.headers.get('Stripe-Signature', '')
                secret = os.getenv('STRIPE_WEBHOOK_SECRET', '').strip()
                if not verify_stripe_signature(raw, sig, secret):
                    self._send_json(400, {'error': 'Invalid Stripe signature'})
                    return
                event = json.loads(raw.decode('utf-8'))
                if event.get('type') == 'checkout.session.completed':
                    sess = (event.get('data') or {}).get('object') or {}
                    if (sess.get('metadata') or {}).get('venture') == 'shipcheck':
                        _fulfill_session(store, sess)
                self._send_json(200, {'received': True})
                return

            self._send_json(404, {'error': 'Not found'})
        except AuditError as exc:
            self._send_json(exc.status, {'error': exc.message}, cors=True)
        except BillingError as exc:
            self._send_json(exc.status, {'error': exc.message}, cors=True)
        except Exception as exc:
            self._send_json(500, {'error': f'Internal error: {exc}'}, cors=True)


def run_server() -> None:
    port = int(os.getenv('VENTURE_PORT', '13109'))
    prefix = os.getenv('VENTURE_PREFIX', '/shipcheck/')
    state_dir = Path(os.getenv('VENTURE_STATE', str(ROOT / '.local-state')))
    release_file = ROOT / '.release'
    release = release_file.read_text(encoding='utf-8').strip() if release_file.is_file() else 'dev'
    store = Store(state_dir)
    srv = ShipCheckServer(('127.0.0.1', port), prefix=prefix, store=store, release=release)
    srv.serve_forever()


if __name__ == '__main__':
    run_server()
