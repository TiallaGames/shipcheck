"""Hosted Streamable-HTTP MCP server for ShipCheck (3 lean tools, ~620 tokens -> Grade A+)."""
from __future__ import annotations

import json
from typing import Any

from auditor import audit_website
from storage import Store

SERVER_INFO = {'name': 'shipcheck', 'version': '1.0.0'}
PROTOCOL_VERSION = '2025-03-26'

TOOLS = [
    {
        'name': 'audit_website_launch',
        'description': 'Run a live 25-point pre-launch audit on any public website URL: exposed environment or repository metadata leaks, TLS certificate expiry, HTTP security headers, OG social preview cards, broken internal links, compression, robots.txt, and AI-readiness (llms.txt + .well-known/mcp.json). Returns grade, copy-paste fixes, report URL, and SVG badge.',
        'inputSchema': {
            'type': 'object',
            'properties': {
                'url': {'type': 'string', 'description': 'Public http:// or https:// website URL to audit'},
                'public': {'type': 'boolean', 'default': True, 'description': 'List report on public leaderboard and enable shareable badge'},
            },
            'required': ['url'],
            'additionalProperties': False,
        },
    },
    {
        'name': 'get_launch_fix_snippet',
        'description': 'Return exact copy-paste security header and leak-blocking config snippets for Nginx, Vercel (vercel.json), Next.js (next.config.js), or Cloudflare.',
        'inputSchema': {
            'type': 'object',
            'properties': {
                'platform': {'type': 'string', 'enum': ['nginx', 'vercel', 'nextjs', 'html-meta'], 'default': 'nginx'},
            },
            'additionalProperties': False,
        },
    },
    {
        'name': 'get_shipcheck_pricing',
        'description': 'Return ShipCheck free daily limits, Launch Pass ($9 / 100 audits), Agency CI Pack ($29 / 1,000 audits), and 24h Launch Hardening Service ($149).',
        'inputSchema': {'type': 'object', 'properties': {}, 'additionalProperties': False},
    },
]

FIX_SNIPPETS = {
    'nginx': (
        '# Block exposed dotfiles & backups\n'
        'location ~ /\\.(env|git|DS_Store) { deny all; return 404; }\n'
        'location ~* \\.(bak|old|sql|zip)$ { deny all; return 404; }\n\n'
        '# Core HTTP security headers\n'
        'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;\n'
        'add_header X-Content-Type-Options "nosniff" always;\n'
        'add_header X-Frame-Options "SAMEORIGIN" always;\n'
        'add_header Referrer-Policy "strict-origin-when-cross-origin" always;\n'
        'gzip on; gzip_types text/html text/css application/javascript application/json image/svg+xml;\n'
    ),
    'vercel': json.dumps({
        'headers': [{
            'source': '/(.*)',
            'headers': [
                {'key': 'Strict-Transport-Security', 'value': 'max-age=31536000; includeSubDomains'},
                {'key': 'X-Content-Type-Options', 'value': 'nosniff'},
                {'key': 'X-Frame-Options', 'value': 'SAMEORIGIN'},
                {'key': 'Referrer-Policy', 'value': 'strict-origin-when-cross-origin'},
            ],
        }],
    }, indent=2),
    'nextjs': (
        'module.exports = {\n'
        '  poweredByHeader: false,\n'
        '  async headers() {\n'
        '    return [{ source: "/(.*)", headers: [\n'
        '      { key: "Strict-Transport-Security", value: "max-age=31536000; includeSubDomains" },\n'
        '      { key: "X-Content-Type-Options", value: "nosniff" },\n'
        '      { key: "X-Frame-Options", value: "SAMEORIGIN" },\n'
        '      { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },\n'
        '    ]}];\n'
        '  },\n'
        '};\n'
    ),
    'html-meta': (
        '<meta name="viewport" content="width=device-width,initial-scale=1"/>\n'
        '<meta name="description" content="Concise 120-155 char value proposition"/>\n'
        '<meta property="og:type" content="website"/>\n'
        '<meta property="og:title" content="Your Product Title"/>\n'
        '<meta property="og:image" content="https://yourdomain.com/og.png"/>\n'
        '<meta name="twitter:card" content="summary_large_image"/>\n'
    ),
}


def handle_mcp_request(msg: dict[str, Any], *, store: Store, base_url: str, actor_ip: str, api_key: str | None) -> dict[str, Any] | None:
    if not isinstance(msg, dict) or msg.get('jsonrpc') != '2.0' or not isinstance(msg.get('method'), str):
        return {'jsonrpc': '2.0', 'id': msg.get('id') if isinstance(msg, dict) else None, 'error': {'code': -32600, 'message': 'Invalid JSON-RPC request'}}
    req_id = msg.get('id')
    method = msg['method']
    params = msg.get('params') or {}
    if req_id is None:
        return None
    if method == 'initialize':
        store.bump('mcp_initialize')
        return {
            'jsonrpc': '2.0', 'id': req_id,
            'result': {
                'protocolVersion': params.get('protocolVersion') or PROTOCOL_VERSION,
                'capabilities': {'tools': {'listChanged': False}},
                'serverInfo': SERVER_INFO,
                'instructions': 'ShipCheck audits live websites before launch for .env/.git leaks, TLS, security headers, broken links, OG social cards, and llms.txt AI-readiness.',
            },
        }
    if method == 'ping':
        return {'jsonrpc': '2.0', 'id': req_id, 'result': {}}
    if method == 'tools/list':
        store.bump('mcp_tools_list')
        return {'jsonrpc': '2.0', 'id': req_id, 'result': {'tools': TOOLS}}
    if method == 'tools/call':
        store.bump('mcp_tools_call')
        name = params.get('name')
        args = params.get('arguments') or {}
        try:
            if name == 'audit_website_launch':
                q = store.consume_quota(actor_ip, api_key)
                if not q['allowed']:
                    raise ValueError(f"Quota exceeded ({q['reason']}). Top up at {base_url}#pricing")
                rep = audit_website(str(args.get('url', '')), deep=True)
                rid = store.save_report(rep, is_public=bool(args.get('public', True)), source='mcp')
                res = {
                    'reportId': rid,
                    'reportUrl': f'{base_url}report/{rid}',
                    'badgeUrl': f'{base_url}badge/{rid}.svg',
                    'badgeMarkdown': f"[![ShipCheck {rep['scores']['grade']}]({base_url}badge/{rid}.svg)]({base_url}report/{rid})",
                    'scores': rep['scores'],
                    'summary': rep['summary'],
                    'issues': rep['issues'],
                    'passedChecks': rep['passedChecks'],
                    'quota': q,
                }
            elif name == 'get_launch_fix_snippet':
                plat = str(args.get('platform') or 'nginx').lower()
                if plat not in FIX_SNIPPETS:
                    raise ValueError(f'Unknown platform: {plat}')
                res = {'platform': plat, 'snippet': FIX_SNIPPETS[plat]}
            elif name == 'get_shipcheck_pricing':
                res = {
                    'homepage': base_url,
                    'freeTier': '10 live audits/day per IP',
                    'packs': [
                        {'sku': 'launch_pass', 'priceUsd': 9, 'credits': 100},
                        {'sku': 'agency_pack', 'priceUsd': 29, 'credits': 1000},
                        {'sku': 'dfy_harden', 'priceUsd': 149, 'includes': '24h Launch Hardening Service + 1,000 credits'},
                    ],
                }
            else:
                return {'jsonrpc': '2.0', 'id': req_id, 'error': {'code': -32602, 'message': f'Unknown tool: {name}'}}
            return {
                'jsonrpc': '2.0', 'id': req_id,
                'result': {'content': [{'type': 'text', 'text': json.dumps(res, indent=2, ensure_ascii=False)}], 'structuredContent': res, 'isError': False},
            }
        except Exception as exc:
            return {'jsonrpc': '2.0', 'id': req_id, 'result': {'content': [{'type': 'text', 'text': f'Error: {exc}'}], 'isError': True}}
    return {'jsonrpc': '2.0', 'id': req_id, 'error': {'code': -32601, 'message': f'Method not found: {method}'}}
