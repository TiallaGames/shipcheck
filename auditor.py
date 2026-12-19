"""SSRF-hardened 25-point live website launch auditor (Python 3 stdlib only, zero deps)."""
from __future__ import annotations

import datetime as dt
import gzip
import hashlib
import ipaddress
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from html.parser import HTMLParser
from typing import Any


class AuditError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def _assert_public_host(hostname: str, port: int) -> None:
    host = (hostname or '').strip().lower()
    if not host or host in ('localhost', 'localhost.localdomain') or host.endswith(('.local', '.internal', '.localhost')):
        raise AuditError(400, 'Private or localhost hostnames are blocked')
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise AuditError(400, f'DNS resolution failed for {host}: {exc}')
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            raise AuditError(400, f'Blocked non-public IP address: {ip}')


def normalize_url(raw: str) -> str:
    val = (raw or '').strip()
    if not val:
        raise AuditError(400, 'URL is required')
    if not re.match(r'^https?://', val, re.IGNORECASE):
        val = 'https://' + val
    parsed = urllib.parse.urlparse(val)
    if parsed.scheme not in ('http', 'https') or not parsed.hostname:
        raise AuditError(400, 'Provide a valid public http:// or https:// URL')
    port = parsed.port or (443 if parsed.scheme == 'https' else 80)
    _assert_public_host(parsed.hostname, port)
    return val


def _http_fetch(url: str, *, method: str = 'GET', timeout: int = 10, max_bytes: int = 512 * 1024) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(url)
    _assert_public_host(parsed.hostname or '', parsed.port or (443 if parsed.scheme == 'https' else 80))
    req = urllib.request.Request(
        url,
        method=method,
        headers={
            'User-Agent': 'ShipCheck-Auditor/1.0 (+https://tialla.org/shipcheck/)',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Encoding': 'gzip, deflate',
        },
    )
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(max_bytes) if method != 'HEAD' else b''
            ms = round((time.perf_counter() - t0) * 1000)
            headers = {k.lower(): v for k, v in resp.headers.items()}
            body = _decompress(raw, headers.get('content-encoding', ''))
            return {
                'ok': True, 'status': resp.status, 'finalUrl': resp.geturl(),
                'headers': headers, 'body': body, 'rawBytes': len(raw), 'ttfbMs': ms,
            }
    except urllib.error.HTTPError as exc:
        ms = round((time.perf_counter() - t0) * 1000)
        raw = exc.read(32 * 1024) if method != 'HEAD' else b''
        headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        return {
            'ok': False, 'status': exc.code, 'finalUrl': url,
            'headers': headers, 'body': _decompress(raw, headers.get('content-encoding', '')),
            'rawBytes': len(raw), 'ttfbMs': ms,
        }
    except Exception as exc:
        return {'ok': False, 'status': 0, 'finalUrl': url, 'headers': {}, 'body': b'', 'rawBytes': 0, 'ttfbMs': 0, 'error': str(exc)}


def _decompress(raw: bytes, encoding: str) -> bytes:
    enc = (encoding or '').lower()
    try:
        if 'gzip' in enc:
            return gzip.decompress(raw)
        if 'deflate' in enc:
            return zlib.decompress(raw)
    except Exception:
        return raw
    return raw


class _HtmlInspector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.in_title = False
        self.title = ''
        self.metas: dict[str, str] = {}
        self.canonical = ''
        self.links: list[str] = []
        self.mixed_assets: list[str] = []
        self.h1_count = 0
        self.has_viewport = False
        self.has_jsonld = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        d = {k.lower(): (v or '').strip() for k, v in attrs}
        if t == 'title':
            self.in_title = True
        elif t == 'h1':
            self.h1_count += 1
        elif t == 'meta':
            key = (d.get('name') or d.get('property') or '').lower()
            val = d.get('content', '')
            if key:
                self.metas[key] = val
            if key == 'viewport' and val:
                self.has_viewport = True
        elif t == 'link':
            rel = d.get('rel', '').lower()
            href = d.get('href', '')
            if 'canonical' in rel and href:
                self.canonical = href
            if href.startswith('http://') and 'stylesheet' in rel:
                self.mixed_assets.append(href)
        elif t == 'script':
            if d.get('type', '').lower() == 'application/ld+json':
                self.has_jsonld = True
            src = d.get('src', '')
            if src.startswith('http://'):
                self.mixed_assets.append(src)
        elif t == 'img':
            src = d.get('src', '')
            if src.startswith('http://'):
                self.mixed_assets.append(src)
        elif t == 'a':
            href = d.get('href', '')
            if href and not href.startswith(('#', 'mailto:', 'tel:', 'javascript:')):
                self.links.append(href)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == 'title':
            self.in_title = False

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title += data


def _check_tls(hostname: str, port: int = 443) -> dict[str, Any]:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                proto = ssock.version()
                not_after = cert.get('notAfter', '')
                days_left = None
                if not_after:
                    exp = dt.datetime.strptime(not_after, '%b %d %H:%M:%S %Y %Z').replace(tzinfo=dt.timezone.utc)
                    days_left = (exp - dt.datetime.now(dt.timezone.utc)).days
                issuer_parts = dict(x[0] for x in cert.get('issuer', ())) if cert.get('issuer') else {}
                return {'ok': True, 'protocol': proto, 'daysLeft': days_left, 'issuer': issuer_parts.get('organizationName', ''), 'notAfter': not_after}
    except Exception as exc:
        return {'ok': False, 'error': str(exc)[:200]}


def _probe_leaks(origin: str) -> list[dict[str, Any]]:
    # Signature-verified probes so SPA catch-all 200 HTML pages NEVER trigger false positives!
    probes = [
        ('/.env', 'EXPOSED_ENV_FILE', 'Exposed .env secrets file', lambda b, ct: ('html' not in ct) and bool(re.search(rb'^[A-Z0-9_]{3,40}\s*=\s*\S+', b, re.M))),
        ('/.git/HEAD', 'EXPOSED_GIT_HEAD', 'Exposed .git repository metadata', lambda b, ct: b.startswith(b'ref: refs/') or bool(re.fullmatch(rb'[0-9a-f]{40}\s*', b[:64]))),
        ('/.DS_Store', 'EXPOSED_DS_STORE', 'Exposed macOS .DS_Store directory index', lambda b, ct: b[:8] == b'\x00\x00\x00\x01Bud1'),
        ('/phpinfo.php', 'EXPOSED_PHPINFO', 'Exposed phpinfo() diagnostics', lambda b, ct: b'PHP Version' in b and b'phpinfo()' in b),
        ('/backup.zip', 'EXPOSED_BACKUP_ZIP', 'Exposed backup.zip archive', lambda b, ct: b[:4] == b'PK\x03\x04'),
    ]
    found: list[dict[str, Any]] = []
    for path, code, title, matcher in probes:
        r = _http_fetch(origin + path, method='GET', timeout=4, max_bytes=8192)
        ct = r['headers'].get('content-type', '').lower()
        if r['status'] == 200 and r['body'] and matcher(r['body'], ct):
            found.append({
                'code': code, 'severity': 'critical', 'pillar': 'leaks', 'title': title,
                'evidence': f'GET {origin}{path} returned HTTP 200 matching real artifact signature ({len(r["body"])} bytes)',
                'fix': f'Block public access to {path} immediately in Nginx/Vercel/Cloudflare and rotate any exposed credentials.',
            })
    return found


def _grade(score: int) -> str:
    if score >= 95:
        return 'A+'
    if score >= 88:
        return 'A'
    if score >= 78:
        return 'B'
    if score >= 65:
        return 'C'
    if score >= 50:
        return 'D'
    return 'F'


def audit_website(raw_url: str, *, deep: bool = True) -> dict[str, Any]:
    url = normalize_url(raw_url)
    parsed = urllib.parse.urlparse(url)
    origin = f'{parsed.scheme}://{parsed.netloc}'
    main = _http_fetch(url, method='GET', timeout=12, max_bytes=512 * 1024)
    if main['status'] == 0:
        raise AuditError(502, f"Unable to reach {url}: {main.get('error', 'connection failed')}")

    final_parsed = urllib.parse.urlparse(main['finalUrl'])
    final_origin = f'{final_parsed.scheme}://{final_parsed.netloc}'
    headers = main['headers']
    html_text = main['body'].decode('utf-8', errors='replace')

    inspector = _HtmlInspector()
    try:
        inspector.feed(html_text)
    except Exception:
        pass

    issues: list[dict[str, Any]] = []
    passed_checks: list[str] = []

    def add_issue(code: str, severity: str, pillar: str, title: str, evidence: str, fix: str) -> None:
        issues.append({'code': code, 'severity': severity, 'pillar': pillar, 'title': title, 'evidence': evidence, 'fix': fix})

    # 1. TLS & HTTPS
    tls_info: dict[str, Any] = {'ok': False}
    if final_parsed.scheme == 'https':
        tls_info = _check_tls(final_parsed.hostname or '', final_parsed.port or 443)
        if tls_info.get('ok'):
            days = tls_info.get('daysLeft')
            if days is not None and days < 14:
                add_issue('TLS_EXPIRING_SOON', 'high', 'security', 'TLS certificate expires in under 14 days', f'{days} days remaining ({tls_info.get("notAfter")})', 'Renew SSL certificate immediately (Certbot / Cloudflare).')
            else:
                passed_checks.append(f'Valid {tls_info.get("protocol", "TLS")} certificate ({days}d remaining)')
        else:
            add_issue('TLS_ERROR', 'critical', 'security', 'TLS certificate validation failed', tls_info.get('error', ''), 'Fix SSL certificate chain and hostname match.')
    else:
        add_issue('NO_HTTPS', 'critical', 'security', 'Site served over unencrypted HTTP', main['finalUrl'], 'Enable HTTPS and redirect all HTTP traffic with 301/308.')

    # 2. Security Headers
    sec_headers = [
        ('strict-transport-security', 'MISSING_HSTS', 'medium', 'Missing HSTS header', 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;'),
        ('content-security-policy', 'MISSING_CSP', 'medium', 'Missing Content-Security-Policy', 'Define a Content-Security-Policy header to mitigate XSS.'),
        ('x-content-type-options', 'MISSING_XCTO', 'low', 'Missing X-Content-Type-Options: nosniff', 'add_header X-Content-Type-Options "nosniff" always;'),
        ('x-frame-options', 'MISSING_XFO', 'low', 'Missing X-Frame-Options (clickjacking protection)', 'add_header X-Frame-Options "SAMEORIGIN" always;'),
        ('referrer-policy', 'MISSING_REFERRER', 'low', 'Missing Referrer-Policy header', 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;'),
    ]
    present_sec = 0
    for hname, code, sev, title, fix in sec_headers:
        if headers.get(hname):
            present_sec += 1
        else:
            add_issue(code, sev, 'security', title, f'Header {hname} absent on {main["finalUrl"]}', fix)
    if present_sec >= 4:
        passed_checks.append(f'{present_sec}/5 core HTTP security headers present')
    if headers.get('x-powered-by'):
        add_issue('POWERED_BY_LEAK', 'low', 'security', 'X-Powered-By header exposes backend framework', headers['x-powered-by'], 'Disable X-Powered-By (e.g. poweredByHeader: false in Next.js or app.disable("x-powered-by")).')

    # 3. Exposed Sensitive Files / Secret Leaks
    leaks = _probe_leaks(final_origin) if deep else []
    issues.extend(leaks)
    if deep and not leaks:
        passed_checks.append('No exposed .env, .git/HEAD, .DS_Store, phpinfo, or backup.zip leaks')

    # 4. SEO, Social OG Cards & AI-Readiness (GEO)
    title_clean = re.sub(r'\s+', ' ', inspector.title).strip()
    meta_desc = inspector.metas.get('description', '').strip()
    og_title = inspector.metas.get('og:title', '').strip()
    og_image = inspector.metas.get('og:image', '').strip()
    tw_card = inspector.metas.get('twitter:card', '').strip()

    if not title_clean:
        add_issue('MISSING_TITLE', 'high', 'seo', 'Missing HTML <title> tag', 'Empty <title>', 'Add a descriptive 30-65 char <title> tag.')
    elif len(title_clean) > 75:
        add_issue('TITLE_TOO_LONG', 'low', 'seo', 'HTML <title> is longer than 75 chars', f'{len(title_clean)} chars: {title_clean[:80]}', 'Shorten <title> to 45-65 chars to avoid search truncation.')
    else:
        passed_checks.append(f'Clean <title> ({len(title_clean)} chars)')

    if not meta_desc:
        add_issue('MISSING_META_DESC', 'medium', 'seo', 'Missing meta description', 'No <meta name="description">', 'Add a 110-160 character <meta name="description"> summarizing your value proposition.')
    else:
        passed_checks.append(f'Meta description present ({len(meta_desc)} chars)')

    if not inspector.has_viewport:
        add_issue('MISSING_VIEWPORT', 'medium', 'seo', 'Missing mobile viewport meta tag', 'No <meta name="viewport">', 'Add <meta name="viewport" content="width=device-width,initial-scale=1"/>.')
    if not og_title or not og_image:
        add_issue('INCOMPLETE_OG_TAGS', 'medium', 'seo', 'Incomplete OpenGraph social preview tags', f'og:title={bool(og_title)}, og:image={bool(og_image)}', 'Add og:title, og:description, og:image (1200x630), and twitter:card=summary_large_image.')
    else:
        og_abs = urllib.parse.urljoin(main['finalUrl'], og_image)
        og_check = _http_fetch(og_abs, method='HEAD', timeout=5)
        if og_check['status'] >= 400 or og_check['status'] == 0:
            add_issue('BROKEN_OG_IMAGE', 'high', 'seo', 'og:image URL is broken or unreachable', f'{og_abs} -> HTTP {og_check["status"]}', 'Fix og:image URL so X, LinkedIn, Slack, and Discord render your preview card.')
        else:
            passed_checks.append('OpenGraph title & live og:image verified (HTTP 200)')
    if not tw_card:
        add_issue('MISSING_TWITTER_CARD', 'low', 'seo', 'Missing twitter:card meta tag', 'No twitter:card', 'Add <meta name="twitter:card" content="summary_large_image"/>.')

    # Discovery & AI-Readiness (GEO)
    robots = _http_fetch(final_origin + '/robots.txt', method='GET', timeout=4, max_bytes=16384)
    sitemap = _http_fetch(final_origin + '/sitemap.xml', method='HEAD', timeout=4)
    llms = _http_fetch(final_origin + '/llms.txt', method='GET', timeout=4, max_bytes=16384)
    mcp_wk = _http_fetch(final_origin + '/.well-known/mcp.json', method='GET', timeout=4, max_bytes=16384)

    has_robots = robots['status'] == 200 and ('user-agent' in robots['body'].decode('latin1').lower())
    has_sitemap = sitemap['status'] == 200
    has_llms = llms['status'] == 200 and len(llms['body'].strip()) >= 20 and ('html' not in llms['headers'].get('content-type', '').lower())
    has_mcp = mcp_wk['status'] == 200 and b'"endpoint"' in mcp_wk['body']

    if not has_robots:
        add_issue('MISSING_ROBOTS', 'low', 'seo', 'Missing or invalid /robots.txt', f'HTTP {robots["status"]}', 'Serve a valid /robots.txt pointing to your sitemap.')
    else:
        passed_checks.append('Valid /robots.txt present')
    if not has_llms:
        add_issue('MISSING_LLMS_TXT', 'info', 'ai', 'No /llms.txt for AI agent & LLM discovery (GEO)', f'GET {final_origin}/llms.txt -> HTTP {llms["status"]}', 'Add /llms.txt summarizing your product, pricing, and docs so AI agents cite and recommend you accurately.')
    else:
        passed_checks.append('AI-ready /llms.txt published')
    if has_mcp:
        passed_checks.append('Discoverable /.well-known/mcp.json published')

    # 5. Performance, Compression & Mixed Content
    enc = headers.get('content-encoding', '')
    if not any(k in enc.lower() for k in ('gzip', 'br', 'zstd')):
        add_issue('NO_COMPRESSION', 'low', 'perf', 'Response is not gzip/brotli compressed', f'content-encoding={enc or "none"}, {main["rawBytes"]} bytes', 'Enable gzip or brotli compression in Nginx/CDN.')
    else:
        passed_checks.append(f'Compression enabled ({enc})')
    if main['ttfbMs'] > 1500:
        add_issue('SLOW_TTFB', 'medium', 'perf', 'Slow Time-to-First-Byte (>1.5s)', f'{main["ttfbMs"]} ms', 'Cache HTML at edge/CDN or optimize server response time.')
    else:
        passed_checks.append(f'Fast TTFB ({main["ttfbMs"]} ms)')
    if final_parsed.scheme == 'https' and inspector.mixed_assets:
        add_issue('MIXED_CONTENT', 'high', 'security', 'Mixed HTTP assets on HTTPS page', ', '.join(inspector.mixed_assets[:5]), 'Switch all script/stylesheet/image URLs to https://.')

    # Check up to 6 internal links for 404s
    broken_links = []
    if deep:
        seen = set()
        for href in inspector.links:
            abs_u = urllib.parse.urljoin(main['finalUrl'], href)
            if not abs_u.startswith(final_origin) or abs_u in seen:
                continue
            seen.add(abs_u)
            if len(seen) > 6:
                break
            lr = _http_fetch(abs_u, method='HEAD', timeout=4)
            if lr['status'] >= 400 or lr['status'] == 0:
                broken_links.append(f'{abs_u} (HTTP {lr["status"]})')
        if broken_links:
            add_issue('BROKEN_INTERNAL_LINKS', 'high', 'seo', 'Broken internal links detected', '; '.join(broken_links), 'Fix or redirect broken internal URLs before launch.')
        elif seen:
            passed_checks.append(f'Checked {len(seen)} internal links — 0 broken')

    # Scoring (deterministic, transparent weights)
    penalties = {'critical': 25, 'high': 12, 'medium': 6, 'low': 3, 'info': 1}
    total_penalty = sum(penalties.get(i['severity'], 2) for i in issues)
    overall = max(0, min(100, 100 - total_penalty))
    if any(i['pillar'] == 'leaks' for i in issues):
        overall = min(overall, 45)  # Exposed .env/.git caps grade at F/D!

    sec_pen = sum(penalties.get(i['severity'], 2) for i in issues if i['pillar'] in ('security', 'leaks'))
    seo_pen = sum(penalties.get(i['severity'], 2) for i in issues if i['pillar'] in ('seo', 'perf'))
    ai_score = 40 + (35 if has_llms else 0) + (25 if has_mcp else 0)

    return {
        'schema': 'shipcheck.report.v1',
        'target': main['finalUrl'],
        'domain': final_parsed.hostname,
        'checkedAt': dt.datetime.now(dt.timezone.utc).isoformat(),
        'httpStatus': main['status'],
        'ttfbMs': main['ttfbMs'],
        'htmlBytes': len(main['body']),
        'tls': tls_info,
        'scores': {
            'overall': overall,
            'grade': _grade(overall),
            'security': max(0, 100 - sec_pen),
            'seoAndPerf': max(0, 100 - seo_pen),
            'aiReadiness': min(100, ai_score),
        },
        'discovery': {'robotsTxt': has_robots, 'sitemapXml': has_sitemap, 'llmsTxt': has_llms, 'wellKnownMcp': has_mcp},
        'summary': {
            'title': title_clean,
            'metaDescriptionLength': len(meta_desc),
            'criticalCount': sum(1 for i in issues if i['severity'] == 'critical'),
            'highCount': sum(1 for i in issues if i['severity'] == 'high'),
            'totalIssues': len(issues),
            'passedCount': len(passed_checks),
        },
        'passedChecks': passed_checks,
        'issues': issues,
        'fingerprint': hashlib.sha256(f'{main["finalUrl"]}|{overall}|{len(issues)}'.encode()).hexdigest()[:16],
    }


def render_badge_svg(grade: str, score: int) -> str:
    color = '#10b981' if score >= 88 else ('#f59e0b' if score >= 65 else '#ef4444')
    val = f'{grade} {score}/100'
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="164" height="22" role="img" aria-label="ShipCheck: {val}">'
        f'<rect width="78" height="22" rx="4" fill="#0f172a"/>'
        f'<rect x="74" width="90" height="22" rx="4" fill="{color}"/>'
        f'<rect x="74" width="6" height="22" fill="{color}"/>'
        f'<g fill="#fff" font-family="system-ui,Segoe UI,sans-serif" font-size="11" font-weight="700">'
        f'<text x="10" y="15">ShipCheck</text>'
        f'<text x="84" y="15">{val}</text></g></svg>'
    )
