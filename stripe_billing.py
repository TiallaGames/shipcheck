"""Stripe Checkout & webhook fulfillment for ShipCheck (stdlib only)."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

SKUS: dict[str, dict[str, Any]] = {
    'launch_pass': {
        'sku': 'launch_pass',
        'name': 'ShipCheck Launch Pass (100 Deep Audits + API Key)',
        'description': '100 deep pre-launch URL audits (.env/.git leak probes, TLS, security headers, broken links, OG cards, llms.txt) + API/CI key. Credits never expire.',
        'amountCents': 900,
        'currency': 'usd',
        'plan': 'launch',
        'credits': 100,
        'mode': 'payment',
    },
    'agency_pack': {
        'sku': 'agency_pack',
        'name': 'ShipCheck Agency & CI Pack (1,000 Deep Audits)',
        'description': '1,000 deep audits for agencies, indie portfolios, and pre-deploy CI/CD pipelines. Shareable client reports & live SVG badges. Credits never expire.',
        'amountCents': 2900,
        'currency': 'usd',
        'plan': 'agency',
        'credits': 1000,
        'mode': 'payment',
    },
    'dfy_harden': {
        'sku': 'dfy_harden',
        'name': 'ShipCheck 24h Launch Hardening Service (+ Agency Pack)',
        'description': 'We directly audit and provide ready-to-apply Nginx/Vercel/Next.js patches for SSL, security headers, exposed .env/.git leaks, OG social cards, and llms.txt within 24 hours. Includes 1,000 audit credits.',
        'amountCents': 14900,
        'currency': 'usd',
        'plan': 'dfy',
        'credits': 1000,
        'mode': 'payment',
    },
}


class BillingError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def payment_mode() -> str:
    mode = os.getenv('PAYMENT_MODE', 'preview').strip().lower()
    if mode == 'live' and os.getenv('STRIPE_API_KEY', '').strip() and os.getenv('STRIPE_WEBHOOK_SECRET', '').strip():
        return 'live'
    if mode == 'test' and os.getenv('STRIPE_API_KEY', '').strip():
        return 'test'
    return 'preview'


def create_checkout_session(sku_id: str, *, origin: str, prefix: str, email: str = '') -> dict[str, Any]:
    item = SKUS.get(sku_id)
    if not item:
        raise BillingError(400, f'Unknown SKU: {sku_id}')
    mode = payment_mode()
    if mode == 'preview':
        raise BillingError(503, 'Stripe live checkout is awaiting merchant activation. Free tier (10 audits/day) is active now.')
    api_key = os.getenv('STRIPE_API_KEY', '').strip()
    form = {
        'mode': item['mode'],
        'success_url': f'{origin}{prefix}?checkout=success&session_id={{CHECKOUT_SESSION_ID}}',
        'cancel_url': f'{origin}{prefix}?checkout=cancelled',
        'line_items[0][quantity]': '1',
        'line_items[0][price_data][currency]': item['currency'],
        'line_items[0][price_data][unit_amount]': str(item['amountCents']),
        'line_items[0][price_data][product_data][name]': item['name'],
        'line_items[0][price_data][product_data][description]': item['description'],
        'metadata[venture]': 'shipcheck',
        'metadata[sku]': item['sku'],
        'metadata[plan]': item['plan'],
        'metadata[credits]': str(item['credits']),
    }
    if email and '@' in email:
        form['customer_email'] = email.strip()[:160]
    req = urllib.request.Request(
        'https://api.stripe.com/v1/checkout/sessions',
        data=urllib.parse.urlencode(form).encode('utf-8'),
        headers={'Authorization': f'Bearer {api_key}', 'Content-Type': 'application/x-www-form-urlencoded'},
        method='POST',
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            payload = json.loads(resp.read().decode('utf-8'))
            return {'url': payload['url'], 'sessionId': payload['id'], 'mode': mode}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode('utf-8', errors='replace')[:240]
        raise BillingError(502, f'Stripe Checkout failed ({exc.code}): {body}') from None
    except Exception as exc:
        raise BillingError(502, f'Stripe connection error: {exc}') from None


def retrieve_checkout_session(session_id: str) -> dict[str, Any]:
    api_key = os.getenv('STRIPE_API_KEY', '').strip()
    if not api_key or not session_id.startswith(('cs_live_', 'cs_test_')):
        raise BillingError(400, 'Invalid checkout session ID')
    req = urllib.request.Request(
        f'https://api.stripe.com/v1/checkout/sessions/{urllib.parse.quote(session_id)}',
        headers={'Authorization': f'Bearer {api_key}'},
        method='GET',
    )
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            return json.loads(resp.read().decode('utf-8'))
    except urllib.error.HTTPError as exc:
        raise BillingError(exc.code, 'Unable to retrieve checkout session') from None
    except Exception as exc:
        raise BillingError(502, f'Stripe retrieval error: {exc}') from None


def verify_stripe_signature(raw_body: bytes, sig_header: str, secret: str, tolerance_seconds: int = 300) -> bool:
    if not sig_header or not secret:
        return False
    parts = {}
    v1_sigs = []
    for item in sig_header.split(','):
        k, _, v = item.strip().partition('=')
        if k == 't':
            parts['t'] = v
        elif k == 'v1':
            v1_sigs.append(v)
    if 't' not in parts or not v1_sigs:
        return False
    try:
        ts = int(parts['t'])
    except ValueError:
        return False
    if abs(int(time.time()) - ts) > tolerance_seconds:
        return False
    expected = hmac.new(secret.encode('utf-8'), f'{ts}.'.encode('utf-8') + raw_body, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(expected, sig) for sig in v1_sigs)
