"""Unit and integration tests for ShipCheck (SSRF guard, MCP, Stripe webhook, badges)."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from auditor import AuditError, normalize_url, render_badge_svg
from server import ShipCheckServer
from storage import Store


class ShipCheckTests(unittest.TestCase):
    def test_ssrf_blocks_private_and_localhost(self) -> None:
        for bad in ('http://127.0.0.1/admin', 'http://localhost:8080', 'http://169.254.169.254/latest/meta-data/', 'http://10.0.0.1/'):
            with self.assertRaises(AuditError):
                normalize_url(bad)

    def test_http_mcp_badge_and_stripe_webhook(self) -> None:
        os.environ['STRIPE_WEBHOOK_SECRET'] = 'whsec_test_sc_12345'
        os.environ['PAYMENT_MODE'] = 'test'
        os.environ['STRIPE_API_KEY'] = 'sk_test_sc_dummy'

        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp))
            srv = ShipCheckServer(('127.0.0.1', 0), prefix='/shipcheck/', store=store, release='test-sc')
            port = srv.server_address[1]
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                base = f'http://127.0.0.1:{port}/shipcheck'
                self.assertTrue(json.loads(urllib.request.urlopen(f'{base}/api/health').read().decode())['ok'])
                self.assertIn('ShipCheck', urllib.request.urlopen(f'{base}/').read().decode())
                wk = json.loads(urllib.request.urlopen(f'{base}/.well-known/mcp.json').read().decode())
                self.assertEqual(len(wk['tools']), 3)

                # MCP tools/list & get_launch_fix_snippet
                def rpc(payload: dict) -> dict:
                    req = urllib.request.Request(f'{base}/mcp', data=json.dumps(payload).encode(), headers={'Content-Type': 'application/json'}, method='POST')
                    return json.loads(urllib.request.urlopen(req).read().decode())

                self.assertEqual(len(rpc({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list', 'params': {}})['result']['tools']), 3)
                fix = rpc({'jsonrpc': '2.0', 'id': 2, 'method': 'tools/call', 'params': {'name': 'get_launch_fix_snippet', 'arguments': {'platform': 'nginx'}}})
                self.assertIn('Strict-Transport-Security', fix['result']['structuredContent']['snippet'])

                # Signed Stripe webhook mints API key with 100 credits
                ev = json.dumps({
                    'type': 'checkout.session.completed',
                    'data': {'object': {
                        'id': 'cs_test_sc_1', 'payment_status': 'paid', 'amount_total': 900, 'currency': 'usd',
                        'customer_details': {'email': 'dev@example.com'},
                        'metadata': {'venture': 'shipcheck', 'sku': 'launch_pass'},
                    }},
                }).encode('utf-8')
                ts = str(int(time.time()))
                sig = hmac.new(b'whsec_test_sc_12345', f'{ts}.'.encode() + ev, hashlib.sha256).hexdigest()
                wh = urllib.request.Request(f'{base}/api/v1/webhook/stripe', data=ev, headers={'Content-Type': 'application/json', 'Stripe-Signature': f't={ts},v1={sig}'}, method='POST')
                self.assertEqual(json.loads(urllib.request.urlopen(wh).read().decode()), {'received': True})
                order = json.loads(urllib.request.urlopen(f'{base}/api/v1/order?session_id=cs_test_sc_1').read().decode())
                self.assertTrue(order['apiKey'].startswith('sc_live_'))
                self.assertEqual(order['credits'], 100)
                self.assertIn('<svg', render_badge_svg('A+', 98))
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == '__main__':
    unittest.main()
