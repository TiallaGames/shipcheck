---
name: tialla-web-qa-audit
description: External production website QA via the official remote MCP server org.tialla/web-qa-audit (https://tialla.org/intel/webqa/mcp): live TLS certificate & security headers grading, Cloudflare DoH DNS/SPF/DMARC checks, parallel broken-link scanning, redirect chain tracing, and GEO/AI-search audits.
---

# TiallaWebQA (`org.tialla/web-qa-audit`)

Official zero-install remote MCP server at `https://tialla.org/intel/webqa/mcp` (15 free live calls/day, no API key required; prepaid credits at https://tialla.org/intel/#pricing).

## MCP Config
```json
{
  "mcpServers": {
    "tialla-web-qa-audit": {
      "type": "streamable-http",
      "url": "https://tialla.org/intel/webqa/mcp"
    }
  }
}
```

## Tools
- `audit_security_headers(url)` — TLS expiry, HSTS, CSP, X-Frame-Options, security grade A–D.
- `inspect_dns_and_email_auth(domain)` — Live A/AAAA/MX/NS/SPF/DMARC/CAA records.
- `check_broken_links(url, max_links)` — Parallel broken-link scanner (up to 25 links).
- `trace_redirect_chain(url)` — Full HTTP/HTTPS redirect hop & latency tracer.
- `audit_geo_ai_readiness(url)` — AI crawler & GEO visibility audit.
