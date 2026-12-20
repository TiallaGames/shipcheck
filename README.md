# ShipCheck

![ShipCheck — Pre-Launch Website Security, Leak, SEO & AI-Readiness Auditor](https://tialla.org/shipcheck/og.png)

**Don't launch a site with exposed `.env` leaks or broken OG cards.**

[Live Web Console](https://tialla.org/shipcheck/) · [Remote MCP Endpoint](https://tialla.org/shipcheck/mcp) · [MCPScope Suite](https://tialla.org/mcpscope/) · [AgentOS Local](https://tialla.org/agentos/)

ShipCheck is a zero-dependency Python 3 pre-launch website auditor built for vibe-coders, indie founders, agencies, and AI coding agents. Audit any live public URL in ~2 seconds across 25 checks:

- **Exposed Secret & Repo Leaks**: Signature-verified probes for `/.env`, `/.git/HEAD`, `/.DS_Store`, `/phpinfo.php`, and `/backup.zip` (zero false positives on catch-all SPA routes).
- **TLS & Transport Security**: Live certificate expiry days, TLS protocol version, and HTTPS enforcement.
- **HTTP Security Headers**: HSTS, CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `X-Powered-By` leakage.
- **SEO, Social Cards & Links**: `<title>`, `<meta description>`, mobile viewport, live HTTP 200 check on `og:image`, Twitter Card, `/robots.txt`, compression, TTFB, mixed content, and internal broken-link checks.
- **AI-Readiness (GEO)**: Checks `/llms.txt` and `/.well-known/mcp.json` discovery readiness.
- **Shareable Reports & Live SVG Badges**: Every public scan generates a permanent report page and embeddable badge.

## Connect via Remote MCP (Zero Install · Grade A+ 100/100 · 585 tokens/turn)

```bash
claude mcp add --transport http shipcheck https://tialla.org/shipcheck/mcp
```

Tools exposed:
- `audit_website_launch(url, public?)`: Run all 25 live checks and return grade, copy-paste fixes, report URL, and SVG badge.
- `get_launch_fix_snippet(platform)`: Exact copy-paste security & leak-blocking configs for `nginx`, `vercel`, `nextjs`, or `html-meta`.
- `get_shipcheck_pricing()`: View free daily quota (10 audits/day per IP) and pay-as-you-go packs.

## Run Locally (Zero Dependencies · Python 3.10+)

```bash
python -m unittest discover -s tests -v
python server.py
```

## Pricing (Hosted at https://tialla.org/shipcheck/)
- **Free**: 10 live audits/day per IP, shareable reports & live SVG badges.
- **Launch Pass (\$5 one-time)**: 100 deep audits (never expire) + API/CI key.
- **Agency & CI Pack (\$15 one-time)**: 1,000 deep audits (never expire).
- **24h Launch Hardening (\$59 one-time)**: Direct audit & ready-to-apply Nginx/Vercel/Next.js hardening patches + 1,000 credits.

## License
MIT License — see [LICENSE](LICENSE). Built by **TIALLA** as part of the **Ship-Safe Suite** (`MCPScope` + `AgentOS Local` + `ShipCheck`).


## Related Cloud Tools (Apify Store & SubRadar)
- **GEO & AI Search Readiness Auditor (Apify PPE Actor)**: https://apify.com/tialla/geo-ai-readiness-auditor
- **Shopify Store Catalog & Pricing Intel (Apify PPE Actor)**: https://apify.com/tialla/shopify-store-catalog-intel
- **APAC App Store Charts & Reviews (Apify PPE Actor)**: https://apify.com/tialla/apac-appstore-grossing-intel
- **PR TIMES Japan Startup & PR Signals (Apify PPE Actor)**: https://apify.com/tialla/prtimes-japan-intel
- **Steam Game Market Intelligence (Apify PPE Actor)**: https://apify.com/tialla/steam-market-intel
- **SubRadar (100% Local AI/SaaS Subscription Cleaner for Gmail/Outlook)**: https://tialla.org/subradar/

