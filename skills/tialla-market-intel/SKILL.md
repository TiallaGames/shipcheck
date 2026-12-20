---
name: tialla-market-intel
description: Live web extraction, GEO/AI-search readiness audits, Japan PR TIMES corporate launches, Steam game market analysis, Shopify storefront catalog scraping, and APAC App Store charts via the official remote MCP server org.tialla/market-intel (https://tialla.org/intel/mcp).
---

# TiallaIntel (`org.tialla/market-intel`)

Official zero-install remote MCP server at `https://tialla.org/intel/mcp` (15 free live calls/day, no API key required; prepaid credits at https://tialla.org/intel/#pricing).

## MCP Config
```json
{
  "mcpServers": {
    "tialla-market-intel": {
      "type": "streamable-http",
      "url": "https://tialla.org/intel/mcp"
    }
  }
}
```

## Tools
- `extract_clean_page(url, max_chars)`
- `audit_geo_ai_readiness(url)`
- `fetch_japan_prtimes(query, limit)`
- `analyze_steam_market(query, app_id, limit)`
- `scan_shopify_store(domain, limit)`
- `scan_appstore_apac(country, chart, limit)`
