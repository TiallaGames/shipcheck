---
name: tialla-japan-intel
description: Live Tokyo Stock Exchange (JPX/TSE) stock quotes, PR TIMES Japan startup press releases, Hatena/Zenn/Qiita Japanese engineering trends, and live JPY exchange rates via the official remote MCP server org.tialla/japan-intel (https://tialla.org/intel/japan/mcp).
---

# TiallaJapan (`org.tialla/japan-intel`)

Official zero-install remote MCP server at `https://tialla.org/intel/japan/mcp` (15 free live calls/day, no API key required; prepaid credits at https://tialla.org/intel/#pricing).

## MCP Config
```json
{
  "mcpServers": {
    "tialla-japan-intel": {
      "type": "streamable-http",
      "url": "https://tialla.org/intel/japan/mcp"
    }
  }
}
```

## Tools
- `get_jpx_stock_quote(ticker)` — Live TSE/JPX quotes (`7203`, `9984.T`, `6758.T`).
- `fetch_japan_tech_trends(source, limit)` — Live Hatena IT, Zenn, or Qiita trends.
- `get_jpy_fx_rates(base)` — Live JPY FX rates.
- `search_japan_startup_signals(query, limit)` — Live PR TIMES Japan launches & funding.
