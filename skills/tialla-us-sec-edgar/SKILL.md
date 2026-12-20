---
name: tialla-us-sec-edgar
description: Live US SEC EDGAR 10-K/10-Q/8-K/Form 4 filings, distilled US GAAP XBRL financials (Revenue, Net Income, Operating Income, Cash, Assets, Diluted EPS), and live NYSE/NASDAQ stock quotes via the official remote MCP server org.tialla/us-sec-edgar (https://tialla.org/intel/sec/mcp).
---

# TiallaSEC (`org.tialla/us-sec-edgar`)

Official zero-install remote MCP server at `https://tialla.org/intel/sec/mcp` (15 free live calls/day, no API key required; prepaid one-time credit packs at https://tialla.org/intel/#pricing).

## MCP Config
```json
{
  "mcpServers": {
    "tialla-us-sec-edgar": {
      "type": "streamable-http",
      "url": "https://tialla.org/intel/sec/mcp"
    }
  }
}
```

## Tools
- `lookup_sec_company(query, limit)` — Resolve US ticker or company name to 10-digit SEC CIK.
- `get_sec_filings(ticker_or_cik, form_types, limit)` — Live 10-K, 10-Q, 8-K, S-1, DEF 14A, Form 4 filings with direct SEC document URLs.
- `get_sec_financial_facts(ticker_or_cik)` — Clean distilled US GAAP XBRL financials (Revenue, Net Income, Operating Income, Cash, Assets, Liabilities, Diluted EPS).
- `get_us_stock_quote(ticker)` — Live NYSE/NASDAQ price, daily change %, 52-week range & volume.
