---
name: tialla-us-eu-b2b-verify
description: Live European Commission VIES official VAT validation, GLEIF Global Legal Entity (LEI) corporate verification, USASpending.gov US Federal Government contract awards, and B2B vendor KYB trust scoring via the official remote MCP server org.tialla/us-eu-b2b-verify (https://tialla.org/intel/b2b/mcp).
---

# TiallaKYB (`org.tialla/us-eu-b2b-verify`)

Official zero-install remote MCP server at `https://tialla.org/intel/b2b/mcp` (15 free live calls/day, no API key required; prepaid one-time credit packs at https://tialla.org/intel/#pricing).

## MCP Config
```json
{
  "mcpServers": {
    "tialla-us-eu-b2b-verify": {
      "type": "streamable-http",
      "url": "https://tialla.org/intel/b2b/mcp"
    }
  }
}
```

## Tools
- `validate_eu_vat(country_code, vat_number)` — Official European Commission VIES VAT validation (returns validity, legal name, registered EU address).
- `lookup_gleif_legal_entity(company_name, country, limit)` — Official GLEIF LEI corporate registry lookup across US, EU & global entities.
- `search_us_federal_contracts(keyword, limit)` — Live US Federal Government contract awards via USASpending.gov.
- `audit_b2b_vendor_trust(domain, company_name)` — Combined KYB trust score (GLEIF legal entity + TLS/security headers + DNS/SPF/DMARC).
