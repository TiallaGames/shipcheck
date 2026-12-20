---
name: tialla-us-fda-clinical
description: Live US ClinicalTrials.gov v2 studies, US FDA openFDA drug/device/food recall enforcement reports, and official FDA drug labels via org.tialla/us-fda-clinical (https://tialla.org/intel/fda/mcp). Pairs with org.tialla/us-sec-edgar for full biotech & pharma due diligence.
---

# TiallaBio (`org.tialla/us-fda-clinical`)

Official zero-install remote MCP server at `https://tialla.org/intel/fda/mcp` (8 free calls/day; call `get_checkout_link` for instant Stripe credits shared across all 7 `org.tialla/*` servers).

## Tools
- `search_clinical_trials(condition, sponsor, status, limit)`
- `search_fda_recalls(query, category, limit)`
- `lookup_fda_drug_label(drug_name, limit)`
- `get_checkout_link(plan)`
