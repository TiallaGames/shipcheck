---
name: tialla-oss-security-cve
description: Live OSV.dev CVE & batch dependency vulnerability scanner (npm, PyPI, Go, Cargo, Maven, NuGet), full CVE/GHSA advisory details, and npm/PyPI package supply-chain health via org.tialla/oss-security-cve (https://tialla.org/intel/secops/mcp). Pairs with org.tialla/web-qa-audit for end-to-end DevSecOps.
---

# TiallaSecOps (`org.tialla/oss-security-cve`)

Official zero-install remote MCP server at `https://tialla.org/intel/secops/mcp` (8 free calls/day; call `get_checkout_link` for instant Stripe credits shared across all 7 `org.tialla/*` servers).

## Tools
- `audit_package_vulnerabilities(ecosystem, package, version)`
- `batch_audit_dependencies(packages)` — scan up to 25 dependencies in one call
- `get_cve_details(cve_id)`
- `inspect_package_health(registry, package)`
- `get_checkout_link(plan)`
