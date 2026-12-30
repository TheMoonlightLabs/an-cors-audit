# CORS & Preflight Policy Auditor (`cors-audit`)

A self-contained Cloudflare Worker utility for simulating browser Fetch CORS enforcement, preflight requirements, and cross-origin isolation headers.

## Features
- **Browser Verdict Simulation**: Determines whether a cross-origin request is `ALLOWED` or `BLOCKED` based on Origin, Method, Credentials Mode, and Custom Request Headers.
- **Spec Violation Detection**: Catches wildcard `*` with `credentials: include`, `Authorization` not covered by `Access-Control-Allow-Headers: *`, missing `Vary: Origin`, and literal `null` origins.
- **Cross-Origin Isolation Audit**: Inspects `COOP`, `COEP`, and `CORP` headers.
- **Hardened Header Generator**: Outputs a copyable set of recommended response headers.

## Endpoints
- `GET /` — Interactive dark/light responsive web UI
- `GET /health` — Health check (`{"ok":true}`)
- `POST /api/audit` — JSON CORS policy analyzer