# AI Security Hunter

Passive-first website security posture review. This is not a penetration-testing tool.

## Features
- Only scans a domain explicitly entered by the user.
- Public HTTP headers, basic TLS certificate validation, and status of public security.txt / robots.txt.
- Persian dashboard and JSON report export.
- Evidence, confidence, impact caveats, and remediation guidance.
- No login attempts, payloads, data modification, port scanning, account access, or automatic report submission.
- Blocks private/reserved IP destinations, custom ports, paths, query strings, and redirects.

## Run locally
Python 3.10+, no third-party packages:
```bash
python -m ash.server
```
Open http://127.0.0.1:8765.

## Tests
```bash
PYTHONPATH=. python -m unittest discover -s tests -v
python -m py_compile ash/*.py tests/*.py
```

This baseline checker is not a penetration test and does not prove a site is vulnerable or safe. Missing headers are usually hardening observations, not exploitable vulnerabilities. Active validation requires written authorization, a defined scope, and separate approval. Results are not stored. Server binds to loopback; do not expose publicly without authentication, rate limiting, CSRF protection, and deployment hardening.
