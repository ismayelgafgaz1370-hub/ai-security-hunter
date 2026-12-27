# AI Security Hunter

Passive-first website security posture review. This is not a penetration-testing tool.

## v0.2 capabilities
- Only reviews a domain explicitly entered by the user; no autonomous target discovery.
- Public HTTP security headers, cookie flags, TLS certificate validation, technology-header disclosure, and status of public security.txt / robots.txt.
- Persian dashboard with JSON and Persian/English Markdown report exports.
- Findings include evidence, confidence, impact caveats, conceptual abuse path, and remediation guidance.
- DNS results are checked for public IPs and requests are pinned to a validated IP to reduce DNS-rebinding/SSRF risk.
- Optional API password via ASH_PASSWORD, per-IP rate limiting (5/minute), max two concurrent scans, security response headers.
- No login attempts, payload injection, data modification, port scanning, account access, or automatic report submission.

## Run locally
Python 3.10+, no third-party packages:
\`\`\`bash
python -m ash.server
\`\`\`
Open http://127.0.0.1:8765.
Optional API password:
\`\`\`bash
ASH_PASSWORD='choose-a-long-secret' python -m ash.server
\`\`\`

## Tests
\`\`\`bash
python -m py_compile ash/*.py tests/*.py
PYTHONPATH=. python -m unittest discover -s tests -v
\`\`\`

## Important limitations
This is a baseline posture checker, not a penetration test and not proof that a target is vulnerable or safe. Missing headers and technology disclosures are generally hardening observations, not exploitable vulnerabilities. Any active validation requires explicit written authorization, a defined scope, and separate approval. Results are not stored. The server binds to loopback only; do not expose it publicly without a production-grade authenticated deployment, HTTPS, CSRF protections, and operational hardening. The optional API password is an extra local control, not a substitute for secure public deployment.
