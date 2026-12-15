# HeaderCheck

Offline HTTP security-header assessment for captured response metadata. HeaderCheck does **not** issue HTTP requests, follow redirects, authenticate, or probe a target.

## Quick start

Requires Python 3.11+.

```bash
python -m pip install .
header-check --input captured-responses.json
header-check --input captured-responses.json --out header-report.json
```

Input format:

```json
{
  "responses": [
    {
      "url": "https://portal.example.test/account",
      "status": 200,
      "headers": [
        {"name": "Strict-Transport-Security", "value": "max-age=31536000; includeSubDomains"},
        {"name": "Content-Security-Policy", "value": "default-src 'self'; script-src 'self'; frame-ancestors 'none'"},
        {"name": "X-Content-Type-Options", "value": "nosniff"},
        {"name": "Referrer-Policy", "value": "strict-origin-when-cross-origin"}
      ]
    }
  ]
}
```

Headers may be supplied as an object for simple captures or as an array of name/value pairs to preserve and detect duplicate header fields. Header names are compared case-insensitively.

## Checks

HeaderCheck evaluates:
- HSTS presence, valid max-age and short max-age on HTTPS responses.
- CSP presence, default-src fallback, and broad/unsafe values in default-src and script-src.
- X-Content-Type-Options: nosniff.
- Clickjacking protection through X-Frame-Options and/or CSP frame-ancestors.
- Referrer-Policy and Permissions-Policy presence.
- CORS wildcard origin combined with credentials.
- Conflicting duplicate security headers.
- Server and X-Powered-By implementation disclosure.

Findings use stable rule IDs, severity, confidence, evidence description and remediation guidance. Exact findings are based on captured headers; no exploitability or application-level security claim is made.

## Safety and limitations

- Local JSON input only; `network_activity` is always false.
- No DNS, TCP, TLS, HTTP, credential, exploit or fuzzing operations.
- CSP parsing is a conservative structural review, not a complete browser policy parser.
- CORS interpretation depends on request Origin, credentials, preflight and browser behavior; captured response headers alone are insufficient for a complete CORS assessment.
- HSTS checks apply only to HTTPS response URLs.
- Inputs are bounded to 2 MB, 2,000 responses, 256 headers per response and 256 KB of combined header name/value data per response. Duplicate JSON keys, non-standard numbers, malformed URLs, invalid status codes and invalid header names/control characters are rejected.
- Reports are passive observations, not proof that a vulnerability is exploitable.

## Development

```bash
python -m pip install -e . pytest
pytest -q
```

CI covers Python 3.11–3.13. Not production-ready.
