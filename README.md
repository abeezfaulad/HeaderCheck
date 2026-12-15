# HeaderCheck

HTTP security-header assessment for captured response metadata.

HeaderCheck is designed as a passive analysis tool: it evaluates locally supplied HTTP response headers and does not make network requests. The implementation, test suite, and usage documentation are developed on a review branch.

Initial scope:
- Strict bounded JSON input.
- Header normalization with duplicate-header handling.
- Security-header policy checks for CSP, HSTS, framing, MIME sniffing, referrer policy, permissions policy and CORS.
- Findings preserve evidence and limitations; no exploitability claims.
- CI on supported Python versions.

Not production-ready.