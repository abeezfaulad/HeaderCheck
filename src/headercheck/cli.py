from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

MAX_BYTES = 2_000_000
MAX_RESPONSES = 2_000
MAX_HEADERS = 256
HSTS_MIN_AGE = 15_552_000
HEADER_NAME_CHARS = set("!#$%&'*+-.^_|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") | {chr(96)}


def reject_json_constant(token: str) -> None:
    raise ValueError(f"non-standard JSON numeric constant: {token}")


def load(path: str | Path) -> dict[str, Any]:
    raw = Path(path).read_bytes()
    if len(raw) > MAX_BYTES:
        raise ValueError(f"{path}: exceeds 2 MB")

    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    value = json.loads(
        raw.decode("utf-8", "strict"),
        object_pairs_hook=pairs,
        parse_constant=reject_json_constant,
    )
    if not isinstance(value, dict):
        raise ValueError(f"{path}: expected JSON object")
    return value


def _text(value: Any, field: str, limit: int = 4096) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ValueError(f"{field} must be non-empty text of at most {limit} characters")
    return value.strip()


def _stable_id(value: str) -> str:
    return "hc:" + hashlib.sha256(value.encode("utf-8")).hexdigest()[:24]


def _validate_url(value: Any, field: str) -> tuple[str, str, bool]:
    url = _text(value, field, 4096)
    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        _ = parsed.port
    except ValueError as exc:
        raise ValueError(f"{field} is not a valid absolute HTTP(S) URL") from exc
    if parsed.scheme.lower() not in {"http", "https"} or not hostname or parsed.username or parsed.password:
        raise ValueError(f"{field} must be an absolute HTTP(S) URL without user information")
    # Query strings and fragments can contain bearer tokens or user data; they are
    # irrelevant to header policy and must not be copied into findings or reports.
    safe_url = parsed._replace(query="", fragment="").geturl()
    return safe_url, hostname.encode("idna").decode("ascii").lower(), parsed.scheme.lower() == "https"


def _collect_headers(raw: Any, index: int) -> dict[str, list[str]]:
    if isinstance(raw, dict):
        pairs = list(raw.items())
    elif isinstance(raw, list):
        pairs = []
        if len(raw) > MAX_HEADERS:
            raise ValueError(f"responses[{index}].headers exceeds {MAX_HEADERS} entries")
        for h_index, entry in enumerate(raw):
            if not isinstance(entry, dict):
                raise ValueError(f"responses[{index}].headers[{h_index}] must be an object")
            pairs.append((entry.get("name"), entry.get("value")))
    else:
        raise ValueError(f"responses[{index}].headers must be an object or array")
    if len(pairs) > MAX_HEADERS:
        raise ValueError(f"responses[{index}].headers exceeds {MAX_HEADERS} entries")

    result: dict[str, list[str]] = {}
    total = 0
    for h_index, (raw_name, raw_value) in enumerate(pairs):
        name = _text(raw_name, f"responses[{index}].headers[{h_index}].name", 256)
        value = _text(raw_value, f"responses[{index}].headers[{h_index}].value", 16_384)
        if any(char not in HEADER_NAME_CHARS for char in name):
            raise ValueError(f"responses[{index}].headers[{h_index}] has an invalid header name")
        if any(char in value for char in ("\r", "\n")):
            raise ValueError(f"responses[{index}].headers[{h_index}] has invalid header value")
        total += len(name) + len(value)
        if total > 256_000:
            raise ValueError(f"responses[{index}].headers exceeds 256 KB")
        result.setdefault(name.lower(), []).append(value)
    return result


def _single(headers: dict[str, list[str]], name: str) -> tuple[str | None, bool]:
    values = headers.get(name, [])
    if not values:
        return None, False
    normalized = {value.strip() for value in values}
    if len(normalized) != 1:
        return None, True
    return next(iter(normalized)), False


def _finding(target: str, rule: str, severity: str, title: str, description: str, remediation: str) -> dict[str, Any]:
    return {
        "finding_id": _stable_id(target + "|" + rule),
        "rule_id": rule,
        "target": target,
        "title": title,
        "category": "http_security_headers",
        "severity": severity,
        "confidence": "high",
        "status": "observed",
        "description": description,
        "remediation": remediation,
    }


def analyze(document: dict[str, Any]) -> dict[str, Any]:
    responses = document.get("responses")
    if not isinstance(responses, list) or not responses:
        raise ValueError("responses must be a non-empty array")
    if len(responses) > MAX_RESPONSES:
        raise ValueError(f"responses exceeds {MAX_RESPONSES} entries")

    assets = []
    findings = []
    seen_urls = set()

    for index, response in enumerate(responses):
        if not isinstance(response, dict):
            raise ValueError(f"responses[{index}] must be an object")
        url, hostname, is_https = _validate_url(response.get("url"), f"responses[{index}].url")
        if url in seen_urls:
            raise ValueError(f"duplicate response URL: {url}")
        seen_urls.add(url)
        status = response.get("status")
        if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
            raise ValueError(f"responses[{index}].status must be an HTTP status integer from 100 to 599")
        headers = _collect_headers(response.get("headers"), index)
        assets.append({"url": url, "host": hostname, "status": status})

        security_headers = (
            "strict-transport-security", "content-security-policy",
            "x-content-type-options", "x-frame-options", "referrer-policy",
            "permissions-policy", "access-control-allow-origin",
            "access-control-allow-credentials",
        )
        for header_name in security_headers:
            _, conflict = _single(headers, header_name)
            if conflict:
                findings.append(_finding(
                    url, "HC-DUPLICATE-" + header_name.upper().replace("-", "_"),
                    "high", f"Conflicting duplicate {header_name} headers",
                    "The captured response contains multiple conflicting values for a security-sensitive header. Clients may interpret these inconsistently.",
                    "Configure the server or gateway to emit one unambiguous value for this header.",
                ))

        if is_https:
            hsts, conflict = _single(headers, "strict-transport-security")
            if not conflict and hsts is None:
                findings.append(_finding(
                    url, "HC-HSTS-MISSING", "medium", "Strict-Transport-Security is missing",
                    "The HTTPS response does not advertise an HSTS policy.",
                    "Add Strict-Transport-Security with a reviewed max-age; consider includeSubDomains only when all subdomains support HTTPS.",
                ))
            elif not conflict and hsts:
                max_age = None
                for token in hsts.split(";"):
                    name, sep, value = token.strip().partition("=")
                    if name.strip().lower() == "max-age" and sep:
                        try:
                            max_age = int(value.strip().strip('"'))
                        except ValueError:
                            max_age = -1
                if max_age is None or max_age < 0:
                    findings.append(_finding(
                        url, "HC-HSTS-INVALID", "high", "HSTS max-age is missing or invalid",
                        "The captured Strict-Transport-Security value has no valid numeric max-age.",
                        "Set a valid non-negative max-age and validate the resulting policy in supported browsers.",
                    ))
                elif max_age < HSTS_MIN_AGE:
                    findings.append(_finding(
                        url, "HC-HSTS-SHORT", "low", "HSTS max-age is shorter than 180 days",
                        f"The captured HSTS max-age is {max_age} seconds.",
                        "Consider a max-age of at least 15552000 seconds after confirming HTTPS readiness.",
                    ))

        csp, csp_conflict = _single(headers, "content-security-policy")
        directives: dict[str, list[str]] = {}
        if not csp_conflict and csp is None:
            findings.append(_finding(
                url, "HC-CSP-MISSING", "medium", "Content-Security-Policy is missing",
                "No enforcing Content-Security-Policy header was present in the captured response.",
                "Define a policy appropriate to the application; begin with default-src and explicitly scope script, object, base and frame sources.",
            ))
        elif not csp_conflict and csp:
            for part in csp.split(";"):
                tokens = part.strip().split()
                if tokens:
                    directives[tokens[0].lower()] = [x.lower() for x in tokens[1:]]
            if "default-src" not in directives:
                findings.append(_finding(
                    url, "HC-CSP-NO-DEFAULT", "low", "CSP has no default-src directive",
                    "The captured CSP does not contain default-src; resource types without their own directives may be less constrained.",
                    "Define a restrictive default-src fallback and explicitly configure required resource directives.",
                ))
            for directive in ("script-src", "default-src"):
                values = directives.get(directive, [])
                unsafe = [value for value in values if value in {"'unsafe-inline'", "'unsafe-eval'", "*"}]
                if unsafe:
                    findings.append(_finding(
                        url, "HC-CSP-WEAK-" + directive.upper().replace("-", "_"), "medium",
                        f"CSP {directive} contains broad or unsafe source expressions",
                        f"The captured {directive} contains: {', '.join(unsafe)}.",
                        "Replace broad sources with a least-privilege allowlist; prefer nonces or hashes instead of unsafe-inline.",
                    ))

        xcto, conflict = _single(headers, "x-content-type-options")
        if not conflict and (xcto is None or xcto.lower() != "nosniff"):
            findings.append(_finding(
                url, "HC-NOSNIFF-MISSING", "low", "X-Content-Type-Options nosniff is missing",
                "The response does not contain the expected nosniff value.",
                "Set X-Content-Type-Options: nosniff.",
            ))

        xfo, xfo_conflict = _single(headers, "x-frame-options")
        frame_ancestors = "frame-ancestors" in directives
        if not xfo_conflict and xfo is None and not frame_ancestors:
            findings.append(_finding(
                url, "HC-FRAME-GUARD-MISSING", "medium", "No framing restriction was observed",
                "Neither X-Frame-Options nor CSP frame-ancestors was present.",
                "Set a suitable X-Frame-Options value and/or a restrictive CSP frame-ancestors directive.",
            ))
        elif xfo and xfo.lower() not in {"deny", "sameorigin"} and not frame_ancestors:
            findings.append(_finding(
                url, "HC-XFO-INVALID", "medium", "X-Frame-Options value is not restrictive",
                f"The captured value is {xfo!r}.",
                "Use DENY or SAMEORIGIN, or enforce framing through CSP frame-ancestors.",
            ))

        referrer, conflict = _single(headers, "referrer-policy")
        safe_referrer = {"no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"}
        if not conflict and (referrer is None or referrer.lower().split(",")[-1].strip() not in safe_referrer):
            findings.append(_finding(
                url, "HC-REFERRER-POLICY", "low", "Referrer-Policy is absent or permissive",
                "The captured response does not advertise a recognized restrictive referrer policy.",
                "Consider strict-origin-when-cross-origin or no-referrer according to application requirements.",
            ))

        permissions, conflict = _single(headers, "permissions-policy")
        if not conflict and permissions is None:
            findings.append(_finding(
                url, "HC-PERMISSIONS-POLICY", "info", "Permissions-Policy is missing",
                "No Permissions-Policy header was observed.",
                "Define explicit browser-feature allowlists for features used by the application.",
            ))

        cors_origin, origin_conflict = _single(headers, "access-control-allow-origin")
        cors_credentials, credentials_conflict = _single(headers, "access-control-allow-credentials")
        if (
            not origin_conflict and not credentials_conflict
            and cors_origin == "*" and cors_credentials and cors_credentials.lower() == "true"
        ):
            findings.append(_finding(
                url, "HC-CORS-WILDCARD-CREDENTIALS", "high",
                "CORS combines wildcard origin with credentials",
                "The response advertises Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true.",
                "Return an explicit trusted origin only when credentials are required; validate Origin against a server-side allowlist.",
            ))
        elif cors_origin == "*":
            findings.append(_finding(
                url, "HC-CORS-WILDCARD", "info", "CORS allows any origin",
                "The captured response allows wildcard cross-origin access. This may be intentional for public resources.",
                "Confirm that the resource is intentionally public and contains no user-specific or sensitive response data.",
            ))

        for header_name in ("server", "x-powered-by"):
            value, conflict = _single(headers, header_name)
            if value and not conflict:
                findings.append(_finding(
                    url, "HC-TECH-DISCLOSURE-" + header_name.upper().replace("-", "_"), "info",
                    f"{header_name} discloses implementation details",
                    f"The captured value is {value[:256]!r}.",
                    "Remove or minimize unnecessary version and platform disclosure where operationally practical.",
                ))

    findings.sort(key=lambda item: (item["target"], item["rule_id"]))
    return {
        "schema_version": "1.0",
        "mode": "offline_header_assessment",
        "network_activity": False,
        "assets": assets,
        "findings": findings,
        "summary": {
            "responses": len(assets),
            "findings": len(findings),
            "high": sum(item["severity"] == "high" for item in findings),
            "medium": sum(item["severity"] == "medium" for item in findings),
        },
        "limitations": [
            "Only captured response metadata is analyzed; HeaderCheck performs no network requests.",
            "A missing header is not proof of exploitability; application context and proxy behavior can affect policy.",
            "CSP parsing is a conservative structural check, not a complete browser policy simulator.",
            "CORS findings describe the captured header combination and do not model browser origin, credential or preflight context.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, help="captured response metadata JSON")
    parser.add_argument("--out")
    args = parser.parse_args()
    try:
        report = analyze(load(args.input))
        if args.out:
            if Path(args.out).resolve() == Path(args.input).resolve():
                raise ValueError("--out must not overwrite the input file")
            Path(args.out).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        else:
            print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"header-check: refused: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
