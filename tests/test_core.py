import pytest

from headercheck.cli import analyze


def response(url="https://portal.example.test", headers=None):
    return {
        "url": url,
        "status": 200,
        "headers": headers if headers is not None else [],
    }


def rules(report):
    return {item["rule_id"]: item for item in report["findings"]}


def test_missing_headers_are_reported_without_network_activity():
    report = analyze({"responses": [response()]})
    findings = rules(report)
    assert report["network_activity"] is False
    assert "HC-HSTS-MISSING" in findings
    assert "HC-CSP-MISSING" in findings
    assert "HC-NOSNIFF-MISSING" in findings
    assert "HC-FRAME-GUARD-MISSING" in findings


def test_valid_headers_suppress_expected_findings():
    report = analyze({
        "responses": [response(headers=[
            {"name": "Strict-Transport-Security", "value": "max-age=31536000; includeSubDomains"},
            {"name": "Content-Security-Policy", "value": "default-src 'self'; script-src 'self'; frame-ancestors 'none'"},
            {"name": "X-Content-Type-Options", "value": "nosniff"},
            {"name": "Referrer-Policy", "value": "strict-origin-when-cross-origin"},
            {"name": "Permissions-Policy", "value": "camera=(), microphone=()"},
        ])]
    })
    findings = rules(report)
    assert not any(rule.startswith("HC-HSTS") for rule in findings)
    assert "HC-CSP-MISSING" not in findings
    assert "HC-NOSNIFF-MISSING" not in findings
    assert "HC-FRAME-GUARD-MISSING" not in findings
    assert "HC-REFERRER-POLICY" not in findings


def test_conflicting_duplicate_security_headers_are_reported():
    report = analyze({"responses": [response(headers=[
        {"name": "X-Frame-Options", "value": "DENY"},
        {"name": "x-frame-options", "value": "ALLOWALL"},
    ])]})
    assert "HC-DUPLICATE-X_FRAME_OPTIONS" in rules(report)


def test_cors_wildcard_with_credentials_is_high_severity():
    report = analyze({"responses": [response(headers=[
        {"name": "Access-Control-Allow-Origin", "value": "*"},
        {"name": "Access-Control-Allow-Credentials", "value": "true"},
    ])]})
    finding = rules(report)["HC-CORS-WILDCARD-CREDENTIALS"]
    assert finding["severity"] == "high"


def test_permissive_csp_and_weak_hsts_are_reported():
    report = analyze({"responses": [response(headers=[
        {"name": "Strict-Transport-Security", "value": "max-age=60"},
        {"name": "Content-Security-Policy", "value": "default-src *; script-src 'unsafe-inline'"},
    ])]})
    found = rules(report)
    assert "HC-HSTS-SHORT" in found
    assert "HC-CSP-WEAK-DEFAULT_SRC" in found
    assert "HC-CSP-WEAK-SCRIPT_SRC" in found


def test_hsts_is_not_required_for_plain_http_response():
    report = analyze({"responses": [response("http://portal.example.test", headers=[])]})
    assert "HC-HSTS-MISSING" not in rules(report)


def test_invalid_header_name_and_control_characters_are_rejected():
    with pytest.raises(ValueError, match="invalid header name"):
        analyze({"responses": [response(headers=[{"name": "Bad Header", "value": "x"}])]})
    with pytest.raises(ValueError, match="invalid header value"):
        analyze({"responses": [response(headers=[{"name": "X-Test", "value": "ok\r\nInjected: yes"}])] })


def test_duplicate_response_urls_and_invalid_status_are_rejected():
    with pytest.raises(ValueError, match="duplicate response URL"):
        analyze({"responses": [response(), response()]})
    with pytest.raises(ValueError, match="HTTP status integer"):
        analyze({"responses": [{**response(), "status": True}]})


def test_absolute_url_with_userinfo_is_rejected():
    with pytest.raises(ValueError, match="without user information"):
        analyze({"responses": [response("https://user:pass@example.test")]})


def test_input_must_contain_response_array():
    with pytest.raises(ValueError, match="non-empty array"):
        analyze({"responses": []})


def test_query_and_fragment_are_removed_from_findings_and_output():
    report = analyze({
        "responses": [
            response(
                "https://portal.example.test/login?access_token=secret-value&session_id=private-value#section"
            )
        ]
    })
    serialized = str(report)
    assert "secret-value" not in serialized
    assert "private-value" not in serialized
    assert "access_token" not in serialized
    assert report["assets"][0]["url"] == "https://portal.example.test/login"
    assert all("?" not in finding["target"] for finding in report["findings"])
