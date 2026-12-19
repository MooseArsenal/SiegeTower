"""
Scan import: Bulwark native JSON and SARIF → findings, under an engagement.
"""
import importlib
import io
import json

import pytest
from fastapi.testclient import TestClient

ADMIN_PW = "test-admin-pw-123"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("SIEGETOWER_DB", str(tmp_path / "imp.db"))
    monkeypatch.setenv("SIEGETOWER_EVIDENCE_DIR", str(tmp_path / "ev"))
    monkeypatch.setenv("SIEGETOWER_ADMIN_PASSWORD", ADMIN_PW)
    monkeypatch.setenv("SIEGETOWER_ADMIN_USERNAME", "admin")
    from server.security import generate_key
    monkeypatch.setenv("SIEGETOWER_ENCRYPTION_KEY", generate_key())
    import server.security as sec; importlib.reload(sec)
    import server.db as db; importlib.reload(db)
    import server.app as app_mod; importlib.reload(app_mod)
    with TestClient(app_mod.app) as c:
        yield c


def _auth(client):
    r = client.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PW})
    return {"Authorization": "Bearer " + r.json()["token"]}


BULWARK = {
    "target": "https://acme.example.com",
    "profile": "web",
    "findings": [
        {"title": "Missing Strict-Transport-Security header", "severity": "MEDIUM",
         "description": "HSTS not set.", "remediation": "Add HSTS.",
         "source": "headers", "owasp_category": "A05", "cwe_id": 319,
         "references": ["https://owasp.org/hsts"]},
        {"title": "Outdated OpenSSL (CVE-2022-0778)", "severity": "HIGH",
         "description": "Vulnerable TLS lib.", "cve_id": "CVE-2022-0778",
         "cvss_score": 7.5, "source": "tls"},
    ],
}

SARIF = {
    "version": "2.1.0",
    "runs": [{
        "tool": {"driver": {"name": "Bulwark", "rules": [
            {"id": "bulwark/headers/CWE-319", "shortDescription": {"text": "Cleartext transmission"},
             "fullDescription": {"text": "Sensitive data over HTTP."},
             "help": {"text": "Use TLS."}, "helpUri": "https://example/help",
             "properties": {"security-severity": "6.5"}},
        ]}},
        "results": [
            {"ruleId": "bulwark/headers/CWE-319", "level": "warning",
             "message": {"text": "Cleartext transmission of sensitive data"},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "https://acme.example.com/login"}}}],
             "properties": {"severity": "MEDIUM", "source": "headers"}},
        ],
        "properties": {"target": "https://acme.example.com"},
    }],
}


def _import(client, h, eid, payload, name="scan.json"):
    return client.post("/api/imports", headers=h,
                       data={"engagement_id": eid},
                       files={"file": (name, json.dumps(payload).encode(), "application/json")})


def test_import_bulwark_json(client):
    h = _auth(client)
    eid = client.post("/api/engagements", headers=h, json={"name": "Job"}).json()["id"]
    r = _import(client, h, eid, BULWARK)
    assert r.status_code == 201, r.text
    assert r.json()["source"] == "bulwark"
    assert r.json()["imported"] == 2

    findings = client.get("/api/findings", headers=h, params={"engagement_id": eid}).json()["findings"]
    by_title = {f["title"]: f for f in findings}
    hsts = by_title["Missing Strict-Transport-Security header"]
    assert hsts["severity"] == "medium"
    assert hsts["cwe"] == "CWE-319"
    assert "https://acme.example.com" in hsts["affected_assets"]
    tls = by_title["Outdated OpenSSL (CVE-2022-0778)"]
    assert tls["severity"] == "high" and tls["cvss_score"] == 7.5
    assert "CVE-2022-0778" in tls["references"]


def test_import_sarif(client):
    h = _auth(client)
    eid = client.post("/api/engagements", headers=h, json={"name": "Job"}).json()["id"]
    r = _import(client, h, eid, SARIF, name="results.sarif")
    assert r.status_code == 201, r.text
    assert r.json()["source"] == "sarif" and r.json()["imported"] == 1
    f = client.get("/api/findings", headers=h, params={"engagement_id": eid}).json()["findings"][0]
    assert f["severity"] == "medium"
    assert f["cvss_score"] == 6.5   # from security-severity
    assert "https://acme.example.com/login" in f["affected_assets"]


def test_import_dedupes(client):
    h = _auth(client)
    eid = client.post("/api/engagements", headers=h, json={"name": "Job"}).json()["id"]
    dupe = {"target": "t", "findings": [
        {"title": "Same", "severity": "LOW"}, {"title": "Same", "severity": "LOW"}]}
    r = _import(client, h, eid, dupe)
    assert r.json()["imported"] == 1


def test_import_rejects_garbage(client):
    h = _auth(client)
    eid = client.post("/api/engagements", headers=h, json={"name": "Job"}).json()["id"]
    r = client.post("/api/imports", headers=h, data={"engagement_id": eid},
                    files={"file": ("x.json", b"{\"nope\": 1}", "application/json")})
    assert r.status_code == 400


def test_import_requires_auth(client):
    r = client.post("/api/imports", data={"engagement_id": "x"},
                    files={"file": ("x.json", b"{}", "application/json")})
    assert r.status_code == 401


# ── Bulwark: dashboard export shape, extra fields, PASS rows ──────

from server import importers  # noqa: E402

DASHBOARD_OLD = {   # the dashboard export before it gained the CLI's fields
    "scan": {"id": "s1", "target": "https://shop.example.com", "scan_type": "web",
             "status": "COMPLETED", "risk_score": 71},
    "findings": [
        {"id": "f1", "title": "SQL injection in search", "severity": "CRITICAL",
         "cvss_score": 9.8, "cve_id": "CVE-2024-1111", "owasp_category": "A03:2021",
         "killchain_phase": "exploitation", "remediation": "Use parameterised queries.",
         "compliance": {"pci_dss": ["6.5.1"]}},
        {"id": "f2", "title": "TLS 1.2 supported", "severity": "PASS"},
        {"id": "f3", "title": "Server banner disclosed", "severity": "INFO",
         "remediation": "Hide the banner."},
    ],
}

DASHBOARD_NEW = {   # bulwark-scan/1: superset of the CLI output
    "format": "bulwark-scan/1", "tool": "bulwark", "target": "https://shop.example.com",
    "scan": {"id": "s1", "target": "https://shop.example.com"},
    "findings": [
        {"id": "f1", "title": "Reflected XSS", "severity": "HIGH", "cvss_score": 7.1,
         "cve_id": None, "owasp_category": "A03:2021", "remediation": "Encode output.",
         "source": "xss", "cwe_id": "CWE-79", "description": "Input is reflected.",
         "evidence": "<script>alert(1)</script>", "references": ["https://owasp.org/xss", ""],
         "is_in_kev": True, "mitre_technique_id": "T1189",
         "url": "https://shop.example.com/search?q=1", "asset": "https://shop.example.com",
         "target": "https://shop.example.com"},
        {"id": "f2", "title": "Weak thing", "severity": "LOW", "mitre_technique_id": "not-an-id",
         "cwe_id": "javascript:alert(1)", "cvss_score": "eleven"},
    ],
}


def test_bulwark_dashboard_export_keeps_its_content():
    source, findings = importers.parse(DASHBOARD_OLD)
    assert source == "bulwark"
    by = {f["title"]: f for f in findings}
    # PASS rows are checks that passed, not findings.
    assert set(by) == {"SQL injection in search", "Server banner disclosed"}
    sqli = by["SQL injection in search"]
    assert sqli["affected_assets"] == ["https://shop.example.com"]   # from scan.target
    assert sqli["severity"] == "critical" and sqli["cvss_score"] == 9.8
    assert "CVE-2024-1111" in sqli["references"]
    assert sqli["remediation"] == "Use parameterised queries."
    assert "A03:2021" in sqli["tags"] and "bulwark" in sqli["tags"]
    assert by["Server banner disclosed"]["severity"] == "informational"
    assert by["Server banner disclosed"]["affected_assets"] == ["https://shop.example.com"]


def test_bulwark_new_export_fields_are_carried():
    _source, findings = importers.parse(DASHBOARD_NEW)
    xss, weak = findings
    assert xss["cwe"] == "CWE-79"
    assert xss["description"] == "Input is reflected.\n\nEvidence: <script>alert(1)</script>"
    assert xss["references"] == ["https://owasp.org/xss"]
    # The finding's own URL first, then the asset it belongs to.
    assert xss["affected_assets"] == ["https://shop.example.com/search?q=1",
                                      "https://shop.example.com"]
    assert xss["technique_ids"] == ["T1189"]
    assert {"imported", "bulwark", "xss", "A03:2021", "cisa-kev"} <= set(xss["tags"])
    # Values that are not what they claim to be are dropped, not passed through.
    assert weak["technique_ids"] == [] and weak["cwe"] is None and weak["cvss_score"] is None
    assert weak["affected_assets"] == ["https://shop.example.com"]


@pytest.mark.parametrize("word,expected", [
    ("CRITICAL", "critical"), ("HIGH", "high"), ("MEDIUM", "medium"), ("LOW", "low"),
    ("INFO", "informational"), ("info", "informational"), ("Informational", "informational"),
])
def test_bulwark_severity_words(word, expected):
    _s, findings = importers.parse({"target": "t", "findings": [{"title": "x", "severity": word}]})
    assert findings[0]["severity"] == expected


@pytest.mark.parametrize("word", ["PASS", "pass", "Passed"])
def test_bulwark_pass_is_skipped(word):
    _s, findings = importers.parse({"target": "t", "findings": [
        {"title": "ok check", "severity": word}, {"title": "real", "severity": "LOW"}]})
    assert [f["title"] for f in findings] == ["real"]


def test_bulwark_cli_shape_still_imports_identically():
    _s, findings = importers.parse(BULWARK)
    hsts = findings[0]
    assert hsts["cwe"] == "CWE-319" and hsts["affected_assets"] == ["https://acme.example.com"]
    assert hsts["tags"] == ["imported", "bulwark", "headers", "A05"]


def test_import_dashboard_export_end_to_end(client):
    h = _auth(client)
    eid = client.post("/api/engagements", headers=h, json={"name": "Job"}).json()["id"]
    r = _import(client, h, eid, DASHBOARD_OLD)
    assert r.status_code == 201, r.text
    assert r.json()["source"] == "bulwark" and r.json()["imported"] == 2
    r = _import(client, h, eid, DASHBOARD_NEW)
    assert r.status_code == 201, r.text
    findings = client.get("/api/findings", headers=h, params={"engagement_id": eid}).json()["findings"]
    xss = next(f for f in findings if f["title"] == "Reflected XSS")
    assert xss["cwe"] == "CWE-79" and xss["technique_ids"] == ["T1189"]
    assert "https://shop.example.com/search?q=1" in xss["affected_assets"]


@pytest.mark.parametrize("payload", [
    {"findings": ["not a dict"]},
    {"findings": [None]},
    {"runs": [{"results": ["nope"]}]},
])
def test_import_rejects_malformed_entries(client, payload):
    h = _auth(client)
    eid = client.post("/api/engagements", headers=h, json={"name": "Job"}).json()["id"]
    assert _import(client, h, eid, payload).status_code == 400


def test_importer_tolerates_wrong_types_everywhere():
    junk = {"target": ["x"], "scan": "nope", "findings": [
        {"title": {"a": 1}, "severity": 7, "references": "http://x", "evidence": ["e"],
         "cve_id": {"x": 1}, "url": 5, "cvss_score": True, "is_in_kev": "yes"}]}
    _s, findings = importers.parse(junk)
    f = findings[0]
    assert f["title"] == "Imported finding" and f["severity"] is None
    assert f["references"] == [] and f["cvss_score"] is None
    assert f["affected_assets"] == ["5"] and "cisa-kev" not in f["tags"]
    sarif_junk = {"runs": ["x", {"tool": "y", "results": [
        {"ruleId": ["a"], "message": "m", "locations": "l", "properties": []}]},
        {"tool": {"driver": {"rules": ["r", {"id": 5}]}}, "results": None}]}
    _s, findings = importers.parse(sarif_junk)
    assert len(findings) == 1 and findings[0]["title"] == "Finding"


# ── SARIF: no lost findings, CWE, split help ──────────────────────

def _res(rule, text, uri="https://acme.example.com/", **props):
    return {"ruleId": rule, "level": "warning", "message": {"text": text},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
            "properties": props}


SARIF_SHARED_RULE = {
    "version": "2.1.0",
    "runs": [{
        "tool": {"driver": {"name": "Bulwark",
                            "informationUri": "https://github.com/MooseArsenal/bulwark",
                            "rules": [
            {"id": "bulwark/headers/CWE-693",
             "shortDescription": {"text": "Missing Content-Security-Policy header"},
             "fullDescription": {"text": "CSP is not set."},
             "helpUri": "https://owasp.org/csp",
             "help": {"text": "**Remediation:** Send a Content-Security-Policy header.\n\n"
                              "Start with default-src 'self'.\n\n"
                              "OWASP: A05:2021\n\n"
                              "**References:**\n- https://owasp.org/csp\n- https://csp.example/guide"},
             "properties": {"security-severity": "5.5",
                            "tags": ["security", "owasp-a05:2021", "cwe-693"]}},
            {"id": "other/no-help", "shortDescription": {"text": "Rule title only"},
             "helpUri": "https://github.com/MooseArsenal/bulwark",
             "help": {"text": "See finding details."},
             "properties": {"tags": ["external/cwe/cwe-79"]}},
            {"id": "third/props", "shortDescription": {"text": "Props rule"},
             "help": {"text": "Patch it."}, "properties": {"cwe": 22}},
        ]}},
        "results": [
            _res("bulwark/headers/CWE-693", "Content-Security-Policy header is missing.\n\nEvidence: none sent"),
            _res("bulwark/headers/CWE-693", "X-Frame-Options header is missing."),
            _res("bulwark/headers/CWE-693", "X-Frame-Options header is missing.",
                 uri="https://acme.example.com/admin"),
            _res("bulwark/headers/CWE-693", "X-Frame-Options header is missing."),   # exact repeat
            _res("other/no-help", ""),
            _res("third/props", "L" * 400, cve_id="CVE-2020-0001", in_kev=True),
            _res("unknown/rule", "Something with no rule entry"),
            {"ruleId": "bulwark/tls/CWE-326", "kind": "pass", "message": {"text": "TLS ok"}},
        ],
        "properties": {"target": "https://acme.example.com"},
    }],
}


def test_sarif_results_sharing_a_rule_stay_separate():
    source, findings = importers.parse(SARIF_SHARED_RULE)
    assert source == "sarif"
    titles = [f["title"] for f in findings]
    # Three distinct findings from one rule (two messages; one at a second
    # location) — only the exact repeat and the 'pass' result are dropped.
    assert titles[:3] == ["Content-Security-Policy header is missing.",
                          "X-Frame-Options header is missing.",
                          "X-Frame-Options header is missing."]
    assert findings[1]["affected_assets"] != findings[2]["affected_assets"]
    assert len(findings) == 6
    # Title is the first line; the full message stays in the description.
    assert findings[0]["description"].endswith("Evidence: none sent")
    # Empty message -> the rule's description; no rule at all -> the message.
    assert findings[3]["title"] == "Rule title only"
    assert findings[5]["title"] == "Something with no rule entry"
    # A long single-line message is capped for the title.
    assert len(findings[4]["title"]) <= 160 and findings[4]["title"].endswith("…")
    assert len(findings[4]["description"]) == 400


def test_sarif_cwe_from_rule_id_tags_and_properties():
    _s, findings = importers.parse(SARIF_SHARED_RULE)
    assert findings[0]["cwe"] == "CWE-693"       # bulwark/{source}/{cwe} rule id
    assert findings[3]["cwe"] == "CWE-79"        # external/cwe/cwe-79 tag
    assert findings[4]["cwe"] == "CWE-22"        # properties.cwe
    assert findings[5]["cwe"] is None
    only_tag = {"runs": [{"tool": {"driver": {"name": "X", "rules": [
        {"id": "r1", "properties": {"tags": ["security", "CWE-89"]}}]}},
        "results": [_res("r1", "SQLi")]}]}
    assert importers.parse(only_tag)[1][0]["cwe"] == "CWE-89"
    owasp_id = {"runs": [{"tool": {"driver": {"name": "Bulwark"}},
                          "results": [_res("bulwark/headers/A05:2021", "No CWE here")]}]}
    assert importers.parse(owasp_id)[1][0]["cwe"] is None


def test_sarif_bulwark_help_text_is_split():
    _s, findings = importers.parse(SARIF_SHARED_RULE)
    f = findings[0]
    assert f["remediation"] == ("Send a Content-Security-Policy header.\n\n"
                                "Start with default-src 'self'.")
    assert f["references"] == ["https://owasp.org/csp", "https://csp.example/guide"]
    assert "A05:2021" in f["tags"]
    # The placeholder help and the tool's own home page are not content.
    assert findings[3]["remediation"] is None and findings[3]["references"] == []
    # Plain help text (no Bulwark markers) is the remediation as written.
    assert findings[4]["remediation"] == "Patch it."
    assert findings[4]["references"] == ["CVE-2020-0001"] and "cisa-kev" in findings[4]["tags"]


def test_split_help_edge_cases():
    assert importers.split_help(None) == (None, [], None)
    assert importers.split_help("  ") == (None, [], None)
    assert importers.split_help("Just do the thing.") == ("Just do the thing.", [], None)
    assert importers.split_help("**References:**\n- https://a\n- https://a\n* https://b") == (
        None, ["https://a", "https://b"], None)
    assert importers.split_help("OWASP: A01\n\n**Remediation:** Fix") == (
        "Fix", [], "A01")
    assert importers.split_help("**Remediation:** Fix\n\nOWASP: A01:2021") == (
        "Fix", [], "A01:2021")


def test_import_sarif_end_to_end_keeps_every_finding(client):
    h = _auth(client)
    eid = client.post("/api/engagements", headers=h, json={"name": "Job"}).json()["id"]
    r = _import(client, h, eid, SARIF_SHARED_RULE, name="results.sarif")
    assert r.status_code == 201, r.text
    assert r.json()["imported"] == 6
    findings = client.get("/api/findings", headers=h, params={"engagement_id": eid}).json()["findings"]
    assert sum(1 for f in findings if f["cwe"] == "CWE-693") == 3
