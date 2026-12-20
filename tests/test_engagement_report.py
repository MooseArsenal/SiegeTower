"""
The engagement report: RoE + plan + log timeline + findings + ATT&CK summary +
detection picture, as HTML and PDF. Every value is escaped.
"""
import io
from html.parser import HTMLParser

import pytest

from siege_tower.playbook import DEFAULT_PLAYBOOK

PLAY_IDS = sorted(p.technique_id for p in DEFAULT_PLAYBOOK)
XSS = '<script>alert(1)</script><img src=x onerror=alert(2)>"\'&'
URL_BAIT = "http://evil.invalid/beacon.png"


def _seed(loop, hostile=False):
    bad = XSS if hostile else ""
    a, b, c = PLAY_IDS[:3]
    eid = loop.engagement(
        name="Acme external " + bad, client="Acme Corp " + bad, authorization_ref="SOW-42 " + bad,
        objective="domain_admin", box_type="grey",
        in_scope_targets=["app.acme.example", "10.20.0.0/16"], out_of_scope=["hr.acme.example"],
        roe_notes="No testing on Fridays. " + bad,
        plan=[{"uid": "s1", "tid": a}, {"uid": "s2", "tid": b}, {"uid": "s3", "tid": c}],
        logs={"s3": {"outcome": "failed"}})
    post = lambda **body: loop.client.post(f"/api/engagements/{eid}/log",
                                           headers=loop.admin, json=body)
    first = post(step_uid="s1", outcome="attempted", notes="first try").json()
    assert post(step_uid="s1", outcome="succeeded", target="app.acme.example",
                notes="Foothold gained.\nSecond line. " + bad, evidence_ref="shot-01.png",
                evidence_sha256="b" * 64, supersedes=first["id"]).status_code == 201
    assert post(step_uid="s2", outcome="stopped", notes="EDR killed it").status_code == 201
    r = loop.client.post("/api/findings", headers=loop.admin, json={
        "title": "SQL injection in login " + bad, "engagement_id": eid, "severity": "high",
        "cwe": "CWE-89", "affected_assets": ["https://app.acme.example/login"],
        "description": "The login form is injectable. " + bad + " ![x](" + URL_BAIT + ")",
        "remediation": "Use parameterised queries. " + bad, "technique_ids": [a, "T1190"],
        "references": [URL_BAIT]})
    assert r.status_code == 201, r.text
    layer = {"name": "SOC coverage " + bad, "domain": "enterprise-attack", "techniques": [
        {"techniqueID": a, "metadata": [{"name": "result", "value": "missed"}]},
        {"techniqueID": b, "metadata": [{"name": "result", "value": "detected"}]},
        {"techniqueID": PLAY_IDS[6], "metadata": [{"name": "result", "value": "missed"}]}]}
    assert loop.upload("/api/imports/coverage", eid, layer).status_code == 201
    return eid


def _get(loop, eid, fmt, headers=None):
    return loop.client.get(f"/api/engagements/{eid}/engagement-report?format={fmt}",
                           headers=headers or loop.admin)


def test_json_context_has_every_section(loop):
    eid = _seed(loop)
    ctx = _get(loop, eid, "json").json()
    a, b, c = PLAY_IDS[:3]
    assert [s["result"] for s in ctx["steps"]] == ["succeeded", "stopped", "stopped"]
    assert [s["result_source"] for s in ctx["steps"]] == ["log", "log", "step notes"]
    assert [s["detection"] for s in ctx["steps"]] == ["missed", "detected", "none"]
    # Timeline: standing entries in order, the superseded one counted not shown.
    assert [t["outcome"] for t in ctx["timeline"]] == ["succeeded", "stopped"]
    assert ctx["timeline_superseded"] == 1 and ctx["timeline"][0]["corrects_earlier"] is True
    assert ctx["timeline"][0]["operator"] == "admin" and ctx["timeline"][0]["step"] == 1
    assert ctx["timeline"][0]["at"] <= ctx["timeline"][1]["at"]
    f = ctx["findings"][0]
    assert f["cwe"] == "CWE-89" and f["affected_assets"] == ["https://app.acme.example/login"]
    assert f["description"] and f["remediation"]
    techs = {t["technique_id"]: t for tac in ctx["attack"]["by_tactic"] for t in tac["techniques"]}
    assert techs[a]["result"] == "succeeded" and techs[a]["findings"] == 1
    assert techs["T1190"]["findings"] == 1
    det = ctx["detection"]
    assert det["plan_counts"] == {"detected": 1, "partial": 0, "missed": 1, "none": 1}
    assert [s["technique_id"] for s in det["succeeded_unseen"]] == [a]
    assert [x["technique_id"] for x in det["blind_spots_untested"]] == [PLAY_IDS[6]]
    assert ctx["roe"]["in_scope_targets"] == ["app.acme.example", "10.20.0.0/16"]
    assert "logo_data_uri" not in ctx


def test_html_report_contains_the_record_and_escapes_everything(loop):
    eid = _seed(loop, hostile=True)
    r = _get(loop, eid, "html")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/html")
    assert "attachment" in r.headers["content-disposition"]
    csp = r.headers["content-security-policy"]
    assert "default-src 'none'" in csp and "sandbox" in csp and "script" not in csp
    doc = r.text
    for section in ("Rules of engagement", "Timeline", "ATT&amp;CK summary", "Detection picture",
                    "Findings", "CWE-89", "Use parameterised queries.", "Foothold gained.",
                    "shot-01.png", "b" * 64, "app.acme.example", "EDR killed it",
                    "Succeeded where the defenders are blind", "blind spot"):
        assert section in doc, section
    assert "first try" not in doc                       # superseded entry is not shown
    # Nothing typed or imported became markup: parsed as a browser would, the
    # only elements are the template's and no attribute loads, links or runs.
    assert doc.count("&lt;script&gt;alert(1)&lt;/script&gt;") >= 6
    tags, attrs = set(), set()

    class P(HTMLParser):
        def handle_starttag(self, tag, a):
            tags.add(tag)
            attrs.update(k for k, _ in a)

    P().feed(doc)
    assert tags <= {"html", "head", "meta", "title", "style", "body", "main", "section", "h1",
                    "h2", "h3", "p", "dl", "dt", "dd", "table", "thead", "tbody", "tr", "th",
                    "td", "span", "div", "footer"}, tags
    assert attrs <= {"lang", "charset", "http-equiv", "content", "name", "class", "style"}, attrs
    assert 'http-equiv="Content-Security-Policy"' in doc and "default-src &#x27;none&#x27;" in doc


def test_pdf_report_renders_hostile_and_long_text_without_fetching(loop, monkeypatch):
    pypdf = pytest.importorskip("pypdf")
    import socket
    import urllib.request

    def boom(*a, **k):
        raise AssertionError("report rendering touched the network")
    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(urllib.request, "urlopen", boom)
    eid = _seed(loop, hostile=True)
    # A note far taller than a page must not break the layout.
    assert loop.client.post(f"/api/engagements/{eid}/log", headers=loop.admin, json={
        "step_uid": "s3", "outcome": "attempted",
        "notes": "line\n" * 2000 + "<b>x" * 2000}).status_code == 201
    r = _get(loop, eid, "pdf")
    assert r.status_code == 200 and r.content[:5] == b"%PDF-"
    assert r.headers["content-type"] == "application/pdf"
    text = "\n".join(page.extract_text() for page in pypdf.PdfReader(io.BytesIO(r.content)).pages)
    for section in ("Rules of engagement", "Timeline", "ATT&CK summary", "Detection picture",
                    "Findings", "CWE-89", "Foothold gained.", "<script>alert(1)</script>"):
        assert section in text, section
    assert "full text in the engagement log" in " ".join(text.split())


def test_empty_engagement_still_produces_both_formats(loop):
    eid = loop.engagement()
    html = _get(loop, eid, "html")
    assert html.status_code == 200 and "No engagement log entries were recorded." in html.text
    assert "Detection picture" not in html.text
    assert _get(loop, eid, "pdf").content[:5] == b"%PDF-"
    assert _get(loop, eid, "json").json()["detection"] is None


def test_report_needs_auth_and_stays_inside_the_tenant(loop):
    eid = _seed(loop)
    for fmt in ("html", "pdf", "json"):
        assert loop.client.get(
            f"/api/engagements/{eid}/engagement-report?format={fmt}").status_code == 401
        assert _get(loop, eid, fmt, headers=loop.other).status_code == 404
        assert _get(loop, eid, fmt, headers=loop.viewer).status_code == 200
    assert _get(loop, eid, "docx").status_code == 400
    assert _get(loop, "no-such-id", "html").status_code == 404


def test_a_hostile_accent_or_logo_never_reaches_the_document():
    from server import engagement_report as er
    rep = {"engagement": {"name": "x"}, "roe": {}, "steps": [], "findings": [],
           "branding": {"accent": "red;}*{background:url(//evil.invalid)",
                        "logo_data_uri": "javascript:alert(1)"}}
    ctx = er.build_context(rep, {"plan": []}, [], None, {})
    assert ctx["accent"] == "B0472C"
    doc = er.to_html(ctx)
    assert "evil.invalid" not in doc and "javascript:" not in doc and "<img" not in doc
