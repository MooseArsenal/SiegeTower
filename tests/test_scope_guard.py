"""
Scope guard: every imported finding is classified against the rules of
engagement; out-of-scope findings are kept, shown, and held back from plans,
reports and exports until an explicit, logged decision includes them.
"""
import json

import pytest

from server import scope

ENG = {
    "in_scope_targets": ["*.example.com", "example.com", "10.0.0.0/8", "192.168.1.10-20",
                         "https://shop.example.org/app", "2001:db8::/32", "the guest wifi"],
    "out_of_scope": ["hr.example.com", "10.9.0.0/16", "https://example.com/admin",
                     "2001:db8:dead::/48", "pay.example.com:8443"],
}


def _status(asset, eng=ENG):
    return scope.classify_asset(asset, *scope.rules_for(eng))["status"]


@pytest.mark.parametrize("asset,expected", [
    # exact hosts and wildcards
    ("example.com", "in"), ("EXAMPLE.com.", "in"), ("app.example.com", "in"),
    ("a.b.example.com", "in"), ("https://app.example.com/login?x=1#f", "in"),
    ("app.example.com:8443", "in"),
    ("evilexample.com", "unknown"), ("example.com.evil.org", "unknown"),
    ("example.org", "unknown"),
    # an explicit out-of-scope entry beats the in-scope wildcard
    ("hr.example.com", "out"), ("https://hr.example.com/payroll", "out"),
    ("HR.Example.COM", "out"), ("vpn.hr.example.com", "out"),
    # URL entries: host + port + path prefix
    ("https://example.com/admin", "out"), ("https://example.com/admin/users", "out"),
    ("https://example.com/administrator", "in"), ("https://example.com/a/../admin/x", "out"),
    ("https://example.com/%61dmin/x", "out"),
    ("https://shop.example.org/app/cart", "in"), ("https://shop.example.org/other", "unknown"),
    ("https://shop.example.org:8443/app", "unknown"), ("shop.example.org", "unknown"),
    ("https://pay.example.com:8443/", "out"), ("https://pay.example.com/", "in"),
    # addresses, networks and ranges
    ("10.1.2.3", "in"), ("http://10.1.2.3:8080/x", "in"), ("10.9.3.3", "out"),
    ("10.8.0.0/15", "out"), ("10.4.0.0/16", "in"), ("11.0.0.1", "unknown"),
    ("10.0.0.0/7", "out"),
    ("192.168.1.10", "in"), ("192.168.1.20", "in"), ("192.168.1.21", "unknown"),
    ("2001:db8::1", "in"), ("http://[2001:db8::1]:8080/", "in"), ("2001:db8:dead::5", "out"),
    ("2001:db9::1", "unknown"),
    # things that cannot be compared are unknown, never in
    ("src/app/login.py", "unknown"), ("the guest wifi", "unknown"), ("", "unknown"),
    ("https://app.example.com@evil.org/", "unknown"),
    ("https://evil.org\\@app.example.com/", "unknown"),
    ("http://app.example.com\x00.evil.org/", "unknown"),
    ("app.example.com evil.org", "unknown"), ("http://[::1", "unknown"),
    ("*.example.com", "unknown"), ("x" * 5000 + ".example.com", "unknown"),
])
def test_asset_classification(asset, expected):
    assert _status(asset) == expected


def test_non_string_assets_and_entries_never_raise():
    rules = scope.rules_for({"in_scope_targets": [None, 5, "a.example"], "out_of_scope": "x"})
    for odd in (None, 5, ["a.example"], {"a": 1}):
        assert scope.classify_asset(odd, *rules)["status"] == "unknown"


def test_a_hostname_is_never_resolved(monkeypatch):
    import socket

    def boom(*a, **k):
        raise AssertionError("scope guard tried to resolve a name")
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    monkeypatch.setattr(socket, "gethostbyname", boom)
    assert _status("db.internal.example.net") == "unknown"
    assert _status("https://app.example.com/") == "in"


def test_finding_status_and_reasons():
    f = lambda *assets: scope.classify_finding({"affected_assets": list(assets)}, ENG)
    assert f("app.example.com", "10.1.1.1")["status"] == "in"
    mixed = f("app.example.com", "hr.example.com")
    assert mixed["status"] == "out" and mixed["held_back"] is True
    assert [a["status"] for a in mixed["assets"]] == ["in", "out"]
    assert mixed["assets"][1]["matched"] == "hr.example.com"
    assert f("app.example.com", "elsewhere.org")["status"] == "unknown"
    assert f()["status"] == "unknown" and f()["held_back"] is False
    none_listed = scope.classify_finding({"affected_assets": ["a.example"]}, {})
    assert none_listed["status"] == "unknown"
    assert "no in-scope target" in none_listed["assets"][0]["reason"]


# ── Import ────────────────────────────────────────────────────────

SCAN = {"target": "https://app.acme.example", "findings": [
    {"title": "In scope", "severity": "HIGH", "url": "https://app.acme.example/login",
     "mitre_technique_id": "T1190"},
    {"title": "Out of scope", "severity": "CRITICAL", "url": "https://hr.acme.example/payroll",
     "mitre_technique_id": "T1078"},
    {"title": "Elsewhere", "severity": "LOW", "url": "https://cdn.other.example/lib.js"},
    {"title": "By address", "severity": "MEDIUM", "host": "10.20.9.9"},
]}


def _eng(loop, **extra):
    return loop.engagement(in_scope_targets=["*.acme.example", "10.20.0.0/16"],
                           out_of_scope=["hr.acme.example", "10.20.9.0/24"], **extra)


def _import(loop, eid, scan=SCAN):
    r = loop.upload("/api/imports", eid, scan)
    assert r.status_code == 201, r.text
    return r.json()


def test_import_classifies_every_finding_and_drops_none(loop):
    eid = _eng(loop)
    body = _import(loop, eid)
    assert body["imported"] == 4
    assert body["scope"] == {"in_scope": 1, "out_of_scope": 2, "unknown": 1, "held_back": 2}
    by = {f["title"]: f for f in body["findings"]}
    assert [by[t]["scope"] for t in ("In scope", "Out of scope", "Elsewhere", "By address")] == [
        "in", "out", "unknown", "out"]
    assert by["Out of scope"]["held_back"] is True and by["In scope"]["held_back"] is False
    assert by["Out of scope"]["assets"][0]["matched"] == "hr.acme.example"
    assert by["By address"]["assets"][0]["matched"] == "10.20.9.0/24"
    # All four are stored and listed, each with its scope picture.
    listed = loop.client.get(f"/api/findings?engagement_id={eid}", headers=loop.admin).json()["findings"]
    assert len(listed) == 4
    assert {f["title"]: f["scope"]["status"] for f in listed} == {
        "In scope": "in", "Out of scope": "out", "Elsewhere": "unknown", "By address": "out"}
    audit = [a for a in loop.db.list_audit(loop.org_id) if a["action"] == "scan_import"][0]
    assert "scope in=1 out=2 unknown=1" in audit["detail"]


def _report_titles(loop, eid):
    rep = loop.client.get(f"/api/engagements/{eid}/report", headers=loop.admin).json()
    return {f["title"] for f in rep["findings"]}, rep["scope"]


def _layer_ids(loop, eid):
    r = loop.client.get(f"/api/engagements/{eid}/navigator", headers=loop.admin)
    return {t["techniqueID"] for t in json.loads(r.content)["techniques"]}


def test_out_of_scope_findings_are_held_back_everywhere_by_default(loop):
    eid = _eng(loop)
    _import(loop, eid)
    titles, summary = _report_titles(loop, eid)
    assert titles == {"In scope", "Elsewhere"}
    assert summary["held_back"] == 2 and "2 findings on out-of-scope assets are held back" in summary["notes"][0]
    assert _layer_ids(loop, eid) == {"T1190"}                 # T1078 came from the held finding
    md = loop.client.get(f"/api/engagements/{eid}/report?format=markdown", headers=loop.admin).text
    assert "Out of scope" not in md.replace("**Out of scope:**", "") and "held back" in md
    html = loop.client.get(f"/api/engagements/{eid}/engagement-report?format=html",
                           headers=loop.admin).text
    assert "hr.acme.example/payroll" not in html and "held back from this report" in html
    for fmt in ("pdf", "docx"):
        assert loop.client.get(f"/api/engagements/{eid}/report?format={fmt}",
                               headers=loop.admin).status_code == 200
    # A client share link shows the same, reduced set.
    share = loop.client.post(f"/api/engagements/{eid}/shares", headers=loop.admin, json={}).json()
    shared = loop.client.get(f"/api/share/{share['token']}").json()
    assert {f["title"] for f in shared["findings"]} == {"In scope", "Elsewhere"}


def _decide(loop, fid, include=True, reason="Client approved by email", headers=None):
    return loop.client.post(f"/api/findings/{fid}/scope-decision", headers=headers or loop.admin,
                            json={"include": include, "reason": reason})


def test_including_one_takes_an_explicit_logged_decision(loop):
    eid = _eng(loop)
    by = {f["title"]: f for f in _import(loop, eid)["findings"]}
    fid = by["Out of scope"]["id"]
    # Saving the finding with made-up fields does not include it.
    r = loop.client.put(f"/api/findings/{fid}", headers=loop.admin, json={
        "scope_decision": {"include": True, "assets": ["https://hr.acme.example/payroll"]},
        "scope": {"status": "in"}, "held_back": False})
    assert r.status_code == 200
    assert "Out of scope" not in _report_titles(loop, eid)[0]
    # A reason is required.
    assert _decide(loop, fid, reason="").status_code == 422
    assert loop.client.post(f"/api/findings/{fid}/scope-decision", headers=loop.admin,
                            json={"include": True}).status_code == 422
    r = _decide(loop, fid)
    assert r.status_code == 200, r.text
    sc = r.json()["scope"]
    assert sc["status"] == "out" and sc["held_back"] is False and sc["included_by_decision"] is True
    assert sc["decision"]["by"] == "admin" and sc["decision"]["reason"] == "Client approved by email"
    titles, summary = _report_titles(loop, eid)
    assert "Out of scope" in titles and "By address" not in titles
    assert summary["held_back"] == 1 and summary["included_by_decision"] == 1
    assert "T1078" in _layer_ids(loop, eid)
    audit = [a for a in loop.db.list_audit(loop.org_id) if a["action"] == "finding_scope_include"]
    assert len(audit) == 1 and audit[0]["target_id"] == fid and audit[0]["actor_id"]
    # The decision can be reversed, and that is logged too.
    assert _decide(loop, fid, include=False, reason="Changed our mind").status_code == 200
    assert "Out of scope" not in _report_titles(loop, eid)[0]
    assert [a["action"] for a in loop.db.list_audit(loop.org_id)].count("finding_scope_exclude") == 1
    history = loop.db.get_finding(fid, loop.org_id)["scope_history"]
    assert [h["include"] for h in history] == [True, False]


def test_a_decision_does_not_cover_an_asset_added_later(loop):
    eid = _eng(loop)
    fid = {f["title"]: f for f in _import(loop, eid)["findings"]}["Out of scope"]["id"]
    assert _decide(loop, fid).status_code == 200
    loop.client.put(f"/api/findings/{fid}", headers=loop.admin, json={
        "affected_assets": ["https://hr.acme.example/payroll", "10.20.9.77"]})
    f = loop.client.get(f"/api/findings/{fid}", headers=loop.admin).json()
    assert f["scope"]["held_back"] is True
    assert "Out of scope" not in _report_titles(loop, eid)[0]


def test_changing_the_rules_reclassifies_existing_findings(loop):
    eid = _eng(loop)
    _import(loop, eid)
    loop.client.put(f"/api/engagements/{eid}", headers=loop.admin,
                    json={"out_of_scope": ["app.acme.example"]})
    titles, _ = _report_titles(loop, eid)
    assert titles == {"Out of scope", "Elsewhere", "By address"}


def test_decision_rules_roles_and_tenancy(loop):
    eid = _eng(loop)
    by = {f["title"]: f for f in _import(loop, eid)["findings"]}
    out_id, in_id = by["Out of scope"]["id"], by["In scope"]["id"]
    assert _decide(loop, in_id).status_code == 409             # nothing to decide
    assert _decide(loop, out_id, headers=loop.viewer).status_code == 403
    assert _decide(loop, out_id, headers=loop.other).status_code == 404
    assert loop.client.post(f"/api/findings/{out_id}/scope-decision",
                            json={"include": True, "reason": "x y z"}).status_code == 401
    assert loop.client.post(f"/api/findings/{out_id}/scope-decision", headers=loop.admin, json={
        "include": True, "reason": "ok ok", "by": "someone"}).status_code == 422
    assert _decide(loop, "no-such-finding").status_code == 404
    assert loop.client.get(f"/api/findings/{out_id}", headers=loop.other).status_code == 404
    assert "Out of scope" not in _report_titles(loop, eid)[0]
    # A viewer sees the classification.
    f = loop.client.get(f"/api/findings/{out_id}", headers=loop.viewer).json()
    assert f["scope"]["status"] == "out" and f["scope"]["held_back"] is True


def test_hand_entered_findings_are_guarded_the_same_way(loop):
    eid = _eng(loop)
    r = loop.client.post("/api/findings", headers=loop.admin, json={
        "title": "Typed in", "engagement_id": eid, "affected_assets": ["hr.acme.example"]})
    assert r.status_code == 201
    assert _report_titles(loop, eid)[0] == set()
    # A finding with no engagement has no rules to be checked against.
    loose = loop.client.post("/api/findings", headers=loop.admin,
                             json={"title": "Loose", "affected_assets": ["hr.acme.example"]}).json()
    assert "scope" not in loop.client.get(f"/api/findings/{loose['id']}", headers=loop.admin).json()


def test_ai_play_suggestions_never_see_a_finding_the_guard_holds():
    from server import ai_assist
    from siege_tower.playbook import DEFAULT_PLAYBOOK
    # The AI module's own matcher has no out-of-scope list to go on here; the
    # guard's hold alone keeps the finding from being sent (no client exists, so
    # any attempt to call the API would fail the test).
    f = {"id": "f1", "title": "Held", "tags": ["imported", "bulwark"],
         "affected_assets": ["vpn.hr.acme.example"]}
    assert ai_assist.is_imported(f)
    payload, _usage = ai_assist.suggest_plays({"out_of_scope": []}, [f], DEFAULT_PLAYBOOK,
                                              held_ids=frozenset({"f1"}))
    assert payload["suggestions"] == [] and payload.get("called") is False
    assert payload["excluded_findings"] == [
        {"finding_id": "f1", "title": "Held", "reason": "held back by the scope guard"}]
