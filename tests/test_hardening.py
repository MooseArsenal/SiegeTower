"""
Regression tests for the security hardening pass: streaming body cap, PDF
markup escaping, input constraints, SSO account binding / browser binding,
forced password change, purge erasing evidence, public share projection.
"""
import importlib
import io

import pytest
from fastapi.testclient import TestClient

ADMIN_PW = "test-admin-pw-123"


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("SIEGETOWER_DB", str(tmp_path / "h.db"))
    monkeypatch.setenv("SIEGETOWER_EVIDENCE_DIR", str(tmp_path / "ev"))
    monkeypatch.setenv("SIEGETOWER_ADMIN_PASSWORD", ADMIN_PW)
    monkeypatch.setenv("SIEGETOWER_ADMIN_USERNAME", "admin")
    monkeypatch.setenv("SIEGETOWER_OIDC_ISSUER", "https://idp.example")
    monkeypatch.setenv("SIEGETOWER_OIDC_CLIENT_ID", "client1")
    monkeypatch.setenv("SIEGETOWER_OIDC_CLIENT_SECRET", "s3cret")
    monkeypatch.setenv("SIEGETOWER_OIDC_REDIRECT_URI", "http://testserver/api/auth/sso/callback")
    from server.security import generate_key
    monkeypatch.setenv("SIEGETOWER_ENCRYPTION_KEY", generate_key())
    import server.security as sec; importlib.reload(sec)
    import server.db as db; importlib.reload(db)
    import server.evidence_store as es; importlib.reload(es)
    import server.sso as sso; importlib.reload(sso)
    import server.app as app_mod; importlib.reload(app_mod)
    return app_mod, db, sso, tmp_path


@pytest.fixture()
def client(env):
    with TestClient(env[0].app) as c:
        yield c


def _auth(client, username="admin", password=ADMIN_PW):
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    return {"Authorization": "Bearer " + r.json()["token"]}


# ── Body size cap is enforced on the stream, not just Content-Length ──

def test_chunked_body_without_content_length_is_capped(client):
    def chunks():
        for _ in range(40):                 # 40 × 64 KiB = 2.5 MiB > 1 MiB cap
            yield b"a" * 65536
    r = client.post("/api/auth/login", content=chunks(),
                    headers={"Content-Type": "application/json"})
    assert r.status_code == 413


def test_normal_requests_still_work(client):
    assert client.get("/api/engagements", headers=_auth(client)).status_code == 200


# ── Stored markup can't reach the PDF renderer or the UI ──

def test_outcome_must_be_a_known_value(client):
    h = _auth(client)
    r = client.post("/api/engagements", headers=h, json={
        "name": "E", "plan": [{"uid": "u1", "tid": "T1190"}],
        "logs": {"u1": {"outcome": '<img src="http://a.co/x"/>'}}})
    assert r.status_code == 422


@pytest.mark.parametrize("field,value", [
    ("objective", "<b>x</b>"),
    ("box_type", "<i>"),
    ("scope_platforms", ["<meta http-equiv=refresh>"]),
    ("restrictions", ["<style>"]),
])
def test_identifier_fields_reject_markup(client, field, value):
    r = client.post("/api/engagements", headers=_auth(client),
                    json={"name": "E", field: value})
    assert r.status_code == 422


def test_timestamps_reject_markup(client):
    r = client.post("/api/engagements", headers=_auth(client), json={
        "name": "E", "plan": [{"uid": "u1", "tid": "T1190"}],
        "logs": {"u1": {"startedAt": '<meta http-equiv=refresh content="0;url=//e.tld">'}}})
    assert r.status_code == 422


def test_pdf_escapes_outcome_label(env):
    """Even if a bad value is already stored, export must not parse it as markup."""
    from server import report_export
    ctx = {"engagement": {"name": "E"}, "roe": {}, "summary": {}, "findings": [],
           "steps": [{"index": 0, "name": "Step", "technique_id": "T1190",
                      "tactic": "initial-access", "outcome": "<b>"}],
           "branding": {}}
    assert report_export.to_pdf(ctx)[:4] == b"%PDF"


def test_download_header_handles_non_latin_names(client):
    h = _auth(client)
    eid = client.post("/api/engagements", headers=h,
                      json={"name": 'Ünïcode "テスト" 🚀\r\nX-Evil: 1'}).json()["id"]
    r = client.get(f"/api/engagements/{eid}/report?format=pdf", headers=h)
    assert r.status_code == 200
    cd = r.headers["content-disposition"]
    assert "\r" not in cd and "\n" not in cd and "filename*=UTF-8''" in cd


# ── Imports are validated and capped ──

def test_import_rejects_too_many_findings(client, env):
    h = _auth(client)
    eid = client.post("/api/engagements", headers=h, json={"name": "E"}).json()["id"]
    import json
    big = {"findings": [{"title": f"f{i}", "severity": "low"}
                        for i in range(env[0]._MAX_IMPORT_FINDINGS + 1)]}
    r = client.post("/api/imports", headers=h, data={"engagement_id": eid},
                    files={"file": ("scan.json", io.BytesIO(json.dumps(big).encode()),
                                    "application/json")})
    assert r.status_code in (400, 413)
    assert client.get(f"/api/findings?engagement_id={eid}", headers=h).json()["findings"] == []


# ── Logo upload: raster images only, decided by content ──

def test_logo_rejects_svg_even_with_image_content_type(client):
    svg = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'
    r = client.post("/api/branding/logo", headers=_auth(client),
                    files={"file": ("logo.svg", io.BytesIO(svg), "image/svg+xml")})
    assert r.status_code == 400


# ── Forced password change is enforced by the API ──

def test_must_change_password_blocks_api_until_changed(client):
    h = _auth(client)
    r = client.post("/api/users", headers=h, json={
        "username": "temp", "password": "temp-password-123", "role": "operator"})
    assert r.status_code in (200, 201), r.text
    uid = r.json()["id"]
    r = client.post(f"/api/users/{uid}/reset-password", headers=h)
    if r.status_code == 404:
        pytest.skip("no admin reset endpoint")
    temp_pw = r.json().get("temp_password") or r.json().get("password")
    th = _auth(client, "temp", temp_pw)
    assert client.get("/api/auth/me", headers=th).status_code == 200
    assert client.get("/api/engagements", headers=th).status_code == 403
    assert client.post("/api/auth/change-password", headers=th, json={
        "current_password": temp_pw, "new_password": "a-brand-new-password-1"}).status_code == 200
    th = _auth(client, "temp", "a-brand-new-password-1")
    assert client.get("/api/engagements", headers=th).status_code == 200


# ── Purge erases stored evidence bytes ──

def test_purge_removes_evidence_files(client, env):
    h = _auth(client)
    eid = client.post("/api/engagements", headers=h, json={"name": "E"}).json()["id"]
    r = client.post("/api/evidence", headers=h, data={"engagement_id": eid},
                    files={"file": ("note.txt", io.BytesIO(b"secret evidence"), "text/plain")})
    assert r.status_code == 201, r.text
    ev_dir = env[3] / "ev"
    assert [p for p in ev_dir.rglob("*") if p.is_file()]
    assert client.delete(f"/api/engagements/{eid}/purge", headers=h).status_code == 204
    assert not [p for p in ev_dir.rglob("*") if p.is_file()]


# ── Public share JSON only carries client-facing fields ──

def test_public_share_hides_internal_fields(client):
    h = _auth(client)
    eid = client.post("/api/engagements", headers=h, json={
        "name": "E", "plan": [{"uid": "u1", "tid": "T1190"}],
        "logs": {"u1": {"outcome": "succeeded", "operator": "alice",
                        "notes": "internal operator note"}}}).json()["id"]
    client.post("/api/findings", headers=h, json={
        "title": "SQLi", "engagement_id": eid, "severity": "high", "tags": ["internal-tag"]})
    token = client.post(f"/api/engagements/{eid}/shares", headers=h, json={}).json()["token"]
    body = client.get(f"/api/share/{token}").text
    assert "SQLi" in body
    for leaked in ("internal operator note", "status_history", "internal-tag", "alice"):
        assert leaked not in body


def test_public_share_downloads_hide_internal_fields(client):
    """The PDF, Word and Markdown files behind a share link carry the same
    reduced view as the share page: no operators, step notes, RoE notes or tags."""
    import io
    import zipfile
    pypdf = pytest.importorskip("pypdf")
    h = _auth(client)
    eid = client.post("/api/engagements", headers=h, json={
        "name": "E", "roe_notes": "Zq7RoeNote callback number",
        "plan": [{"uid": "u1", "tid": "T1190"}],
        "logs": {"u1": {"outcome": "succeeded", "operator": "Zq7Operator",
                        "notes": "Zq7StepNote internal"}}}).json()["id"]
    client.post("/api/findings", headers=h, json={
        "title": "SQLi", "engagement_id": eid, "severity": "high", "tags": ["Zq7Tag"]})
    token = client.post(f"/api/engagements/{eid}/shares", headers=h, json={}).json()["token"]

    md = client.get(f"/api/share/{token}/download?format=markdown")
    pdf = client.get(f"/api/share/{token}/download?format=pdf")
    docx = client.get(f"/api/share/{token}/download?format=docx")
    assert md.status_code == pdf.status_code == docx.status_code == 200
    pdf_text = "\n".join(pg.extract_text() for pg in pypdf.PdfReader(io.BytesIO(pdf.content)).pages)
    with zipfile.ZipFile(io.BytesIO(docx.content)) as z:
        docx_text = "\n".join(z.read(n).decode("utf-8", "ignore") for n in z.namelist() if n.endswith(".xml"))
    for name, text in (("markdown", md.text), ("pdf", pdf_text), ("docx", docx_text)):
        assert "SQLi" in text, name
        assert "Zq7" not in text, name

    # The signed-in export still has the internal detail.
    full = client.get(f"/api/engagements/{eid}/report?format=markdown", headers=h)
    if full.status_code == 200:
        assert "Zq7Operator" in full.text


# ── SSO: browser-bound, and bound to (issuer, sub) — never to a username ──

def _fake_idp(monkeypatch, sso, claims):
    monkeypatch.setattr(sso, "authorize_url", lambda state, nonce: f"https://idp.example/auth?state={state}")
    monkeypatch.setattr(sso, "exchange_code", lambda code: {"id_token": "x"})
    monkeypatch.setattr(sso, "verify_id_token", lambda tok, nonce: dict(claims))


def _start(client):
    r = client.get("/api/auth/sso/login", follow_redirects=False)
    assert r.status_code == 302
    return r.headers["location"].split("state=")[1]


def test_sso_cannot_take_over_local_account_by_username(client, env, monkeypatch):
    _app, db, sso, _ = env
    _fake_idp(monkeypatch, sso, {"iss": "https://idp.example", "sub": "attacker-1",
                                 "preferred_username": "admin", "email": "x@evil.tld",
                                 "email_verified": False})
    monkeypatch.setattr(sso, "AUTO_PROVISION", True)
    state = _start(client)
    r = client.get(f"/api/auth/sso/callback?code=c&state={state}", follow_redirects=False)
    assert r.headers["location"] == "/#sso_error=noaccount"
    assert db.get_user_by_username("admin")["sso_subject"] is None


def test_sso_callback_requires_the_initiating_browser(env, monkeypatch):
    app_mod, _db, sso, _ = env
    _fake_idp(monkeypatch, sso, {"iss": "https://idp.example", "sub": "u1",
                                 "preferred_username": "newuser"})
    monkeypatch.setattr(sso, "AUTO_PROVISION", True)
    with TestClient(app_mod.app) as attacker, TestClient(app_mod.app) as victim:
        state = _start(attacker)
        # The victim's browser has no binder cookie for the attacker's state.
        r = victim.get(f"/api/auth/sso/callback?code=c&state={state}", follow_redirects=False)
        assert r.headers["location"] == "/#sso_error=1"


def test_sso_happy_path_and_one_time_code(env, monkeypatch):
    app_mod, db, sso, _ = env
    _fake_idp(monkeypatch, sso, {"iss": "https://idp.example", "sub": "u2",
                                 "preferred_username": "carol", "email": "c@corp.tld",
                                 "email_verified": True})
    monkeypatch.setattr(sso, "AUTO_PROVISION", True)
    with TestClient(app_mod.app) as c, TestClient(app_mod.app) as other:
        state = _start(c)
        loc = c.get(f"/api/auth/sso/callback?code=c&state={state}",
                    follow_redirects=False).headers["location"]
        assert loc.startswith("/#sso=")
        code = loc.split("sso=")[1]
        # Not a session token, and useless in another browser.
        assert c.get("/api/auth/me", headers={"Authorization": "Bearer " + code}).status_code == 401
        assert other.post("/api/auth/sso/exchange", json={"code": code}).status_code == 400
    with TestClient(app_mod.app) as c:
        state = _start(c)
        code = c.get(f"/api/auth/sso/callback?code=c&state={state}",
                     follow_redirects=False).headers["location"].split("sso=")[1]
        r = c.post("/api/auth/sso/exchange", json={"code": code})
        assert r.status_code == 200 and r.json()["user"]["username"] == "carol"
        assert c.post("/api/auth/sso/exchange", json={"code": code}).status_code == 400
    assert db.get_user_by_username("carol")["sso_subject"] == "https://idp.example|u2"
