"""
Self-service signup (env-gated) and OIDC ID-token verification.
"""
import importlib
import time

import pytest
from fastapi.testclient import TestClient


def _reload_app(monkeypatch, tmp_path, signup="0"):
    monkeypatch.setenv("SIEGETOWER_DB", str(tmp_path / "su.db"))
    monkeypatch.setenv("SIEGETOWER_ADMIN_PASSWORD", "test-admin-pw-123")
    monkeypatch.setenv("SIEGETOWER_ADMIN_USERNAME", "admin")
    monkeypatch.setenv("SIEGETOWER_ALLOW_SIGNUP", signup)
    from server.security import generate_key
    monkeypatch.setenv("SIEGETOWER_ENCRYPTION_KEY", generate_key())
    import server.security as sec; importlib.reload(sec)
    import server.db as db; importlib.reload(db)
    import server.app as app_mod; importlib.reload(app_mod)
    return app_mod


# ── Signup ────────────────────────────────────────────────────────

def test_signup_disabled_by_default(tmp_path, monkeypatch):
    app_mod = _reload_app(monkeypatch, tmp_path, signup="0")
    with TestClient(app_mod.app) as c:
        assert c.get("/api/auth/config").json()["signup_enabled"] is False
        r = c.post("/api/auth/signup", json={
            "org_name": "New Co", "username": "newadmin", "password": "a-good-password-1"})
        assert r.status_code == 403


def test_signup_creates_org_and_admin(tmp_path, monkeypatch):
    app_mod = _reload_app(monkeypatch, tmp_path, signup="1")
    with TestClient(app_mod.app) as c:
        assert c.get("/api/auth/config").json()["signup_enabled"] is True
        r = c.post("/api/auth/signup", json={
            "org_name": "New Co", "username": "newadmin",
            "password": "a-good-password-1", "email": "a@new.co"})
        assert r.status_code == 202
        # Sign-up never hands back a session; the new admin signs in.
        assert "token" not in r.json() and "user" not in r.json()
        login = c.post("/api/auth/login", json={
            "username": "newadmin", "password": "a-good-password-1"})
        assert login.status_code == 200
        body = login.json()
        assert body["user"]["role"] == "admin" and body["token"]
        # The new admin is isolated in its own org (can't see the default org's data).
        h = {"Authorization": "Bearer " + body["token"]}
        assert c.get("/api/engagements", headers=h).json()["engagements"] == []


def _signup(c, username, password="a-good-password-1", org="Co"):
    return c.post("/api/auth/signup", json={
        "org_name": org, "username": username, "password": password})


def test_signup_does_not_reveal_whether_a_username_exists(tmp_path, monkeypatch):
    app_mod = _reload_app(monkeypatch, tmp_path, signup="1")
    with TestClient(app_mod.app) as c:
        fresh = _signup(c, "brand-new-user")
        taken = _signup(c, "admin", password="attacker-chosen-pw-1")     # bootstrap admin
        again = _signup(c, "brand-new-user", password="attacker-chosen-pw-1")
        for r in (taken, again):
            assert r.status_code == fresh.status_code == 202
            assert r.json() == fresh.json()
            assert r.headers.get("content-length") == fresh.headers.get("content-length")
            assert set(r.headers) == set(fresh.headers)
        # Nothing about the existing accounts changed: the attacker's password
        # does not work, the owners' passwords still do.
        assert c.post("/api/auth/login", json={
            "username": "admin", "password": "attacker-chosen-pw-1"}).status_code == 401
        assert c.post("/api/auth/login", json={
            "username": "brand-new-user", "password": "attacker-chosen-pw-1"}).status_code == 401
        assert c.post("/api/auth/login", json={
            "username": "admin", "password": "test-admin-pw-123"}).status_code == 200
        assert c.post("/api/auth/login", json={
            "username": "brand-new-user", "password": "a-good-password-1"}).status_code == 200


def test_signup_for_taken_username_creates_nothing_and_is_audited(tmp_path, monkeypatch):
    import sqlite3
    app_mod = _reload_app(monkeypatch, tmp_path, signup="1")
    with TestClient(app_mod.app) as c:
        def counts():
            con = sqlite3.connect(str(tmp_path / "su.db"))
            try:
                return (con.execute("SELECT COUNT(*) FROM orgs").fetchone()[0],
                        con.execute("SELECT COUNT(*) FROM users").fetchone()[0],
                        con.execute("SELECT COUNT(*) FROM sessions").fetchone()[0])
            finally:
                con.close()
        before = counts()
        assert _signup(c, "admin", org="Shadow Org").status_code == 202
        assert counts() == before
        tok = c.post("/api/auth/login", json={
            "username": "admin", "password": "test-admin-pw-123"}).json()["token"]
        entries = c.get("/api/audit", headers={"Authorization": "Bearer " + tok}).json()["entries"]
        assert "signup_username_taken" in {e["action"] for e in entries}


def test_signup_does_the_same_password_hash_work_either_way(tmp_path, monkeypatch):
    """Timing: the slow PBKDF2 hash runs once whether or not the name is taken."""
    app_mod = _reload_app(monkeypatch, tmp_path, signup="1")
    import server.db as db
    import server.security as sec
    with TestClient(app_mod.app) as c:
        calls = []
        real = sec.hash_password

        def counting(pw):
            calls.append(1)
            return real(pw)

        monkeypatch.setattr(app_mod, "hash_password", counting)
        monkeypatch.setattr(db, "hash_password", counting)
        _signup(c, "timing-new-user")
        new_calls = len(calls)
        calls.clear()
        _signup(c, "timing-new-user")
        assert new_calls == len(calls) == 1


def test_signup_still_validates_input_and_rate_limits(tmp_path, monkeypatch):
    app_mod = _reload_app(monkeypatch, tmp_path, signup="1")
    with TestClient(app_mod.app) as c:
        # A too-short password is refused the same way for a free or a taken name.
        a = _signup(c, "someone-new", password="short")
        b = _signup(c, "admin", password="short")
        assert a.status_code == b.status_code == 422
        codes = [_signup(c, f"flood-{i}").status_code for i in range(12)]
        assert 429 in codes


# ── OIDC ID-token verification (pure, offline) ────────────────────

def _keypair():
    from cryptography.hazmat.primitives.asymmetric import rsa
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return priv, priv.public_key()


def _token(priv, **over):
    import jwt
    now = int(time.time())
    claims = {"iss": "https://idp.example", "aud": "client1", "sub": "u-1",
              "preferred_username": "alice", "email": "alice@example",
              "nonce": "NONCE", "iat": now, "exp": now + 300}
    claims.update(over)
    return jwt.encode(claims, priv, algorithm="RS256")


def test_valid_id_token_decodes():
    from server import sso
    priv, pub = _keypair()
    claims = sso.decode_id_token(_token(priv), pub, audience="client1",
                                 issuer="https://idp.example", nonce="NONCE")
    assert claims["sub"] == "u-1"
    ident = sso.claims_identity(claims)
    assert ident["username"] == "alice" and ident["email"] == "alice@example"


def test_id_token_rejects_bad_audience_issuer_nonce_expiry():
    from server import sso
    import jwt
    priv, pub = _keypair()
    tok = _token(priv)
    with pytest.raises(Exception):
        sso.decode_id_token(tok, pub, audience="other", issuer="https://idp.example", nonce="NONCE")
    with pytest.raises(Exception):
        sso.decode_id_token(tok, pub, audience="client1", issuer="https://evil", nonce="NONCE")
    with pytest.raises(ValueError):
        sso.decode_id_token(tok, pub, audience="client1", issuer="https://idp.example", nonce="WRONG")
    expired = _token(priv, exp=int(time.time()) - 10)
    with pytest.raises(jwt.ExpiredSignatureError):
        sso.decode_id_token(expired, pub, audience="client1", issuer="https://idp.example", nonce=None)


def test_id_token_rejects_wrong_key():
    from server import sso
    priv, _pub = _keypair()
    _priv2, pub2 = _keypair()
    with pytest.raises(Exception):
        sso.decode_id_token(_token(priv), pub2, audience="client1",
                            issuer="https://idp.example", nonce="NONCE")
