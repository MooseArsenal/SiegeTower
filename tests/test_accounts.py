"""
Phase-2 account UX: admin-created users must change password, admin reset, and
change-password clears the forced-change flag.
"""
import importlib

import pytest
from fastapi.testclient import TestClient

ADMIN_PW = "test-admin-pw-123"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("SIEGETOWER_DB", str(tmp_path / "acc.db"))
    monkeypatch.setenv("SIEGETOWER_ADMIN_PASSWORD", ADMIN_PW)
    monkeypatch.setenv("SIEGETOWER_ADMIN_USERNAME", "admin")
    from server.security import generate_key
    monkeypatch.setenv("SIEGETOWER_ENCRYPTION_KEY", generate_key())
    import server.security as sec; importlib.reload(sec)
    import server.db as db; importlib.reload(db)
    import server.app as app_mod; importlib.reload(app_mod)
    with TestClient(app_mod.app) as c:
        yield c


def _tok(client, u="admin", p=ADMIN_PW):
    r = client.post("/api/auth/login", json={"username": u, "password": p})
    assert r.status_code == 200, r.text
    return r.json()["token"]


def _h(t):
    return {"Authorization": "Bearer " + t}


def test_admin_created_user_must_change(client):
    at = _tok(client)
    r = client.post("/api/users", headers=_h(at),
                    json={"username": "op", "password": "temp-password-123", "role": "operator"})
    assert r.status_code == 201 and r.json()["must_change"] is True
    # The new user logs in; /me shows the forced-change flag.
    ot = _tok(client, "op", "temp-password-123")
    me = client.get("/api/auth/me", headers=_h(ot)).json()
    assert me["must_change"] is True
    # After changing password, the flag clears and the temp no longer works.
    assert client.post("/api/auth/change-password", headers=_h(ot),
                       json={"current_password": "temp-password-123",
                             "new_password": "brand-new-password-9"}).status_code == 200
    ot2 = _tok(client, "op", "brand-new-password-9")
    assert client.get("/api/auth/me", headers=_h(ot2)).json()["must_change"] is False
    assert client.post("/api/auth/login",
                       json={"username": "op", "password": "temp-password-123"}).status_code == 401


def test_admin_reset_password(client):
    at = _tok(client)
    uid = client.post("/api/users", headers=_h(at),
                      json={"username": "bob", "password": "bob-first-password-1"}).json()["id"]
    bt = _tok(client, "bob", "bob-first-password-1")
    # (clear bob's forced-change so we test reset independently)
    client.post("/api/auth/change-password", headers=_h(bt),
                json={"current_password": "bob-first-password-1", "new_password": "bob-second-pass-22"})
    # Admin resets → returns a temp, revokes sessions, forces change.
    r = client.post(f"/api/users/{uid}/reset-password", headers=_h(at))
    assert r.status_code == 200 and r.json()["must_change"] is True
    temp = r.json()["temp_password"]
    # Bob's old session is dead; the temp works and forces a change.
    assert client.post("/api/auth/login",
                       json={"username": "bob", "password": "bob-second-pass-22"}).status_code == 401
    bt2 = _tok(client, "bob", temp)
    assert client.get("/api/auth/me", headers=_h(bt2)).json()["must_change"] is True


def test_reset_is_admin_only(client, tmp_path):
    at = _tok(client)
    uid = client.post("/api/users", headers=_h(at),
                      json={"username": "viewer1", "password": "viewer-pass-123", "role": "viewer"}).json()["id"]
    vt = _tok(client, "viewer1", "viewer-pass-123")
    assert client.post(f"/api/users/{uid}/reset-password", headers=_h(vt)).status_code == 403


def test_generated_first_run_password_must_be_changed(tmp_path, monkeypatch, capsys):
    """With no password configured, the generated one is printed once and is
    only good for getting to the change-password screen."""
    import re
    monkeypatch.setenv("SIEGETOWER_DB", str(tmp_path / "first.db"))
    for name in ("SIEGETOWER_ADMIN_PASSWORD", "SIEGE_ADMIN_PASSWORD"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("SIEGETOWER_ADMIN_USERNAME", "admin")
    from server.security import generate_key
    monkeypatch.setenv("SIEGETOWER_ENCRYPTION_KEY", generate_key())
    import server.security as sec; importlib.reload(sec)
    import server.db as db; importlib.reload(db)
    import server.app as app_mod; importlib.reload(app_mod)
    with TestClient(app_mod.app) as c:
        printed = capsys.readouterr().out
        generated = re.search(r"password: (\S+)", printed).group(1)
        assert "asked to change it at first sign-in" in printed
        t = _tok(c, "admin", generated)
        assert c.get("/api/auth/me", headers=_h(t)).json()["must_change"] is True
        # Everything else is refused until the password is changed.
        assert c.get("/api/users", headers=_h(t)).status_code == 403
        assert c.post("/api/auth/change-password", headers=_h(t),
                      json={"current_password": generated,
                            "new_password": "brand-new-password-9"}).status_code == 200
        t2 = _tok(c, "admin", "brand-new-password-9")
        assert c.get("/api/auth/me", headers=_h(t2)).json()["must_change"] is False
        assert c.get("/api/users", headers=_h(t2)).status_code == 200


def test_configured_first_run_password_is_not_forced(client):
    """A password the operator chose through the environment is theirs to keep."""
    assert client.get("/api/auth/me", headers=_h(_tok(client))).json()["must_change"] is False
