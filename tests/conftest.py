"""
Suite-wide test settings.

Tests never touch the network: the ATT&CK index is pinned to the snapshot
bundled in the repo, so starting the app inside a test cannot start a download.
A test that exercises the sync passes its own fake fetch function.
"""
import os

import pytest

os.environ["SIEGETOWER_ATTACK_OFFLINE"] = "1"


@pytest.fixture(autouse=True)
def _attack_offline(monkeypatch):
    monkeypatch.setenv("SIEGETOWER_ATTACK_OFFLINE", "1")
    yield
    # Leave no disk-cache pointer or stale in-memory index for the next test.
    from siege_tower import attack_index
    attack_index.configure(None)


# ── Shared app fixture for the engagement-loop tests ─────────────

class LoopEnv:
    """A running app on a throwaway database, an admin, a second tenant and a
    viewer — what every route test needs to prove auth and tenancy."""

    ADMIN_PW = "test-admin-pw-123"

    def __init__(self, client, app_mod, db, dbfile):
        self.client, self.app, self.db, self.dbfile = client, app_mod, db, dbfile
        self.org_id = db.get_user_by_username("admin")["org_id"]
        self.admin = self.login("admin", self.ADMIN_PW)
        other = db.create_org("Org B")
        db.create_user(other["id"], "mallory", "mallory-password-123", role="admin")
        self.other = self.login("mallory", "mallory-password-123")
        db.create_user(self.org_id, "val", "viewer-password-123", role="viewer")
        self.viewer = self.login("val", "viewer-password-123")

    def login(self, username, password):
        r = self.client.post("/api/auth/login",
                             json={"username": username, "password": password})
        assert r.status_code == 200, r.text
        return {"Authorization": "Bearer " + r.json()["token"]}

    def engagement(self, **fields):
        body = {"name": "Job", **fields}
        r = self.client.post("/api/engagements", headers=self.admin, json=body)
        assert r.status_code == 201, r.text
        return r.json()["id"]

    def upload(self, path, eid, payload, headers=None, name="file.json"):
        import io
        import json
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        return self.client.post(
            path, headers=headers or self.admin, data={"engagement_id": eid},
            files={"file": (name, io.BytesIO(raw), "application/json")})


@pytest.fixture()
def loop(tmp_path, monkeypatch):
    import importlib
    from fastapi.testclient import TestClient
    dbfile = tmp_path / "loop.db"
    monkeypatch.setenv("SIEGETOWER_DB", str(dbfile))
    monkeypatch.setenv("SIEGETOWER_EVIDENCE_DIR", str(tmp_path / "ev"))
    monkeypatch.setenv("SIEGETOWER_ADMIN_PASSWORD", LoopEnv.ADMIN_PW)
    monkeypatch.setenv("SIEGETOWER_ADMIN_USERNAME", "admin")
    monkeypatch.delenv("SIEGETOWER_AI_ENABLED", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    from server.security import generate_key
    monkeypatch.setenv("SIEGETOWER_ENCRYPTION_KEY", generate_key())
    import server.security as sec; importlib.reload(sec)
    import server.db as db; importlib.reload(db)
    import server.app as app_mod; importlib.reload(app_mod)
    with TestClient(app_mod.app) as c:
        yield LoopEnv(c, app_mod, db, dbfile)
