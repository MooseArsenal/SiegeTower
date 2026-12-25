"""The sample engagement is for looking at and must never become a record."""
import json

from server import sample_engagement
from test_server import app_mod, auth, client  # noqa: F401  (fixtures)


def test_the_sample_is_marked_made_up_and_has_no_id():
    doc = sample_engagement.build()
    assert doc["sample"] is True and doc["id"] is None
    assert "made up" in doc["client"] and "not a real authorization" in doc["authorization_ref"]
    assert "not saved" in doc["notice"]
    # Hosts and addresses come from the ranges reserved for documentation.
    for target in doc["in_scope_targets"] + doc["out_of_scope"]:
        assert target.endswith(".example") or target.startswith("192.0.2."), target
    for log in doc["logs"].values():
        assert all(t.endswith(".example") or "." not in t for t in log["targets"]), log["targets"]


def test_every_step_is_a_real_playbook_entry_with_a_log(app_mod):
    doc = sample_engagement.build()
    assert len(doc["plan"]) == len(doc["logs"]) >= 5
    for step in doc["plan"]:
        assert step["tid"] in app_mod._PLAYS_BY_ID, step["tid"]
        assert doc["logs"][step["uid"]]["notes"]
    outcomes = {log["outcome"] for log in doc["logs"].values()}
    assert {"succeeded", "blocked", "failed", "skipped"} <= outcomes
    # It respects its own rules of engagement.
    assert not {s["tid"] for s in doc["plan"]} & set(doc["forbidden_technique_ids"])


def test_the_sample_needs_a_session(client):
    assert client.get("/api/sample-engagement").status_code == 401


def test_the_sample_never_becomes_a_record(client, auth):
    before = client.get("/api/engagements", headers=auth).json()
    doc = client.get("/api/sample-engagement", headers=auth).json()
    assert doc["sample"] is True and doc["id"] is None
    assert client.get("/api/engagements", headers=auth).json() == before == {"engagements": []}
    assert client.get("/api/findings", headers=auth).status_code in (200, 400, 422)
    assert "Example Corp" not in json.dumps(client.get("/api/audit", headers=auth).json())
