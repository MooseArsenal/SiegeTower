"""
The engagement log: server-stamped, attributed to the signed-in user,
append-only (corrections supersede), and the source of the exported layer's
``result``.
"""
import json
import sqlite3
from datetime import datetime, timezone

import pytest

from siege_tower.playbook import DEFAULT_PLAYBOOK

PLAY_IDS = sorted(p.technique_id for p in DEFAULT_PLAYBOOK)
SHA = "a" * 64


def _eng(loop, n=3, **extra):
    plan = [{"uid": f"s{i + 1}", "tid": tid} for i, tid in enumerate(PLAY_IDS[:n])]
    return loop.engagement(plan=plan, **extra)


def _post(loop, eid, headers=None, **body):
    return loop.client.post(f"/api/engagements/{eid}/log",
                            headers=headers or loop.admin, json=body)


def _entries(loop, eid, headers=None):
    r = loop.client.get(f"/api/engagements/{eid}/log", headers=headers or loop.admin)
    assert r.status_code == 200, r.text
    return r.json()


def test_entry_is_stamped_by_the_server_and_attributed_to_the_caller(loop):
    eid = _eng(loop)
    before = datetime.now(timezone.utc)
    r = _post(loop, eid, step_uid="s1", outcome="succeeded", target="db01.corp.example",
              notes="  Got a shell.  ", evidence_ref="shell.png", evidence_sha256=SHA.upper())
    assert r.status_code == 201, r.text
    e = r.json()
    assert e["operator"] == "admin" and e["outcome"] == "succeeded"
    assert e["technique_id"] == PLAY_IDS[0] and e["step_uid"] == "s1"
    assert e["target"] == "db01.corp.example" and e["notes"] == "Got a shell."
    assert e["evidence_ref"] == "shell.png" and e["evidence_sha256"] == SHA
    assert e["supersedes"] is None and e["superseded_by"] is None
    at = datetime.fromisoformat(e["at"])
    assert before <= at <= datetime.now(timezone.utc)


@pytest.mark.parametrize("extra", [
    {"operator": "someone-else"}, {"at": "1999-01-01T00:00:00+00:00"},
    {"created_at": "1999-01-01"}, {"operator_id": "x"}, {"id": "chosen"}, {"seq": 1},
])
def test_operator_and_timestamp_cannot_come_from_the_request(loop, extra):
    eid = _eng(loop)
    r = _post(loop, eid, step_uid="s1", outcome="attempted", **extra)
    assert r.status_code == 422
    assert _entries(loop, eid)["entries"] == []


@pytest.mark.parametrize("body", [
    {"step_uid": "s1", "outcome": "fell_back"},                    # not a contract value
    {"step_uid": "s1", "outcome": "succeeded", "evidence_sha256": "zz"},
    {"step_uid": "s1", "outcome": "succeeded", "target": "<img src=x>"},
    {"step_uid": "s1", "outcome": "succeeded", "evidence_ref": "a\nb"},
    {"step_uid": "s1", "outcome": "succeeded", "notes": "x" * 20001},
    {"step_uid": "", "outcome": "succeeded"},
    {"outcome": "succeeded"},
    {"step_uid": "s1"},
])
def test_malformed_entries_are_a_422(loop, body):
    eid = _eng(loop)
    assert _post(loop, eid, **body).status_code == 422


def test_step_must_be_in_the_saved_plan_and_sha_needs_a_reference(loop):
    eid = _eng(loop)
    assert _post(loop, eid, step_uid="s99", outcome="succeeded").status_code == 400
    r = _post(loop, eid, step_uid="s1", outcome="succeeded", evidence_sha256=SHA)
    assert r.status_code == 400 and "evidence reference" in r.json()["detail"]


def test_a_correction_supersedes_and_nothing_is_edited_in_place(loop):
    eid = _eng(loop)
    first = _post(loop, eid, step_uid="s1", outcome="succeeded", notes="wrong").json()
    fix = _post(loop, eid, step_uid="s1", outcome="stopped", notes="right",
                supersedes=first["id"])
    assert fix.status_code == 201
    data = _entries(loop, eid)
    a, b = data["entries"]
    assert a["id"] == first["id"] and a["notes"] == "wrong" and a["outcome"] == "succeeded"
    assert a["superseded_by"] == b["id"] and b["supersedes"] == a["id"]
    assert data["current"] == {"s1": b["id"]}
    # An entry is corrected once; after that the correction is what gets corrected.
    again = _post(loop, eid, step_uid="s1", outcome="attempted", supersedes=first["id"])
    assert again.status_code == 409
    assert _post(loop, eid, step_uid="s1", outcome="attempted",
                 supersedes=b["id"]).status_code == 201
    # A correction stays on its own step, and must name a real entry of this log.
    assert _post(loop, eid, step_uid="s2", outcome="attempted",
                 supersedes=b["id"]).status_code == 409
    assert _post(loop, eid, step_uid="s1", outcome="attempted",
                 supersedes="no-such-entry").status_code == 409
    assert len(_entries(loop, eid)["entries"]) == 3


def test_there_is_no_way_to_edit_or_delete_an_entry(loop):
    eid = _eng(loop)
    e = _post(loop, eid, step_uid="s1", outcome="succeeded").json()
    for path in (f"/api/engagements/{eid}/log", f"/api/engagements/{eid}/log/{e['id']}"):
        for method in ("put", "patch", "delete"):
            r = getattr(loop.client, method)(path, headers=loop.admin)
            assert r.status_code in (404, 405), (method, path, r.status_code)
    assert not hasattr(loop.db, "update_log") and not hasattr(loop.db, "delete_log")
    # Below the application too: the table refuses UPDATE.
    con = sqlite3.connect(loop.dbfile)
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        con.execute("UPDATE engagement_log SET step_uid='s2'")
    con.close()
    assert _entries(loop, eid)["entries"][0]["step_uid"] == "s1"


def test_saving_the_engagement_cannot_rewrite_the_log(loop):
    eid = _eng(loop)
    _post(loop, eid, step_uid="s1", outcome="succeeded", notes="original")
    r = loop.client.put(f"/api/engagements/{eid}", headers=loop.admin, json={
        "engagement_log": [], "log": [], "logs": {"s1": {"outcome": "failed", "notes": "x"}}})
    assert r.status_code == 200
    entries = _entries(loop, eid)["entries"]
    assert len(entries) == 1 and entries[0]["notes"] == "original"


def test_another_tenant_cannot_read_or_write_the_log(loop):
    eid = _eng(loop)
    mine = _post(loop, eid, step_uid="s1", outcome="succeeded", notes="secret-note").json()
    assert loop.client.get(f"/api/engagements/{eid}/log", headers=loop.other).status_code == 404
    assert _post(loop, eid, headers=loop.other, step_uid="s1",
                 outcome="stopped").status_code == 404
    assert _post(loop, eid, headers=loop.other, step_uid="s1", outcome="stopped",
                 supersedes=mine["id"]).status_code == 404
    # Nor can they supersede it from an engagement of their own.
    r = loop.client.post("/api/engagements", headers=loop.other,
                         json={"name": "Theirs", "plan": [{"uid": "s1", "tid": PLAY_IDS[0]}]})
    theirs = r.json()["id"]
    assert _post(loop, theirs, headers=loop.other, step_uid="s1", outcome="stopped",
                 supersedes=mine["id"]).status_code == 409
    assert _entries(loop, eid)["entries"][0]["superseded_by"] is None


def test_auth_and_role_are_required(loop):
    eid = _eng(loop)
    assert loop.client.get(f"/api/engagements/{eid}/log").status_code == 401
    assert loop.client.post(f"/api/engagements/{eid}/log",
                            json={"step_uid": "s1", "outcome": "succeeded"}).status_code == 401
    assert _post(loop, eid, headers=loop.viewer, step_uid="s1",
                 outcome="succeeded").status_code == 403
    assert _entries(loop, eid, headers=loop.viewer)["entries"] == []


def test_log_is_encrypted_at_rest_audited_and_purged_with_the_engagement(loop):
    eid = _eng(loop)
    _post(loop, eid, step_uid="s1", outcome="succeeded", notes="ZEBRA-NOTE",
          target="zebra.example", evidence_ref="zebra.png")
    con = sqlite3.connect(loop.dbfile)
    blob = con.execute("SELECT data FROM engagement_log").fetchone()[0]
    assert blob.startswith("enc:v1:") and "ZEBRA" not in blob and "zebra" not in blob
    audit = [a for a in loop.db.list_audit(loop.org_id) if a["action"] == "engagement_log_append"]
    assert len(audit) == 1 and "ZEBRA" not in (audit[0]["detail"] or "")
    assert "outcome=succeeded" in audit[0]["detail"]
    assert loop.client.delete(f"/api/engagements/{eid}/purge",
                              headers=loop.admin).status_code == 204
    assert con.execute("SELECT COUNT(*) FROM engagement_log").fetchone()[0] == 0
    con.close()


def test_log_size_is_bounded(loop, monkeypatch):
    from server import engagement_log
    monkeypatch.setattr(engagement_log, "MAX_ENTRIES", 2)
    eid = _eng(loop)
    assert _post(loop, eid, step_uid="s1", outcome="attempted").status_code == 201
    assert _post(loop, eid, step_uid="s1", outcome="attempted").status_code == 201
    assert _post(loop, eid, step_uid="s1", outcome="attempted").status_code == 413


# ── The exported layer's result comes from the log ────────────────

def _layer(loop, eid):
    r = loop.client.get(f"/api/engagements/{eid}/navigator", headers=loop.admin)
    assert r.status_code == 200
    out = {}
    for t in json.loads(r.content)["techniques"]:
        out[t["techniqueID"]] = {m["name"]: m["value"] for m in t["metadata"]}
    return out


def test_navigator_result_comes_from_the_log_when_entries_exist(loop):
    a, b, c = PLAY_IDS[:3]
    # The step documentation says one thing for every step…
    eid = _eng(loop, logs={"s1": {"outcome": "failed", "operator": "typed-name"},
                           "s2": {"outcome": "succeeded"}, "s3": {"outcome": "succeeded"}})
    # …the log says another for s1 and s2, and nothing for s3.
    _post(loop, eid, step_uid="s1", outcome="succeeded")
    wrong = _post(loop, eid, step_uid="s2", outcome="succeeded").json()
    _post(loop, eid, step_uid="s2", outcome="stopped", supersedes=wrong["id"])
    layer = _layer(loop, eid)
    assert layer[a]["result"] == "succeeded" and layer[a]["source"] == "engagement-log"
    assert layer[a]["operator"] == "admin"                      # the account, not the typed name
    assert layer[b]["result"] == "stopped" and layer[b]["outcome"] == "stopped"
    assert layer[c]["result"] == "succeeded" and "source" not in layer[c]


def test_a_log_entry_for_a_step_that_changed_technique_is_not_used(loop):
    eid = _eng(loop)
    _post(loop, eid, step_uid="s1", outcome="succeeded")
    loop.client.put(f"/api/engagements/{eid}", headers=loop.admin,
                    json={"plan": [{"uid": "s1", "tid": PLAY_IDS[4]}]})
    layer = _layer(loop, eid)
    assert layer[PLAY_IDS[4]]["result"] == "planned"
    assert _entries(loop, eid)["current"] == {}
