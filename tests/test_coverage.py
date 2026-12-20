"""
Detection coverage import: an ATT&CK Navigator layer → one status per technique,
shown against every plan step. The file is untrusted.
"""
import json
import re
import sqlite3
from pathlib import Path

import pytest

from siege_tower import attack_index
from siege_tower.playbook import DEFAULT_PLAYBOOK
from server import coverage
from server.coverage import LayerError, parse_layer, status_for

PLAY_IDS = sorted(p.technique_id for p in DEFAULT_PLAYBOOK)
WEB = Path(__file__).resolve().parent.parent / "web"


def _t(tid, result=None, **extra):
    e = {"techniqueID": tid, **extra}
    if result is not None:
        e["metadata"] = [{"name": "result", "value": result}]
    return e


def _layer(techniques, **top):
    return {"name": "SOC coverage", "domain": "enterprise-attack",
            "metadata": [{"name": "generator", "value": "a detection coverage layer"},
                         {"name": "schema", "value": "moosearsenal-layer/1"}],
            "techniques": techniques, **top}


# ── Parsing ───────────────────────────────────────────────────────

def test_result_metadata_is_read_first_and_named_as_the_interpretation():
    out = parse_layer(_layer([
        _t("T1190", "detected", score=0), _t("T1059", "partial"), _t("T1003", "missed"),
        _t("T1021", "planned"),            # not a detection value: no data
        _t("T1566", None, score=100),      # no result in a result layer: no data
    ]))
    assert out["interpretation"] == "result" and out["contract"] is True
    assert "result" in out["interpretation_note"]
    assert out["techniques"] == {"T1003": "missed", "T1059": "partial", "T1190": "detected"}
    assert out["counts"] == {"detected": 1, "partial": 1, "missed": 1}
    assert out["stats"]["skipped_no_result"] == 2


def test_score_fallback_uses_the_layer_gradient():
    out = parse_layer(_layer(
        [_t("T1190", score=10), _t("T1059", score=5), _t("T1003", score=0),
         _t("T1021", score="high")],
        gradient={"minValue": 0, "maxValue": 10}))
    assert out["interpretation"] == "score"
    assert "score" in out["interpretation_note"]
    assert out["techniques"] == {"T1003": "missed", "T1059": "partial", "T1190": "detected"}


@pytest.mark.parametrize("scores,expected", [
    ({"T1190": 1, "T1003": 0}, {"T1190": "detected", "T1003": "missed"}),          # 0–1
    ({"T1190": 100, "T1059": 50, "T1003": 0},
     {"T1190": "detected", "T1059": "partial", "T1003": "missed"}),                # 0–100
])
def test_score_fallback_without_a_gradient(scores, expected):
    out = parse_layer(_layer([_t(k, score=v) for k, v in scores.items()]))
    assert out["techniques"] == dict(sorted(expected.items()))


def test_listed_fallback_uses_enabled():
    out = parse_layer(_layer([_t("T1190"), _t("T1003", enabled=False), _t("T1059", enabled=True)]))
    assert out["interpretation"] == "listed"
    assert "enabled" in out["interpretation_note"]
    assert out["techniques"] == {"T1003": "missed", "T1059": "detected", "T1190": "detected"}


def test_nan_and_boolean_scores_are_not_numbers():
    out = parse_layer(_layer([_t("T1190", score=float("nan")), _t("T1003", score=True),
                              _t("T1059", score=1)]))
    assert out["techniques"] == {"T1059": "detected"}


def test_retired_ids_are_mapped_to_current_ones_through_the_index():
    revoked = next(tid for tid, t in attack_index.load_index()["techniques"].items()
                   if t["revoked"] and t["revoked_by"])
    current = attack_index.current_id(revoked)
    assert current != revoked and attack_index.technique_status(current) != "revoked"
    out = parse_layer(_layer([_t(revoked.lower(), "missed")]))
    assert out["techniques"] == {current: "missed"}
    assert out["remapped"] == {revoked: current}
    assert out["stats"]["retired_ids_mapped"] == 1


def test_one_technique_under_two_tactics_disagreeing_is_partial():
    out = parse_layer(_layer([_t("T1078", "detected", tactic="persistence"),
                              _t("T1078", "missed", tactic="initial-access")]))
    assert out["techniques"] == {"T1078": "partial"}


@pytest.mark.parametrize("bad,msg", [
    ([], "JSON object"),
    ({"name": "x"}, "techniques"),
    ({"techniques": "T1190"}, "techniques"),
    ({"techniques": []}, "no techniques"),
    ({"techniques": ["T1190"]}, "malformed"),
    ({"techniques": [{"techniqueID": "<script>"}]}, "valid ATT&CK id"),
    ({"techniques": [{"techniqueID": 1190}]}, "valid ATT&CK id"),
    ({"techniques": [{"score": 1}]}, "valid ATT&CK id"),
    ({"domain": "ics-attack", "techniques": [_t("T1190", "missed")]}, "Enterprise"),
    ({"techniques": [_t("T1190", "nonsense")]}, "usable detection result"),
])
def test_unknown_structure_is_refused(bad, msg):
    with pytest.raises(LayerError) as e:
        parse_layer(bad)
    assert msg in e.value.detail and e.value.status == 400


def test_an_attack_plan_layer_is_not_mistaken_for_coverage():
    from server.navigator import build_layer
    plays = {p.technique_id: p for p in DEFAULT_PLAYBOOK}
    own = build_layer({"name": "Job", "plan": [{"uid": "u1", "tid": PLAY_IDS[0]}],
                       "logs": {"u1": {"outcome": "succeeded"}}}, plays)
    with pytest.raises(LayerError) as e:
        parse_layer(own)
    assert "attack results" in e.value.detail


def test_too_many_techniques_is_a_413():
    with pytest.raises(LayerError) as e:
        parse_layer(_layer([_t("T1190", "missed")] * (coverage.MAX_TECHNIQUES + 1)))
    assert e.value.status == 413


def test_layer_name_keeps_no_control_characters_and_is_clipped():
    out = parse_layer(_layer([_t("T1190", "missed")], name="SOC\x00\x1b[31m\n" + "x" * 400))
    assert len(out["layer_name"]) == 255
    assert all(ch.isprintable() for ch in out["layer_name"])


def test_sub_technique_inherits_parent_and_parent_summarises_children():
    techs = {"T1003": "missed", "T1059.001": "detected", "T1059.003": "missed",
             "T1021.001": "detected"}
    assert status_for("T1003.001", techs) == ("missed", "parent")
    assert status_for("T1059", techs) == ("partial", "sub-techniques")
    assert status_for("T1021", techs) == ("detected", "sub-techniques")
    assert status_for("T1190", techs) == ("none", None)
    assert status_for("T1190", {}) == ("none", None)
    assert status_for(None, techs) == ("none", None)


# ── API ───────────────────────────────────────────────────────────

def _plan():
    return [{"uid": f"s{i + 1}", "tid": tid} for i, tid in enumerate(PLAY_IDS[:4])]


def test_import_shows_a_status_on_every_plan_step_and_lists_blind_spots(loop):
    eid = loop.engagement(plan=_plan())
    a, b, c, d = PLAY_IDS[:4]
    spare = PLAY_IDS[5]
    r = loop.upload("/api/imports/coverage", eid, _layer([
        _t(a, "detected"), _t(b, "partial"), _t(c, "missed"), _t(spare, "missed")]))
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["imported"] is True and body["interpretation"] == "result"
    assert body["imported_by"] == "admin" and body["imported_at"]
    steps = {s["tid"]: s for s in body["plan"]}
    assert [steps[t]["label"] for t in (a, b, c, d)] == [
        "likely detected", "partly detected", "blind spot", "no data"]
    assert body["plan_counts"] == {"detected": 1, "partial": 1, "missed": 1, "none": 1}
    blind = {x["technique_id"]: x for x in body["blind_spots"]}
    assert set(blind) == {c, spare}
    assert blind[c]["in_plan"] is True and blind[spare]["in_plan"] is False
    assert blind[spare]["in_playbook"] is True and blind[spare]["name"]
    # A viewer can read it; the same view comes back from GET.
    got = loop.client.get(f"/api/engagements/{eid}/coverage", headers=loop.viewer)
    assert got.status_code == 200 and got.json()["plan_counts"] == body["plan_counts"]


def test_no_coverage_means_no_data_everywhere(loop):
    eid = loop.engagement(plan=_plan())
    body = loop.client.get(f"/api/engagements/{eid}/coverage", headers=loop.admin).json()
    assert body["imported"] is False and body["blind_spots"] == []
    assert body["plan_counts"] == {"detected": 0, "partial": 0, "missed": 0, "none": 4}


def test_reimport_replaces_and_delete_removes(loop):
    eid = loop.engagement(plan=_plan())
    loop.upload("/api/imports/coverage", eid, _layer([_t(PLAY_IDS[0], "missed")]))
    loop.upload("/api/imports/coverage", eid, _layer([_t(PLAY_IDS[0], "detected")]))
    body = loop.client.get(f"/api/engagements/{eid}/coverage", headers=loop.admin).json()
    assert body["techniques"] == {PLAY_IDS[0]: "detected"}
    assert loop.client.delete(f"/api/engagements/{eid}/coverage",
                              headers=loop.admin).status_code == 204
    assert loop.client.get(f"/api/engagements/{eid}/coverage",
                           headers=loop.admin).json()["imported"] is False
    assert loop.client.delete(f"/api/engagements/{eid}/coverage",
                              headers=loop.admin).status_code == 404
    actions = [a["action"] for a in loop.db.list_audit(loop.org_id)]
    assert actions.count("coverage_import") == 2 and "coverage_delete" in actions


def test_another_tenant_cannot_read_write_or_delete_coverage(loop):
    eid = loop.engagement(plan=_plan())
    loop.upload("/api/imports/coverage", eid, _layer([_t(PLAY_IDS[0], "missed")]))
    assert loop.client.get(f"/api/engagements/{eid}/coverage",
                           headers=loop.other).status_code == 404
    assert loop.upload("/api/imports/coverage", eid, _layer([_t(PLAY_IDS[0], "detected")]),
                       headers=loop.other).status_code == 404
    assert loop.client.delete(f"/api/engagements/{eid}/coverage",
                              headers=loop.other).status_code == 404
    # Untouched for its owner.
    body = loop.client.get(f"/api/engagements/{eid}/coverage", headers=loop.admin).json()
    assert body["techniques"] == {PLAY_IDS[0]: "missed"}


def test_auth_and_role_are_required(loop):
    eid = loop.engagement(plan=_plan())
    layer = _layer([_t(PLAY_IDS[0], "missed")])
    assert loop.client.get(f"/api/engagements/{eid}/coverage").status_code == 401
    assert loop.upload("/api/imports/coverage", eid, layer,
                       headers={"Authorization": "Bearer nope"}).status_code == 401
    assert loop.upload("/api/imports/coverage", eid, layer,
                       headers=loop.viewer).status_code == 403
    assert loop.client.delete(f"/api/engagements/{eid}/coverage",
                              headers=loop.viewer).status_code == 403


def test_bad_uploads_get_a_clear_4xx(loop):
    eid = loop.engagement(plan=_plan())
    up = lambda payload: loop.upload("/api/imports/coverage", eid, payload)
    assert up(b"").status_code == 400
    assert up(b"not json").status_code == 400
    assert up(b"[" * 100000).status_code == 400            # absurd nesting
    r = up({"techniques": [{"techniqueID": "../../etc/passwd"}]})
    assert r.status_code == 400 and "ATT&CK id" in r.json()["detail"]
    big = b'{"techniques": [], "pad": "' + b"a" * coverage.MAX_LAYER_BYTES + b'"}'
    assert up(big).status_code == 413
    assert loop.upload("/api/imports/coverage", "no-such-engagement",
                       _layer([_t("T1190", "missed")])).status_code == 404
    assert loop.client.get(f"/api/engagements/{eid}/coverage",
                           headers=loop.admin).json()["imported"] is False


def test_coverage_is_encrypted_at_rest_and_gone_after_a_purge(loop):
    eid = loop.engagement(plan=_plan())
    loop.upload("/api/imports/coverage", eid,
                _layer([_t(PLAY_IDS[0], "missed")], name="ZEBRA-LAYER-NAME"))
    con = sqlite3.connect(loop.dbfile)
    blob = con.execute("SELECT data FROM detection_coverage").fetchone()[0]
    assert blob.startswith("enc:v1:") and "ZEBRA" not in blob and PLAY_IDS[0] not in blob
    assert loop.client.delete(f"/api/engagements/{eid}/purge",
                              headers=loop.admin).status_code == 204
    assert con.execute("SELECT COUNT(*) FROM detection_coverage").fetchone()[0] == 0
    con.close()


def test_links_in_a_layer_are_never_followed(loop, monkeypatch):
    import socket
    import urllib.request

    def boom(*a, **k):
        raise AssertionError("coverage import touched the network")
    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(urllib.request, "urlopen", boom)
    eid = loop.engagement(plan=_plan())
    layer = _layer([_t(PLAY_IDS[0], "missed", links=[{"label": "x", "url": "http://evil.invalid/"}])],
                   links=[{"label": "more", "url": "file:///etc/passwd"}])
    assert loop.upload("/api/imports/coverage", eid, layer).status_code == 201


# ── UI: text nodes only, served from our own origin ───────────────

def test_loop_script_and_styles_are_served_and_build_no_markup_from_data(loop):
    js = (WEB / "loop.js").read_text(encoding="utf-8")
    css = (WEB / "loop.css").read_text(encoding="utf-8")
    index = (WEB / "index.html").read_text(encoding="utf-8")
    assert '<script src="/loop.js" defer></script>' in index
    assert '<link rel="stylesheet" href="/loop.css">' in index
    assert loop.client.get("/loop.js").status_code == 200
    assert loop.client.get("/loop.css").status_code == 200
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert sink not in js, sink
    for text in (js, css):
        assert not re.search(r"(?:https?:)?//[a-z0-9.-]+\.[a-z]{2,}", text.replace("// ", ""))
        assert "@import" not in text
    # Colours come from the theme tokens, so dark mode follows without overrides.
    assert not re.search(r"#[0-9A-Fa-f]{3,6}\b", css)
    for el_id in ("covPanel", "covFilter", "covCounts", "covBlind", "covImportBtn"):
        assert f'id="{el_id}"' in index
