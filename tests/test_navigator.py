"""
Navigator layer export: the moosearsenal-layer/1 hand-off contract.
"""
from siege_tower import attack_index
from siege_tower.playbook import DEFAULT_PLAYBOOK
from server.navigator import GENERATOR, SCHEMA, build_layer

PLAYS = {p.technique_id: p for p in DEFAULT_PLAYBOOK}
IDS = sorted(PLAYS)[:8]


def _meta(entry):
    out = {}
    for m in entry["metadata"]:
        out.setdefault(m["name"], []).append(m["value"])
    return out


def _layer(outcomes, findings=None):
    plan = [{"uid": f"u{i}", "tid": tid} for i, (tid, _oc) in enumerate(outcomes)]
    logs = {f"u{i}": ({"outcome": oc, "operator": "kim"} if oc else {})
            for i, (_tid, oc) in enumerate(outcomes)}
    return build_layer({"name": "Job", "plan": plan, "logs": logs}, PLAYS, findings)


def test_layer_names_generator_schema_and_attack_version():
    layer = _layer([(IDS[0], "succeeded")])
    meta = {m["name"]: m["value"] for m in layer["metadata"]}
    assert meta["generator"] == GENERATOR == "Siege Tower"
    assert meta["schema"] == SCHEMA == "moosearsenal-layer/1"
    snap = attack_index.load_bundled()["attack_version"]
    assert meta["attack_version"] == snap
    # versions.attack comes from the index (Navigator wants the major release).
    assert layer["versions"]["attack"] == snap.split(".")[0] != "14"
    assert layer["domain"] == "enterprise-attack"


def test_every_technique_has_a_result_mapped_from_its_outcome():
    expected = {
        "succeeded": "succeeded", "fell_back": "succeeded",
        "attempted": "attempted",
        "failed": "stopped", "blocked": "stopped",
        "planned": "planned", "skipped": "planned", "not_started": "planned",
    }
    outcomes = list(zip(IDS, expected))
    layer = _layer(outcomes)
    by_tid = {t["techniqueID"]: t for t in layer["techniques"]}
    assert len(by_tid) == len(outcomes)
    for tid, oc in outcomes:
        m = _meta(by_tid[tid])
        assert m["result"] == [expected[oc]], (tid, oc)
        # Existing metadata and description text are kept.
        assert m["outcome"] == [oc]
        assert m["operator"] == ["kim"]
        assert by_tid[tid]["comment"] == f"{PLAYS[tid].name} — {oc.replace('_', ' ')}"


def test_no_log_and_unknown_outcome_are_planned():
    layer = _layer([(IDS[0], None), (IDS[1], "something-new")])
    for t in layer["techniques"]:
        assert _meta(t)["result"] == ["planned"]


def test_finding_only_technique_is_result_finding():
    findings = [{"title": "SQLi <b>", "technique_ids": ["T1213", IDS[0]]}]
    layer = _layer([(IDS[0], "succeeded")], findings)
    by_tid = {t["techniqueID"]: t for t in layer["techniques"]}
    only = _meta(by_tid["T1213"])
    assert only["result"] == ["finding"] and only["finding"] == ["SQLi <b>"]
    assert by_tid["T1213"]["comment"] == "Finding: SQLi <b>"
    # A planned technique that a finding also cites keeps its own result.
    both = _meta(by_tid[IDS[0]])
    assert both["result"] == ["succeeded"] and both["finding"] == ["SQLi <b>"]
    for t in layer["techniques"]:
        assert len(_meta(t)["result"]) == 1


def test_technique_names_and_tactics_come_from_the_index():
    findings = [{"title": "F", "technique_ids": ["T1213", "T9999"]}]
    layer = _layer([("T1210", "attempted")], findings)
    by_tid = {t["techniqueID"]: t for t in layer["techniques"]}
    assert _meta(by_tid["T1213"])["technique"] == [attack_index.technique_name("T1213")]
    assert by_tid["T1213"]["tactic"] in attack_index.technique_tactics("T1213")
    # A technique ATT&CK does not know gets no invented name or tactic.
    assert "technique" not in _meta(by_tid["T9999"]) and "tactic" not in by_tid["T9999"]
    # The play files T1210 under privilege escalation; ATT&CK does not, and a
    # Navigator cell only renders under a tactic the technique belongs to.
    assert by_tid["T1210"]["tactic"] in attack_index.technique_tactics("T1210")


def test_repeated_technique_reports_the_strongest_result():
    layer = _layer([(IDS[0], "succeeded"), (IDS[0], None), (IDS[1], "failed"),
                    (IDS[1], "attempted")])
    by_tid = {t["techniqueID"]: t for t in layer["techniques"]}
    assert _meta(by_tid[IDS[0]])["result"] == ["succeeded"]
    assert _meta(by_tid[IDS[1]])["result"] == ["attempted"]


# ── Report: official technique names from the index ──────────────

def test_report_steps_carry_the_official_technique_name():
    from server.report import build_report, render_markdown
    pb = {"T1210": {"name": "Exploitation of a Remote Service (e.g. ZeroLogon)",
                    "tactic": "privilege-escalation"}}
    eng = {"name": "Job", "plan": [{"uid": "a", "tid": "T1210"}, {"uid": "b", "tid": "T1213"},
                                   {"uid": "c", "tid": "T9999"}], "logs": {}}
    rep = build_report(eng, pb)
    s1, s2, s3 = rep["steps"]
    assert s1["name"] == pb["T1210"]["name"]                    # the play keeps its title
    assert s1["attack_name"] == attack_index.technique_name("T1210")
    # A technique with no play is named from the index rather than by its ID.
    assert s2["name"] == s2["attack_name"] == attack_index.technique_name("T1213")
    assert s3["name"] == "T9999" and s3["attack_name"] is None  # unknown stays as typed
    md = render_markdown(rep)
    assert f"*T1210 {attack_index.technique_name('T1210')} · " in md
