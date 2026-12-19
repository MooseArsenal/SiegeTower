"""
The live ATT&CK list: compact index, bundled snapshot, disk cache, sync.

No test here touches the network: the sync is exercised with a fake fetch
function and synthetic STIX bundles.
"""
import importlib
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from siege_tower import (
    EngagementInput, Objective, Play, Tactic, attack_index, attack_sync,
    build_plans, filter_playbook,
)
from siege_tower.playbook import DEFAULT_PLAYBOOK

ROOT = Path(__file__).resolve().parent.parent


def _ap(stix_id, tid, name, tactics=("initial-access",), revoked=False, deprecated=False):
    return {
        "type": "attack-pattern", "id": stix_id, "name": name, "revoked": revoked,
        "x_mitre_deprecated": deprecated,
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": t}
                              for t in tactics],
        "external_references": [{"source_name": "mitre-attack", "external_id": tid}],
    }


def _tactic(stix_id, ta, short, name):
    return {"type": "x-mitre-tactic", "id": stix_id, "name": name,
            "x_mitre_shortname": short,
            "external_references": [{"source_name": "mitre-attack", "external_id": ta}]}


def _bundle(version="99.0", extra=()):
    return {"type": "bundle", "objects": [
        {"type": "x-mitre-collection", "x_mitre_version": version},
        {"type": "x-mitre-matrix", "tactic_refs": ["tac--2", "tac--1"]},
        _tactic("tac--1", "TA0002", "execution", "Execution"),
        _tactic("tac--2", "TA0001", "initial-access", "Initial Access"),
        _ap("ap--1", "T1190", "Exploit Public-Facing Application"),
        _ap("ap--2", "T1562", "Impair Defenses", tactics=("execution",), revoked=True),
        _ap("ap--3", "T1685", "Disable or Modify Tools", tactics=("execution",)),
        _ap("ap--4", "T1100", "Old Thing", deprecated=True),
        {"type": "relationship", "relationship_type": "revoked-by",
         "source_ref": "ap--2", "target_ref": "ap--3"},
        # Noise an untrusted bundle may carry: wrong types, junk IDs.
        "not-an-object", {"type": "attack-pattern", "id": "ap--x", "name": "No ID"},
        _ap("ap--5", "<script>", "Bad ID"),
        *extra,
    ]}


# ── Building and validating ──────────────────────────────────────

def test_build_index_reduces_bundle():
    idx = attack_index.build_index(_bundle(), fetched_at="2026-01-02T03:04:05Z")
    assert idx["attack_version"] == "99.0"
    assert idx["fetched_at"] == "2026-01-02T03:04:05Z"
    # Matrix order, not file order.
    assert [t["shortname"] for t in idx["tactics"]] == ["initial-access", "execution"]
    assert idx["tactics"][0] == {"id": "TA0001", "shortname": "initial-access",
                                 "name": "Initial Access"}
    assert set(idx["techniques"]) == {"T1190", "T1562", "T1685", "T1100"}
    assert idx["techniques"]["T1190"] == {
        "name": "Exploit Public-Facing Application", "tactics": ["initial-access"],
        "deprecated": False, "revoked": False, "revoked_by": None}
    assert idx["techniques"]["T1562"]["revoked"] is True
    assert idx["techniques"]["T1562"]["revoked_by"] == "T1685"
    assert idx["techniques"]["T1100"]["deprecated"] is True


@pytest.mark.parametrize("bad", [
    None, [], "x", {}, {"objects": "nope"},
    {"objects": []},                                   # no version, nothing in it
])
def test_build_index_rejects_non_bundles(bad):
    with pytest.raises(ValueError):
        attack_index.build_index(bad)


def _valid():
    return attack_index.build_index(_bundle(), fetched_at="2026-01-02T03:04:05Z")


@pytest.mark.parametrize("mutate", [
    lambda i: i.update(attack_version="<b>1</b>"),
    lambda i: i.update(attack_version=20),
    lambda i: i.update(fetched_at="yesterday"),
    lambda i: i.update(techniques=[]),
    lambda i: i.update(techniques={}),
    lambda i: i.update(tactics=[]),
    lambda i: i["techniques"].update({"T1190": "name"}),
    lambda i: i["techniques"].update({"<img>": i["techniques"]["T1190"]}),
    lambda i: i["techniques"]["T1190"].update(name=["x"]),
    lambda i: i["techniques"]["T1190"].update(tactics=["Initial Access!"]),
    lambda i: i["techniques"]["T1190"].update(revoked="yes"),
    lambda i: i["techniques"]["T1562"].update(revoked_by="javascript:alert(1)"),
    lambda i: i["tactics"][0].update(shortname="UPPER CASE"),
])
def test_validate_index_rejects_malformed(mutate):
    idx = _valid()
    mutate(idx)
    with pytest.raises(ValueError):
        attack_index.validate_index(idx)


def test_validate_index_drops_unknown_fields_and_caps_names():
    idx = _valid()
    idx["evil"] = "<script>"
    idx["techniques"]["T1190"]["extra"] = {"deep": 1}
    idx["techniques"]["T1190"]["name"] = "N" * 5000
    clean = attack_index.validate_index(idx)
    assert "evil" not in clean and "extra" not in clean["techniques"]["T1190"]
    assert len(clean["techniques"]["T1190"]["name"]) == 200


def test_dump_roundtrip_is_stable(tmp_path):
    idx = _valid()
    text = attack_index.dump_index(idx)
    assert "\r" not in text and text.endswith("}\n")
    assert attack_index.validate_index(json.loads(text)) == idx
    p = tmp_path / "idx.json"
    attack_sync.write_index(idx, p)
    assert b"\r\n" not in p.read_bytes()
    assert attack_index.read_index_file(p) == idx


def test_read_index_file_rejects_garbage_and_oversize(tmp_path, monkeypatch):
    p = tmp_path / "bad.json"
    p.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError):
        attack_index.read_index_file(p)
    attack_sync.write_index(_valid(), p)
    monkeypatch.setattr(attack_index, "MAX_INDEX_BYTES", 10)
    with pytest.raises(ValueError):
        attack_index.read_index_file(p)


# ── The bundled snapshot ─────────────────────────────────────────

def test_bundled_snapshot_is_valid_and_plausible():
    snap = attack_index.load_bundled()
    assert re.match(r"^\d+(\.\d+)*$", snap["attack_version"])
    assert int(snap["attack_version"].split(".")[0]) >= 17
    assert len(snap["techniques"]) > 600
    shortnames = [t["shortname"] for t in snap["tactics"]]
    assert shortnames[0] == "reconnaissance" and shortnames[-1] == "impact"
    assert snap["techniques"]["T1190"]["name"] == "Exploit Public-Facing Application"
    # Every revoked technique that names a replacement names a known one.
    for tid, t in snap["techniques"].items():
        if t["revoked_by"]:
            assert t["revoked"] and t["revoked_by"] in snap["techniques"], tid


def _hard_coded_ids() -> dict[str, list[str]]:
    """Every technique ID the product itself names: each play, each fallback,
    and any ID written into the engine's own source (tool map, examples)."""
    found: dict[str, list[str]] = {}
    for p in DEFAULT_PLAYBOOK:
        found.setdefault(p.technique_id, []).append(f"play '{p.name}'")
        for fb in p.fallback_technique_ids:
            found.setdefault(fb, []).append(f"fallback of {p.technique_id}")
    pat = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
    for src in sorted((ROOT / "siege_tower").glob("*.py")):
        for tid in set(pat.findall(src.read_text(encoding="utf-8"))):
            found.setdefault(tid, []).append(src.name)
    example = json.loads((ROOT / "examples" / "engagement.json").read_text(encoding="utf-8"))
    for tid in example.get("forbidden_technique_ids", []):
        found.setdefault(tid, []).append("examples/engagement.json")
    return found


def test_no_hard_coded_technique_id_is_revoked_or_unknown():
    snap = attack_index.load_bundled()["techniques"]
    problems = []
    for tid, where in sorted(_hard_coded_ids().items()):
        entry = snap.get(tid)
        if entry is None:
            problems.append(f"{tid} is not in ATT&CK (used by {where[0]})")
        elif entry["revoked"]:
            problems.append(f"{tid} is revoked; use {entry['revoked_by']} (used by {where[0]})")
    assert not problems, "\n".join(problems)


def test_currency_check_against_bundled_snapshot_passes():
    snap = attack_index.load_bundled()["techniques"]
    recs = attack_sync.check_playbook(DEFAULT_PLAYBOOK, snap)
    assert {r["status"] for r in recs} <= {"ok", "deprecated"}
    assert attack_sync._main([]) == 0


def test_check_playbook_covers_fallback_ids_and_names_replacement():
    idx = _valid()["techniques"]
    play = Play(technique_id="T1190", name="P", tactic=Tactic.INITIAL_ACCESS, summary="s",
                fallback_technique_ids=("T1562", "T7777"))
    recs = {r["technique_id"]: r for r in attack_sync.check_playbook([play], idx)}
    assert recs["T1190"]["status"] == "ok"
    assert recs["T1562"]["status"] == "revoked" and recs["T1562"]["revoked_by"] == "T1685"
    assert recs["T7777"]["status"] == "unknown"


# ── Engine: offline, index-backed ────────────────────────────────

def test_engine_import_and_planning_use_no_network_modules():
    code = (
        "import sys, siege_tower\n"
        "from siege_tower import build_plans, EngagementInput, Objective\n"
        "r = build_plans(EngagementInput(objective=Objective.DOMAIN_ADMIN))\n"
        "assert r.options\n"
        "bad = [m for m in ('socket', 'ssl', 'http.client', 'urllib.request', 'subprocess',"
        " 'siege_tower.attack_sync') if m in sys.modules]\n"
        "assert not bad, bad\n"
    )
    env = {k: v for k, v in __import__("os").environ.items()
           if k != "SIEGETOWER_ATTACK_OFFLINE"}
    out = subprocess.run([sys.executable, "-c", code], cwd=str(ROOT), env=env,
                         capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr


def test_version_constant_comes_from_index():
    import siege_tower
    from siege_tower.version import playbook_meta
    snap = attack_index.load_bundled()
    assert siege_tower.ATTACK_VERSION == snap["attack_version"]
    meta = playbook_meta()
    assert meta["attack_version"] == snap["attack_version"]
    assert meta["attack_source"] == "bundled"


def test_lookups():
    assert attack_index.technique_name("T1190") == "Exploit Public-Facing Application"
    assert attack_index.technique_name("T0000") is None
    assert attack_index.technique_name("T0000", "fallback") == "fallback"
    assert attack_index.technique_status("T0000") == "unknown"
    assert attack_index.technique_status("T1190") == "ok"
    assert "initial-access" in attack_index.technique_tactics("T1190")
    assert attack_index.tactic_names()["initial-access"] == "Initial Access"


def test_defense_evasion_split_is_backwards_compatible():
    order = attack_index.tactic_order()
    assert "stealth" in order and "defense-impairment" in order
    # Old stored value still parses …
    assert Tactic("defense-evasion") is Tactic.DEFENSE_EVASION
    assert Tactic("stealth") is Tactic.STEALTH
    assert attack_index.expand_tactic("defense-evasion") == (
        "defense-evasion", "stealth", "defense-impairment")
    assert attack_index.expand_tactic("impact") == ("impact",)
    # … and an old ROE banning it bans both tactics it became.
    plays = [
        Play(technique_id="T1070", name="Stealth play", tactic=Tactic.STEALTH, summary="s"),
        Play(technique_id="T1685", name="Impair play", tactic=Tactic.DEFENSE_IMPAIRMENT, summary="s"),
        Play(technique_id="T1027", name="Legacy play", tactic=Tactic.DEFENSE_EVASION, summary="s"),
        Play(technique_id="T1190", name="Other", tactic=Tactic.INITIAL_ACCESS, summary="s"),
    ]
    roe = EngagementInput(objective=Objective.INITIAL_FOOTHOLD,
                          forbidden_tactics=[Tactic.DEFENSE_EVASION])
    allowed, excluded = filter_playbook(plays, roe)
    assert [p.technique_id for p in allowed] == ["T1190"]
    assert len(excluded) == 3
    # Banning one of the new tactics leaves the other alone.
    roe = EngagementInput(objective=Objective.INITIAL_FOOTHOLD,
                          forbidden_tactics=[Tactic.STEALTH])
    allowed, _ = filter_playbook(plays, roe)
    assert [p.technique_id for p in allowed] == ["T1685", "T1027", "T1190"]


# ── Cache + sync (fake fetch; no network) ────────────────────────

def test_cache_is_used_when_newer_and_ignored_offline(tmp_path, monkeypatch):
    cache = tmp_path / "attack_index.cache.json"
    newer = attack_index.build_index(_bundle("123.4"), fetched_at="2999-01-01T00:00:00Z")
    attack_sync.write_index(newer, cache)

    monkeypatch.delenv("SIEGETOWER_ATTACK_OFFLINE")
    attack_index.configure(cache)
    assert attack_index.attack_version() == "123.4"
    assert attack_index.load_index()["source"] == "cache"

    monkeypatch.setenv("SIEGETOWER_ATTACK_OFFLINE", "1")
    attack_index.reload()
    assert attack_index.attack_version() == attack_index.load_bundled()["attack_version"]
    assert attack_index.load_index()["source"] == "bundled"


def test_stale_or_corrupt_cache_falls_back_to_bundled(tmp_path, monkeypatch):
    monkeypatch.delenv("SIEGETOWER_ATTACK_OFFLINE")
    bundled = attack_index.load_bundled()["attack_version"]
    cache = tmp_path / "c.json"

    older = attack_index.build_index(_bundle("1.0"), fetched_at="2000-01-01T00:00:00Z")
    attack_sync.write_index(older, cache)
    attack_index.configure(cache)
    assert attack_index.attack_version() == bundled        # older than the snapshot

    cache.write_text('{"attack_version": "<script>", "techniques": 7}', encoding="utf-8")
    attack_index.reload()
    assert attack_index.attack_version() == bundled        # invalid

    attack_index.configure(tmp_path / "missing.json")
    assert attack_index.attack_version() == bundled        # absent


def test_refresh_cache_updates_then_reports_fresh(tmp_path, monkeypatch):
    monkeypatch.delenv("SIEGETOWER_ATTACK_OFFLINE")
    cache = tmp_path / "c.json"
    calls = []

    def fake_fetch():
        calls.append(1)
        return _bundle("55.5")

    attack_index.configure(cache)
    assert attack_sync.cache_is_fresh(cache) is False
    assert attack_sync.refresh_cache(cache, fetch=fake_fetch) == "updated"
    assert attack_index.read_index_file(cache)["attack_version"] == "55.5"
    assert attack_sync.cache_is_fresh(cache) is True
    # Younger than 24 h: no second download.
    assert attack_sync.refresh_cache(cache, fetch=fake_fetch) == "fresh"
    assert len(calls) == 1
    assert attack_sync.refresh_cache(cache, fetch=fake_fetch, force=True) == "updated"
    assert len(calls) == 2


def test_refresh_cache_failure_keeps_existing_list(tmp_path, monkeypatch):
    monkeypatch.delenv("SIEGETOWER_ATTACK_OFFLINE")
    cache = tmp_path / "c.json"

    def boom():
        raise attack_sync.SyncError("no network")

    assert attack_sync.refresh_cache(cache, fetch=boom) == "failed"
    assert not cache.exists()
    # A download that is not a usable bundle is a failure too, not a crash.
    assert attack_sync.refresh_cache(cache, fetch=lambda: {"objects": "x"}) == "failed"
    assert attack_sync.refresh_cache(cache, fetch=lambda: ["nope"]) == "failed"
    assert not cache.exists()
    assert list(tmp_path.iterdir()) == []          # no temp file left behind


def test_offline_disables_every_fetch(tmp_path):
    # conftest sets SIEGETOWER_ATTACK_OFFLINE=1.
    called = []
    assert attack_sync.refresh_cache(tmp_path / "c.json", fetch=lambda: called.append(1)) == "offline"
    assert attack_sync.refresh_in_background(tmp_path / "c.json",
                                             fetch=lambda: called.append(1)) is None
    with pytest.raises(attack_sync.SyncError):
        attack_sync.fetch_bundle()
    assert called == []


@pytest.mark.parametrize("url", [
    "http://raw.githubusercontent.com/mitre-attack/x.json",       # not https
    "https://evil.example/enterprise-attack.json",                # other host
    "https://raw.githubusercontent.com.evil.example/x.json",
    "https://user:pw@raw.githubusercontent.com/x.json",
    "https://raw.githubusercontent.com:8443/x.json",
    "file:///etc/passwd",
    "ftp://raw.githubusercontent.com/x.json",
])
def test_fetch_refuses_other_urls_before_any_request(url, monkeypatch):
    monkeypatch.delenv("SIEGETOWER_ATTACK_OFFLINE")
    import urllib.request

    def no_network(*a, **k):
        raise AssertionError("a request was attempted")

    monkeypatch.setattr(urllib.request, "build_opener", no_network)
    monkeypatch.setattr(urllib.request, "urlopen", no_network)
    with pytest.raises(attack_sync.SyncError):
        attack_sync.fetch_bundle(url)


def test_default_url_is_the_mitre_bundle_over_https():
    assert attack_sync.DEFAULT_URL == (
        "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
        "master/enterprise-attack/enterprise-attack.json")
    attack_sync._check_url(attack_sync.DEFAULT_URL)     # does not raise


# ── Server start-up ──────────────────────────────────────────────

ADMIN_PW = "test-admin-pw-123"


def _app(tmp_path, monkeypatch):
    monkeypatch.setenv("SIEGETOWER_DB", str(tmp_path / "t.db"))
    monkeypatch.setenv("SIEGETOWER_ADMIN_PASSWORD", ADMIN_PW)
    monkeypatch.setenv("SIEGETOWER_ADMIN_USERNAME", "admin")
    from server.security import generate_key
    monkeypatch.setenv("SIEGETOWER_ENCRYPTION_KEY", generate_key())
    import server.security as sec; importlib.reload(sec)
    import server.db as db; importlib.reload(db)
    import server.app as app_mod; importlib.reload(app_mod)
    return app_mod


def test_server_startup_offline_starts_no_sync(tmp_path, monkeypatch):
    app_mod = _app(tmp_path, monkeypatch)
    monkeypatch.setattr(attack_sync, "fetch_bundle",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("fetched")))
    assert app_mod._start_attack_sync() is None
    with TestClient(app_mod.app) as c:
        tok = c.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PW}).json()["token"]
        boot = c.get("/api/bootstrap", headers={"Authorization": "Bearer " + tok}).json()
    assert boot["playbook_meta"]["attack_version"] == attack_index.load_bundled()["attack_version"]
    assert not (tmp_path / "attack_index.cache.json").exists()


def test_server_startup_syncs_in_background_and_refreshes_bootstrap(tmp_path, monkeypatch):
    app_mod = _app(tmp_path, monkeypatch)
    monkeypatch.delenv("SIEGETOWER_ATTACK_OFFLINE")
    bundle = _bundle("77.7", extra=[
        _ap("ap--9", "T1078", "Renamed <b>Valid Accounts</b>", tactics=("initial-access",))])
    monkeypatch.setattr(attack_sync, "fetch_bundle", lambda *a, **k: bundle)

    before = app_mod._bootstrap()["playbook_meta"]["attack_version"]
    t = app_mod._start_attack_sync()
    assert t is not None and t.daemon
    t.join(30)
    assert not t.is_alive()

    cache = tmp_path / "attack_index.cache.json"
    assert attack_index.read_index_file(cache)["attack_version"] == "77.7"
    boot = app_mod._bootstrap()
    assert before != "77.7" and boot["playbook_meta"]["attack_version"] == "77.7"
    assert boot["playbook_meta"]["attack_source"] == "cache"
    piece = next(p for p in boot["playbook"] if p["technique_id"] == "T1078")
    # Names come from the index; the UI escapes them (see test_theme_assets).
    assert piece["attack_name"] == "Renamed <b>Valid Accounts</b>"


def test_bootstrap_tactics_follow_the_index(tmp_path, monkeypatch):
    app_mod = _app(tmp_path, monkeypatch)
    boot = app_mod._bootstrap()
    order = boot["tactic_order_all"]
    for t in ("stealth", "defense-impairment", "defense-evasion"):
        assert t in order
    assert order.index("privilege-escalation") < order.index("stealth") < order.index("credential-access")
    assert boot["tactic_names"]["stealth"] == "Stealth"
    assert boot["tactic_names"]["defense-evasion"] == "Defense Evasion"
    assert all(p["attack_name"] for p in boot["playbook"])
