"""
Exercise scenario hand-off: a plan exported as a Gauntlet scenario, scrubbed.

Two things are proven here. First, the file is one Gauntlet imports: its
import rules are reproduced below (copied by hand from Gauntlet's
``scenario_io.validate`` and its column limits — no Gauntlet code is imported)
and the export is checked against them. Second, nothing the client or the
operator typed leaves in the file: every client-supplied field is seeded with
a recognisable fake secret and the exported bytes are searched for each one.
"""
import hashlib
import re
import socket
from collections import deque

import pytest
import yaml

from server import scenario_export as se
from siege_tower.playbook import DEFAULT_PLAYBOOK

PLAYS = {p.technique_id: p for p in DEFAULT_PLAYBOOK}
TIDS = ["T1190", "T1078", "T1003"]
assert all(t in PLAYS for t in TIDS)


# ── Gauntlet's import rules, reproduced ──────────────────────────

G_MAX_YAML_BYTES = 256 * 1024
G_MAX_INJECTS = 1000
G_TECH = re.compile(r"^T\d{4}(?:\.\d{3})?$")
G_ATLAS = re.compile(r"^AML\.T\d{4}(?:\.\d{3})?$")
G_CHANNELS = {"briefing", "email", "phone", "ticket", "siem_alert", "edr_alert", "intel", "app"}
G_CELL_KINDS = {"control", "participant", "observer"}
G_BRANCH_WHEN = {"proctor_choice", "action_taken", "timeout"}
# String column widths in Gauntlet's models.
G_LIMITS = {"name": 200, "threat_actor": 200, "exercise_type": 40}
G_OBJ_LIMITS = {"code": 40, "title": 240}
G_INJ_LIMITS = {"code": 40, "title": 240, "channel": 40, "clock": 20, "target_asset": 120,
                "objective": 40, "act": 120}


def gauntlet_load(text: str) -> dict:
    assert len(text.encode("utf-8")) <= G_MAX_YAML_BYTES
    data = yaml.safe_load(text)
    assert isinstance(data, dict), "top-level YAML must be a mapping"
    return data.get("scenario", data)


def gauntlet_validate(data: dict) -> dict:
    errors, warnings = [], []
    if not data.get("name"):
        errors.append("scenario is missing a name")
    injects = data.get("injects") or []
    if not injects:
        return {"errors": errors + ["scenario has no injects"], "warnings": warnings}
    if len(injects) > G_MAX_INJECTS:
        return {"errors": errors + ["too many injects"], "warnings": warnings}
    codes = [i.get("code") for i in injects]
    if len(set(codes)) != len(codes):
        errors.append("duplicate inject codes")
    codeset = set(codes)
    starts = [i for i in injects if i.get("is_start")]
    if len(starts) != 1:
        errors.append("need exactly one start inject")
    variables = set((data.get("variables") or {}).keys())
    objective_codes = {o.get("code") for o in (data.get("objectives") or [])}
    for i in injects:
        code = i.get("code", "?")
        if not code:
            errors.append("an inject is missing its code")
        techs = i.get("attack") or i.get("attack_techniques") or []
        if not isinstance(techs, list):
            errors.append(f"{code}: attack must be a list")
            techs = []
        for t in techs:
            s = str(t).strip().upper()
            if s and not (G_TECH.match(s) or G_ATLAS.match(s)):
                errors.append(f"{code}: '{t}' is not a technique id")
        obj = i.get("objective") or i.get("objective_code") or ""
        if obj and obj not in objective_codes:
            warnings.append(f"{code}: objective '{obj}' is not defined")
        for b in i.get("branches") or []:
            if b.get("goto") not in codeset:
                errors.append(f"{code}: branch goto does not exist")
            if b.get("condition"):
                errors.append(f"{code}: this export never writes conditions")
            for key in (b.get("set") or {}):
                if key not in variables:
                    warnings.append(f"{code}: branch sets unknown variable")
    if len(starts) == 1 and not errors:
        adj = {i["code"]: [b.get("goto") for b in (i.get("branches") or [])] for i in injects}
        seen, q = {starts[0]["code"]}, deque([starts[0]["code"]])
        while q:
            for nxt in adj.get(q.popleft(), []):
                if nxt in codeset and nxt not in seen:
                    seen.add(nxt)
                    q.append(nxt)
        if codeset - seen:
            warnings.append("unreachable injects")
        if not any(not i.get("branches") for i in injects):
            errors.append("no terminal inject")
    return {"errors": errors, "warnings": warnings}


def gauntlet_shape(data: dict) -> None:
    """What Gauntlet's models and engine need beyond ``validate``: types it
    reads without checking, and the widths of its string columns."""
    for key, limit in G_LIMITS.items():
        assert isinstance(data.get(key, ""), str) and len(data.get(key, "")) <= limit, key
    for key in ("narrative", "scope", "rules_of_engagement"):
        assert isinstance(data.get(key, ""), str)
    assert isinstance(data.get("variables", {}), dict)
    cells = data.get("cells", [])
    assert isinstance(cells, list) and cells
    for c in cells:
        assert set(c) == {"key", "name", "kind"} and c["kind"] in G_CELL_KINDS
    assert any(c["kind"] == "control" for c in cells)
    cell_keys = {c["key"] for c in cells}
    for o in data.get("objectives") or []:
        assert isinstance(o["code"], str) and o["code"]
        for key, limit in G_OBJ_LIMITS.items():
            assert isinstance(o.get(key, ""), str) and len(o.get(key, "")) <= limit
        assert isinstance(o.get("eeg", []), list) and isinstance(o.get("meta", {}), dict)
    for i in data["injects"]:
        for key, limit in G_INJ_LIMITS.items():
            assert isinstance(i.get(key, ""), str) and len(i.get(key, "")) <= limit, key
        assert i.get("channel", "briefing") in G_CHANNELS
        assert isinstance(i.get("is_start", False), bool)
        assert isinstance(i.get("narrative", ""), str)
        assert isinstance(i.get("visible_to", []), list) and set(i.get("visible_to", [])) <= cell_keys
        assert all(isinstance(a, str) for a in i.get("expected_actions", []))
        assert isinstance(i.get("meta", {}), dict)
        for b in i.get("branches", []):
            assert isinstance(b, dict) and b.get("when") in G_BRANCH_WHEN
            assert isinstance(b.get("label", ""), str)


def assert_gauntlet_accepts(text: str) -> dict:
    data = gauntlet_load(text)
    result = gauntlet_validate(data)
    assert result == {"errors": [], "warnings": []}, result
    gauntlet_shape(data)
    return data


def test_the_reproduced_rules_do_reject_bad_scenarios():
    good = {"name": "x", "injects": [{"code": "A", "is_start": True, "attack": ["T1190"]}]}
    assert gauntlet_validate(good)["errors"] == []
    for bad in (
        {"injects": good["injects"]},
        {"name": "x", "injects": []},
        {"name": "x", "injects": [{"code": "A"}]},
        {"name": "x", "injects": [{"code": "A", "is_start": True}, {"code": "A"}]},
        {"name": "x", "injects": [{"code": "A", "is_start": True, "attack": ["nope"]}]},
        {"name": "x", "injects": [{"code": "A", "is_start": True, "attack": "T1190"}]},
        {"name": "x", "injects": [{"code": "A", "is_start": True,
                                   "branches": [{"goto": "B"}]}]},
        {"name": "x", "injects": [{"code": "A", "is_start": True,
                                   "branches": [{"goto": "A"}]}]},
    ):
        assert gauntlet_validate(bad)["errors"], bad


# ── A plan with a secret in every client-supplied field ──────────

SECRETS = {
    "engagement name": "Project Nightjar-7731",
    "client": "Quillfeather Holdings",
    "authorisation ref": "SOW-ZETA-99812",
    "contact name": "Peregrine Tolliver",
    "contact email": "p.tolliver@quillfeather-secret.example",
    "contact phone": "+44 20 7946 0958",
    "roe notes": "Only test after 22:00; call Peregrine Tolliver first",
    "in-scope host": "vault.quillfeather-secret.example",
    "in-scope wildcard": "*.corp.quillfeather-secret.example",
    "in-scope cidr": "10.77.12.0/24",
    "in-scope url": "https://portal.quillfeather-secret.example/staff/login",
    "in-scope ipv6": "2001:db8:77aa::/48",
    "in-scope label": "Marlowe warehouse wifi",
    "out-of-scope host": "payroll.quillfeather-secret.example",
    "out-of-scope ip": "10.77.12.250",
    "step target host": "dc07.corp.quillfeather-secret.example",
    "step target ip": "10.77.12.41",
    "step operator": "Ottoline Brackenridge",
    "step note": "Popped the box using the Zephyrine trick",
    "step note credential": "svc_backup_qf",
    "step note password": "Tr0ub4dor&3-quill",
    "step evidence": "shots/quillfeather-dc07-lsass.png",
    "log target": "https://vault.quillfeather-secret.example:8443/admin",
    "log note": "Kestrelmoor said the SOC was asleep",
    "log token": "ghp_QF9aB8cD7eF6gH5iJ4kL3mN2oP1qR0sT",
    "log aws key": "AKIAQF7EXAMPLE9ZK2LM",
    "log jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJxdWlsbCJ9.c2lnbmF0dXJlLXF1aWxs",
    "log evidence ref": "TICKET-QF-55812 / dump-qf.bin",
    "log evidence hash": hashlib.sha256(b"quillfeather").hexdigest(),
    "log domain user": "QUILLCORP\\adm-harrow",
    "log unc path": "\\\\qf-files01\\finance$",
    "finding title": "SQL injection in the Quillfeather staff portal",
    "finding description": "Parameter qf_staff_id is injectable",
    "finding impact": "Dump of the qf_payroll_2026 table",
    "finding remediation": "Patch the Larkspur middleware",
    "finding reproduction": "curl with header X-Quill-Debug",
    "finding asset": "https://portal.quillfeather-secret.example/staff/search?q=1",
    "finding reference": "https://wiki.quillfeather-secret.example/vuln/88",
    "finding tag": "quillfeather-priority",
    "ai note": "Heronsgate draft rationale",
    "operator username": "zanzibar_op",
    "operator email": "zanzibar@redteam-secret.example",
    "assessor company": "Thistledown Offensive Ltd",
    "held-back finding": "Wyvernholt exposure on payroll",
    "plan step uid": "uid-qf-step-zebra",
}
# Fragments that must not survive either (a host inside a URL, a bare address…).
FRAGMENTS = [
    "quillfeather", "Nightjar", "Tolliver", "Peregrine", "7946", "ZETA-99812",
    "10.77.12", "2001:db8:77aa", "Marlowe", "Brackenridge", "Ottoline", "Zephyrine",
    "svc_backup_qf", "Tr0ub4dor", "lsass.png", "Kestrelmoor", "ghp_", "AKIAQF", "eyJhbGci",
    "TICKET-QF", "dump-qf", "QUILLCORP", "adm-harrow", "qf-files01", "qf_staff_id",
    "qf_payroll", "Larkspur", "X-Quill", "Heronsgate", "zanzibar", "redteam-secret",
    "Thistledown", "Wyvernholt", "zebra", "portal.quill", "vault.quill", "dc07", "payroll.quill",
    "staff/login", "staff/search", ":8443", "finance$",
]
# Words in the notes that no pattern can know and that are not stored anywhere
# else in the engagement. They are why notes are off by default.
UNPATTERNED = {"Zephyrine", "Kestrelmoor"}
UNPATTERNED_PHRASES = {"step note", "log note"}


def _seed(loop):
    S = SECRETS
    loop.db.create_user(loop.org_id, S["operator username"], "operator-password-123",
                        role="operator", email=S["operator email"])
    op = loop.login(S["operator username"], "operator-password-123")
    r = loop.client.put("/api/branding", headers=loop.admin,
                        json={"company_name": S["assessor company"]})
    assert r.status_code == 200, r.text
    uids = [S["plan step uid"], "s2", "s3", "s4"]
    plan = [{"uid": u, "tid": t} for u, t in zip(uids, TIDS + ["T1190"])]
    eid = loop.engagement(
        name=S["engagement name"], client=S["client"], authorization_ref=S["authorisation ref"],
        objective="domain_admin", box_type="grey", restrictions=["no_phishing", "no_dos"],
        roe_notes=f"{S['roe notes']}. Contact {S['contact name']} <{S['contact email']}> "
                  f"on {S['contact phone']}.",
        in_scope_targets=[S["in-scope host"], S["in-scope wildcard"], S["in-scope cidr"],
                          S["in-scope url"], S["in-scope ipv6"], S["in-scope label"]],
        out_of_scope=[S["out-of-scope host"], S["out-of-scope ip"]],
        plan=plan,
        ai_plan_notes={"steps": [{"uid": uids[0], "tid": "T1190", "rationale": S["ai note"]}],
                       "detections": []},
        logs={
            uids[0]: {"outcome": "succeeded", "operator": S["step operator"],
                      "targets": [S["step target host"], S["step target ip"]],
                      "evidence": [S["step evidence"]],
                      "startedAt": "2026-11-03T09:14:00Z", "completedAt": "2026-11-03T10:02:00Z",
                      "notes": f"{S['step note']}. Logged in as user={S['step note credential']} "
                               f"password: {S['step note password']} on {S['step target host']} "
                               f"({S['step target ip']}) for {S['client']}; "
                               f"mail {S['contact email']}, phone {S['contact phone']}."},
            uids[1]: {"outcome": "blocked", "targets": [S["in-scope url"]],
                      "notes": "Blocked at 2026-11-04 11:30 by the proxy."},
        })
    for uid, outcome, target in (
        (uids[2], "attempted", S["step target ip"]),
        (uids[1], "stopped", S["log target"]),
    ):
        body = {"step_uid": uid, "outcome": outcome, "target": target,
                "notes": f"{S['log note']}. token {S['log token']} key={S['log aws key']} "
                         f"jwt {S['log jwt']} as {S['log domain user']} via {S['log unc path']} "
                         f"signed off by {S['operator username']} of {S['assessor company']} "
                         f"under {S['authorisation ref']} ({S['engagement name']}).",
                "evidence_ref": S["log evidence ref"], "evidence_sha256": S["log evidence hash"]}
        r = loop.client.post(f"/api/engagements/{eid}/log", headers=op, json=body)
        assert r.status_code == 201, r.text
    for title, asset, tid in (
        (S["finding title"], S["finding asset"], "T1190"),
        (S["held-back finding"], "https://" + S["out-of-scope host"] + "/x", "T1078"),
    ):
        r = loop.client.post("/api/findings", headers=loop.admin, json={
            "title": title, "engagement_id": eid, "severity": "high",
            "cwe": "CWE-89" if tid == "T1190" else "CWE-287",
            "affected_assets": [asset], "technique_ids": [tid],
            "description": S["finding description"], "impact": S["finding impact"],
            "remediation": S["finding remediation"], "reproduction": S["finding reproduction"],
            "references": [S["finding reference"]], "tags": [S["finding tag"]]})
        assert r.status_code == 201, r.text
    return eid, op


def _export(loop, eid, headers=None, **body):
    return loop.client.post(f"/api/engagements/{eid}/scenario-export",
                            headers=headers or loop.admin, json=body)


def _assert_clean(raw: bytes, notes=False):
    low = raw.decode("utf-8").lower()
    for label, secret in SECRETS.items():
        if notes and label in UNPATTERNED_PHRASES:
            continue
        assert secret.lower() not in low, f"{label} leaked"
    for frag in FRAGMENTS:
        if notes and frag in UNPATTERNED:
            continue
        assert frag.lower() not in low, f"fragment {frag!r} leaked"


def test_export_is_scrubbed_by_default_and_gauntlet_accepts_it(loop):
    eid, _ = _seed(loop)
    r = _export(loop, eid)
    assert r.status_code == 200, r.text
    out = r.json()
    # The whole response is clean, not just the file: the preview shows nothing else.
    _assert_clean(r.content)
    raw = out["content"].encode("utf-8")
    assert out["bytes"] == len(raw) and out["sha256"] == hashlib.sha256(raw).hexdigest()
    assert out["filename"] == "siegetower-scenario.yaml"        # never the engagement's name
    assert out["scrubbed"] is True and out["free_text_included"] is False and out["warning"] is None
    assert out["schema"] == "moosearsenal-scenario/1" and out["generator"] == "siegetower"

    data = assert_gauntlet_accepts(out["content"])
    injects = data["injects"]
    assert [i["attack"] for i in injects] == [["T1190"], ["T1078"], ["T1003"], ["T1190"]]
    assert [i["code"] for i in injects] == ["INJ-001", "INJ-002", "INJ-003", "INJ-004"]
    assert [i["meta"]["step"] for i in injects] == [1, 2, 3, 4]
    # Outcomes: the engagement log wins where it has an entry, else the step doc.
    assert [i["meta"]["outcome"] for i in injects] == ["succeeded", "stopped", "attempted", "planned"]
    assert all(i["meta"]["generator"] == "siegetower"
               and i["meta"]["schema"] == "moosearsenal-scenario/1" for i in injects)
    # Only the in-scope finding's CWE is carried; the held-back one adds nothing.
    assert injects[0]["meta"]["cwe"] == ["CWE-89"] and injects[1]["meta"]["cwe"] == []
    assert "CWE-89" in injects[0]["narrative"] and "CWE-287" not in out["content"]
    # Generic playbook text and index names only.
    assert injects[0]["title"] == PLAYS["T1190"].name
    assert PLAYS["T1190"].summary.strip() in injects[0]["narrative"]
    # A linear walk: every inject leads to the next, the last one ends it.
    assert [b["goto"] for i in injects[:-1] for b in i["branches"]] == ["INJ-002", "INJ-003", "INJ-004"]
    assert injects[-1]["branches"] == []
    assert out["summary"]["injects"] == 4 and out["summary"]["techniques"] == 3


def test_placeholders_are_neutral_and_consistent(loop):
    eid, _ = _seed(loop)
    out = _export(loop, eid).json()
    data = gauntlet_load(out["content"])
    injects = data["injects"]
    placeholder = re.compile(r"^(HOST|NET|DOMAIN|ASSET)-\d+$")
    assert all(placeholder.match(i["target_asset"]) for i in injects[:3])
    assert injects[3]["target_asset"] == ""                       # no target was recorded
    # Step 2's log target is the in-scope host written as a URL with a port:
    # the same machine gets the same placeholder as in the scope line.
    m = re.search(r"In scope in the original engagement: ([^.]*)\.", data["scope"])
    in_scope = [x.strip() for x in m.group(1).split(",")]
    assert len(in_scope) == 6 and len(set(in_scope)) == 6
    assert injects[1]["target_asset"] == in_scope[0] and in_scope[0].startswith("HOST-")
    assert in_scope[1].startswith("DOMAIN-") and in_scope[2].startswith("NET-")
    assert in_scope[4].startswith("NET-") and in_scope[5].startswith("ASSET-")
    # … and the placeholder in the narrative is the one in target_asset.
    for i in injects[:3]:
        assert f"against {i['target_asset']}." in i["narrative"]
    assert "ORG" in data["narrative"]
    # Two exports of the same plan are byte-identical.
    assert _export(loop, eid).json()["content"] == out["content"]


def test_times_are_step_offsets_not_dates(loop):
    import datetime
    eid, _ = _seed(loop)
    for body in ({}, {"include_notes": True}):
        content = _export(loop, eid, **body).json()["content"]
        injects = gauntlet_load(content)["injects"]
        clocks = [i["clock"] for i in injects]
        assert all(re.fullmatch(r"T\+\d{2,}:[0-5]\d", c) for c in clocks)
        assert clocks[0] == "T+00:00"
        minutes = [int(c[2:].split(":")[0]) * 60 + int(c.split(":")[1]) for c in clocks]
        assert minutes == sorted(minutes) and minutes[1] == PLAYS["T1190"].est_minutes
        # No calendar date or wall-clock timestamp anywhere in the file.
        assert not re.search(r"\b(19|20)\d{2}-\d{2}-\d{2}", content)
        assert not re.search(r"\d{2}:\d{2}:\d{2}", content)
        assert not re.search(r"\b20\d{2}\b", content)
        assert str(datetime.date.today().year) not in content


def test_notes_are_opt_in_scrubbed_and_carry_a_plain_warning(loop):
    eid, _ = _seed(loop)
    r = _export(loop, eid, include_notes=True)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["free_text_included"] is True
    assert "cannot be guaranteed" in out["warning"]
    content = out["content"]
    # Every secret with a pattern, and every value the engagement is known to
    # hold, is gone; what remains are words no pattern can know.
    _assert_clean(content.encode("utf-8"), notes=True)
    assert "Operator notes (pattern-scrubbed):" in content
    assert "[REDACTED" in content and "Zephyrine" in content
    assert "Operator notes are included after pattern scrubbing" in content.split("scenario:")[0]
    assert_gauntlet_accepts(content)
    # Without the option, not one word of the notes is there.
    plain = _export(loop, eid).json()["content"]
    assert "Operator notes" not in plain and "Zephyrine" not in plain and "REDACTED" not in plain


@pytest.mark.parametrize("text,gone", [
    ("login admin@corp.example now", ["admin@corp.example", "corp.example"]),
    ("see http://10.1.2.3:8080/a?b=c and ftp://files.corp.example/x", ["10.1.2.3", "files.corp", "a?b=c"]),
    ("hosts 192.168.4.17, 192.168.4.0/24 and fe80::1ff:fe23:4567:890a", ["192.168", "fe80", "4567"]),
    ("box SRV-DB01.internal.corp.example answered", ["SRV-DB01", "internal.corp"]),
    ("password hunter2!x", ["hunter2"]), ("Password: 'two words'", ["two words"]),
    ("pwd=abc123;", ["abc123"]), ("token is Zm9vYmFy", ["Zm9vYmFy"]),
    ("api_key = \"k-123\"", ["k-123"]), ("user=jdoe", ["jdoe"]), ("username: j.doe", ["j.doe"]),
    ("CORP\\jdoe ran it", ["jdoe", "CORP\\"]), ("\\\\fs01\\share$\\hr", ["fs01", "share$"]),
    ("hash aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0", ["aad3b435", "31d6cfe0"]),
    ("AKIAIOSFODNN7EXAMPLE leaked", ["AKIAIOSFODNN7EXAMPLE"]),
    ("sk-abcdefghijklmnop1234 and xoxb-1234567890-abcdef", ["sk-abcdef", "xoxb-"]),
    ("Bearer abcdefghijklmnopqrstuvwxyz012345", ["abcdefghijklmnopqrstuvwxyz012345"]),
    ("-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----", ["MIIEow", "BEGIN RSA"]),
    ("call 555-010-9999 or +1 (555) 010-9999", ["010-9999", "555"]),
    ("mac 00:1A:2B:3C:4D:5E", ["1A:2B", "4D:5E"]),
    ("ping @jsmith_ops", ["jsmith_ops"]),
    ("known client Acme Rockets and host BIGIRON", ["Acme", "BIGIRON"]),
    ("acme rockets in lower case", ["acme rockets"]),
    ("bad\x00control\x1b[31m chars", ["\x00", "\x1b"]),
])
def test_scrubber_patterns(text, gone):
    ph = se.Placeholders()
    known = {"Acme Rockets": "ORG", "BIGIRON": ph.target("BIGIRON")}
    out = se.scrub_text(text, ph, known)
    for g in gone:
        assert g not in out, (g, out)


def test_scrubber_keeps_ordinary_prose_and_is_fast_on_hostile_input():
    import time
    ph = se.Placeholders()
    prose = "The key finding was that step 3 took 45 minutes and the alert fired twice."
    assert se.scrub_text(prose, ph, {}) == prose
    assert se.scrub_text(None, ph, {}) == "" and se.scrub_text(5, ph, {}) == ""
    start = time.monotonic()
    for bad in ("a" * 20000, "a." * 10000, "1 " * 10000, "a@" * 10000, ":" * 20000,
                "a\\" * 10000, "-" * 20000, "aA1+" * 5000, "(" * 20000, "1." * 10000,
                "password " * 2500, "a-" * 10000 + "@", "0:" * 10000):
        se.scrub_text(bad, ph, {"needle": "X"})
    assert time.monotonic() - start < 5


# ── Allow-list behaviour on hostile or odd stored data ───────────

def _build(engagement, log=(), findings=(), **kw):
    return se.build(engagement, list(log), list(findings), PLAYS, **kw)


def test_only_known_vocabulary_survives_from_engagement_fields():
    eng = {
        "name": "n", "objective": "SECRET-OBJECTIVE", "box_type": "SECRETBOX",
        "restrictions": ["no_phishing", "SECRET_RESTRICTION", 7, None],
        "scope_platforms": ["SECRET-PLATFORM"], "status": "SECRET-STATUS",
        "forbidden_technique_ids": ["T1486"],
        "plan": [{"uid": "u1", "tid": "T1190"}, {"uid": "u2", "tid": "SECRET-TID"},
                 {"uid": "u3", "tid": "T9999"}, {"uid": "u4", "tid": "t1078"}, "junk", None],
        "logs": {"u1": {"outcome": "SECRET-OUTCOME", "targets": [None, 9, "SECRETHOST"]},
                 "u2": "SECRET-DOC"},
        "surprise_field": "SECRET-SURPRISE",
    }
    findings = [{"cwe": "CWE-79<script>SECRET", "technique_ids": ["T1190"]},
                {"cwe": "SECRET-CWE", "technique_ids": ["T1190"]},
                {"cwe": "CWE-22", "technique_ids": ["T1190", "SECRET-T", 5]},
                {"cwe": 79, "technique_ids": ["T1190"]}]
    log = [{"id": "e1", "step_uid": "u1", "outcome": "SECRET-LOG-OUTCOME", "target": "SECRETHOST2",
            "operator": "SECRET-OP", "notes": "SECRET-NOTE", "at": "SECRET-AT"}]
    out = _build(eng, log, findings)
    assert "SECRET" not in out["content"].upper()
    data = assert_gauntlet_accepts(out["content"])
    assert data["name"] == "Engagement replay"
    assert "No Phishing" in data["rules_of_engagement"] and "box" not in data["rules_of_engagement"]
    inj = data["injects"]
    assert len(inj) == 4
    assert [i["attack"] for i in inj] == [["T1190"], [], [], []]
    assert inj[0]["meta"]["cwe"] == ["CWE-22"] and inj[0]["meta"]["outcome"] == "planned"
    assert [i["title"] for i in inj[1:]] == ["Plan step 2", "Plan step 3", "Plan step 4"]
    assert re.fullmatch(r"(ASSET|HOST)-\d+", inj[0]["target_asset"])


def test_retired_technique_ids_are_exported_as_their_current_id():
    from siege_tower import attack_index
    retired = next((tid for tid, t in attack_index.load_index()["techniques"].items()
                    if t.get("revoked_by")), None)
    if retired is None:
        pytest.skip("the bundled index has no revoked technique")
    out = _build({"plan": [{"uid": "a", "tid": retired}]})
    inj = assert_gauntlet_accepts(out["content"])["injects"][0]
    assert inj["attack"] == [attack_index.current_id(retired)] and retired not in inj["attack"]


_LINE = re.compile(
    r'^(#.*'
    r'|\s*(- )?[a-z_]+:( ("([^"\\]|\\.)*"|true|false|\d+|\[\]|\{\}))?'
    r'|\s*- "([^"\\]|\\.)*")$')


def test_yaml_cannot_be_broken_out_of():
    # Stored text that tries to add keys, documents, anchors or tags to the file.
    evil = ('x"\n  injected: true\n---\n!!python/object/apply:os.system ["id"]\n'
            '&a *a #{}[]: |\u2028\u0085 end')
    eng = {"plan": [{"uid": "u", "tid": "T1190"}],
           "logs": {"u": {"outcome": "succeeded", "targets": ["db01.corp.example"], "notes": evil}}}
    out = _build(eng, include_notes=True)
    docs = list(yaml.safe_load_all(out["content"]))
    assert len(docs) == 1 and list(docs[0]) == ["scenario"]
    inj = docs[0]["scenario"]["injects"]
    assert len(inj) == 1 and "injected" not in inj[0] and "injected" not in docs[0]["scenario"]
    assert "python/object" in inj[0]["narrative"]             # kept as inert text in one string
    assert_gauntlet_accepts(out["content"])
    # Every line of the file is a comment, a key, or a list item: no raw text.
    for line in out["content"].splitlines():
        assert _LINE.match(line), line
    assert len(out["content"].splitlines()) == len(re.split(r"\r\n|\r|\n", out["content"].rstrip("\n")))


def test_refusals():
    with pytest.raises(se.ScenarioError) as e:
        _build({"plan": []})
    assert e.value.status == 400
    with pytest.raises(se.ScenarioError) as e:
        _build({"plan": [{"uid": str(i), "tid": "T1190"} for i in range(1001)]})
    assert e.value.status == 413
    # Too big for Gauntlet's 256 KiB limit: refused, not truncated.
    notes = "plain words " * 1600
    eng = {"plan": [{"uid": str(i), "tid": "T1190"} for i in range(40)],
           "logs": {str(i): {"notes": notes} for i in range(40)}}
    with pytest.raises(se.ScenarioError) as e:
        _build(eng, include_notes=True)
    assert e.value.status == 413
    big = _build({"plan": [{"uid": str(i), "tid": "T1190"} for i in range(200)]})
    assert big["bytes"] <= G_MAX_YAML_BYTES
    assert len(assert_gauntlet_accepts(big["content"])["injects"]) == 200


# ── Route: auth, roles, tenancy, audit, no network ───────────────

def test_route_auth_roles_and_tenancy(loop):
    eid, op = _seed(loop)
    assert loop.client.post(f"/api/engagements/{eid}/scenario-export", json={}).status_code == 401
    assert _export(loop, eid, headers=loop.viewer).status_code == 403
    r = _export(loop, eid, headers=loop.other)
    assert r.status_code == 404 and "Nightjar" not in r.text
    assert _export(loop, "no-such-engagement").status_code == 404
    assert _export(loop, eid, headers=op).status_code == 200
    # Unknown options are refused — there is no switch that turns scrubbing off.
    for body in ({"scrub": False}, {"include_notes": True, "raw": True}, {"scrubbed": False}):
        assert _export(loop, eid, **body).status_code == 422
    assert _export(loop, eid, include_notes="maybe").status_code == 422
    # Building one is a POST: a link or an image tag cannot trigger it.
    assert loop.client.get(f"/api/engagements/{eid}/scenario-export",
                           headers=loop.admin).status_code in (404, 405)
    empty = loop.engagement(name="Empty")
    assert _export(loop, empty).status_code == 400


def test_export_is_audited_without_content(loop):
    eid, op = _seed(loop)
    assert _export(loop, eid, headers=op, include_notes=True).status_code == 200
    rows = [a for a in loop.db.list_audit(loop.org_id) if a["action"] == "scenario_export"]
    assert len(rows) == 1 and rows[0]["target_id"] == eid
    assert "include_notes=1" in rows[0]["detail"] and "sha256=" in rows[0]["detail"]
    assert "Zephyrine" not in rows[0]["detail"]


def test_export_opens_no_network_connection(loop, monkeypatch):
    eid, _ = _seed(loop)

    def boom(*a, **k):
        raise AssertionError("scenario export tried to use the network")
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    monkeypatch.setattr(socket, "gethostbyname", boom)
    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(socket.socket, "connect", boom)
    assert _export(loop, eid).status_code == 200
    assert _export(loop, eid, include_notes=True).status_code == 200


def test_export_changes_nothing_in_the_engagement(loop):
    eid, _ = _seed(loop)
    before = loop.client.get(f"/api/engagements/{eid}", headers=loop.admin).json()
    log_before = loop.client.get(f"/api/engagements/{eid}/log", headers=loop.admin).json()
    _export(loop, eid, include_notes=True)
    assert loop.client.get(f"/api/engagements/{eid}", headers=loop.admin).json() == before
    assert loop.client.get(f"/api/engagements/{eid}/log", headers=loop.admin).json() == log_before


def test_ui_previews_the_exact_text_and_downloads_it_locally():
    from pathlib import Path
    web = Path(__file__).resolve().parents[1] / "web"
    js = (web / "loop.js").read_text(encoding="utf-8")
    html = (web / "index.html").read_text(encoding="utf-8")
    assert 'id="scnBtn"' in html and 'id="scnScrim"' in html
    # The preview is a text node of d.content and the download is a Blob of the
    # same string — the file is not fetched a second time.
    assert "h('pre','scn-pre',d.content)" in js
    assert "new Blob([d.content]" in js
    assert "cannot be guaranteed" in js
    assert "innerHTML" not in js
