"""
Exercise scenario export — hand a finished plan to Gauntlet, scrubbed.

Gauntlet (the suite's tabletop / exercise product) imports a scenario as YAML
through ``POST /api/scenarios/import`` (``{"environment_id": …, "yaml": "…"}``):
a ``scenario`` mapping with a name, objectives and a graph of injects. This
module turns a Siege Tower plan into exactly that document: one inject per plan
step, in order, each linked to the next.

The export is built as an ALLOW-LIST. A value reaches the file only if it comes
from one of these sources:

  * the ATT&CK index            — technique ids, technique names, tactics
  * the playbook that ships with Siege Tower — play names and generic text
  * Siege Tower's own vocabularies — objective, box type, restrictions,
    outcome values (succeeded / attempted / stopped / planned)
  * a strict shape check         — CWE ids (``CWE-<digits>``)
  * this module                  — fixed sentences, step numbers, counters

Everything that came from the client or the operator is left out: engagement
and client names, authorisation references, contacts, host names, domains,
URLs, addresses and ranges, usernames, operator identities, evidence
references, finding titles and descriptions, RoE notes, timestamps. Where the
scenario needs to point at a system, a neutral placeholder stands in
(``HOST-1``, ``NET-1``, ``ORG`` …), the same placeholder for the same thing
throughout one export so the story still reads coherently. Times are offsets
from the start of the exercise (``T+01:30``), derived from the playbook's
estimates — never real dates.

Free text (operator notes) is dropped by default. ``include_notes=True`` adds
it after it has been through ``scrub_text``, which replaces every value the
engagement is known to contain and then a set of patterns (addresses, host
names, URLs, e-mail addresses, credentials, tokens, phone numbers). Pattern
scrubbing of free text cannot be guaranteed: a person's name or an oddly
written secret has no pattern. The UI says so, and shows the exact file before
it is downloaded.

Nothing here sends anything anywhere: the result is text for a file download.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re

from siege_tower import attack_index
from siege_tower.schema import BoxType, Objective, Restriction

from . import engagement_log, scope
from .navigator import _RESULT

SCHEMA = "moosearsenal-scenario/1"
GENERATOR = "siegetower"
FORMAT = "gauntlet-scenario-yaml"
FILENAME = "siegetower-scenario.yaml"
# Gauntlet's own import limits (backend/app/config.py defaults).
GAUNTLET_MAX_YAML_BYTES = 256 * 1024
GAUNTLET_MAX_INJECTS = 1000

NOTES_WARNING = (
    "Operator notes are included after pattern scrubbing. Known values from this "
    "engagement and common patterns (addresses, host names, URLs, e-mail addresses, "
    "credentials, tokens, phone numbers) are replaced, but pattern scrubbing of free "
    "text cannot be guaranteed: a person's name or an unusual secret has no pattern. "
    "Read the preview before you download it.")
LEFT_OUT = [
    "engagement name", "client and organisation names", "authorisation reference",
    "contact names, e-mail addresses and phone numbers",
    "host names, domains, URLs, IP addresses and ranges (replaced by placeholders)",
    "usernames and operator identities", "evidence references and hashes",
    "finding titles, descriptions and remediation text", "rules-of-engagement notes",
    "dates and times (replaced by step offsets)", "AI-drafted notes",
]

_TECH_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_CWE_RE = re.compile(r"^CWE-\d{1,7}$")
_KEY_RE = re.compile(r"^[a-z_]+$")
_OUTCOME_SENTENCE = {
    "succeeded": "In the engagement this step succeeded",
    "attempted": "In the engagement this step was attempted without a clear result",
    "stopped": "In the engagement this step was stopped",
    "planned": "In the engagement this step was planned but not carried out",
}


class ScenarioError(ValueError):
    def __init__(self, detail: str, status: int = 400) -> None:
        super().__init__(detail)
        self.detail, self.status = detail, status


# ── Placeholders ─────────────────────────────────────────────────

class Placeholders:
    """Stable neutral names for client things, consistent within one export:
    the same host is ``HOST-3`` wherever it appears, whether it was written as
    a bare name, a URL or with a port."""

    def __init__(self) -> None:
        self._names: dict[tuple, str] = {}
        self._counts: dict[str, int] = {}

    def _name(self, kind: str, key) -> str:
        k = (kind, key)
        if k not in self._names:
            self._counts[kind] = self._counts.get(kind, 0) + 1
            self._names[k] = f"{kind}-{self._counts[kind]}"
        return self._names[k]

    def target(self, raw) -> str:
        t = scope.parse(raw)
        if t.kind == "host":
            return self._name("HOST", t.host)
        if t.kind == "wildcard":
            return self._name("DOMAIN", t.host)
        if t.kind == "net":
            if len(t.nets) == 1 and t.nets[0].num_addresses == 1:
                return self._name("HOST", str(t.nets[0].network_address))
            return self._name("NET", tuple(str(n) for n in t.nets))
        return self._name("ASSET", t.raw.strip().lower())

    def other(self, kind: str, raw: str) -> str:
        return self._name(kind, str(raw).strip().lower())

    def counts(self) -> dict[str, int]:
        return dict(sorted(self._counts.items()))


# ── Free-text scrubber (only used when notes are opted in) ────────

_PEM = re.compile(r"-----BEGIN [^-\n]{1,60}-----.*?(?:-----END [^-\n]{1,60}-----|\Z)", re.S)
_QUOTED_OR_WORD = r"(?:\"[^\"\n]*\"|'[^'\n]*'|\S+)"
# "password hunter2", "password: hunter2", "token is abc" …
_SECRET_WORD = re.compile(
    r"(?i)\b(pass(?:word|wd|phrase|code)?|pwd|secret|token|bearer|api[_ -]?key|"
    r"access[_ -]?key|private[_ -]?key|credentials?|creds)\b"
    r"(\s*(?:[:=]|\bis\b|\bwas\b)\s*|\s+)(?=\S)" + _QUOTED_OR_WORD)
# … and weaker words only when written as key=value / key: value.
_SECRET_KV = re.compile(
    r"(?i)\b(auth(?:orization)?|key|hash|ntlm|lm|cookie|session(?:[_-]?id)?|pin|otp|"
    r"sid|ticket)\b(\s*[:=]\s*)(?=\S)" + _QUOTED_OR_WORD)
_USER_KV = re.compile(
    r"(?i)\b(user(?:name)?|login|logon|account|acct|uid|upn|sam(?:accountname)?)\b"
    r"(\s*[:=]\s*)(?=\S)" + _QUOTED_OR_WORD)
_TOKENS = re.compile(
    r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"
    r"|\bgh[pousr]_[A-Za-z0-9]{20,}\b"
    r"|\bgithub_pat_[A-Za-z0-9_]{20,}\b"
    r"|\bsk-[A-Za-z0-9_-]{16,}"
    r"|\bxox[abeprs]-[A-Za-z0-9-]{10,}"
    r"|\bAIza[0-9A-Za-z_-]{30,}"
    r"|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}"
    r"|\b[0-9a-fA-F]{32,}\b"
    r"|(?<![A-Za-z0-9+/=_-])(?=[A-Za-z0-9+/_-]*\d)(?=[A-Za-z0-9+/_-]*[A-Za-z])"
    r"[A-Za-z0-9+/_-]{24,}={0,2}(?![A-Za-z0-9+/=_-])")
_URL = re.compile(r"\b[A-Za-z][A-Za-z0-9+.-]{1,20}://[^\s<>\"'`]+")
_EMAIL = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}")
_UNC = re.compile(r"\\\\[A-Za-z0-9._$-]+(?:\\[^\s\\]+)*")
_DOMAIN_USER = re.compile(r"(?<![A-Za-z0-9._-])[A-Za-z0-9][A-Za-z0-9._-]{0,63}\\[A-Za-z0-9._$-]+")
_MAC = re.compile(r"\b[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}\b")
_IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?(?![\d.]*\d)")
_IPV6 = re.compile(r"(?<![0-9A-Za-z:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:/\d{1,3})?"
                   r"(?![0-9A-Za-z:])")
_FQDN = re.compile(r"(?<![A-Za-z0-9_.-])(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)+"
                   r"[A-Za-z][A-Za-z0-9-]{1,23}(?![A-Za-z0-9_-])")
_PHONE = re.compile(r"(?<![\w.])\+?\(?\d[\d\s().-]{7,}\d(?!\w)")
_HANDLE = re.compile(r"(?<![\w.])@[A-Za-z0-9_][A-Za-z0-9_.-]{1,38}")


def _is_ipv6(s: str) -> bool:
    try:
        ipaddress.ip_network(s, strict=False)
        return ":" in s
    except ValueError:
        return False


def scrub_text(text: str, ph: Placeholders, known: dict[str, str]) -> str:
    """Best-effort removal of client detail from free text. ``known`` maps
    values the engagement is known to contain to their placeholders."""
    if not isinstance(text, str):
        return ""
    # Control characters out; the scenario is plain prose.
    text = "".join(ch if ch.isprintable() or ch in "\n\t" else " " for ch in text)[:20000]
    text = _PEM.sub("[REDACTED-KEY]", text)
    text = _SECRET_WORD.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", text)
    text = _SECRET_KV.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", text)
    text = _USER_KV.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED-USER]", text)
    text = _URL.sub(lambda m: ph.target(m.group(0).rstrip(".,;:)]}")), text)
    text = _EMAIL.sub("[REDACTED-EMAIL]", text)
    text = _UNC.sub("[REDACTED-PATH]", text)
    text = _DOMAIN_USER.sub("[REDACTED-USER]", text)
    text = _MAC.sub("[REDACTED-MAC]", text)
    text = _IPV4.sub(lambda m: ph.target(m.group(0)), text)
    text = _IPV6.sub(lambda m: ph.target(m.group(0)) if _is_ipv6(m.group(0)) else m.group(0), text)
    text = _TOKENS.sub("[REDACTED-TOKEN]", text)
    text = _FQDN.sub(lambda m: ph.target(m.group(0)), text)
    text = _HANDLE.sub("[REDACTED-USER]", text)
    text = _PHONE.sub("[REDACTED-PHONE]", text)
    # Values we know belong to the client or the team, longest first, any case.
    for value in sorted(known, key=len, reverse=True):
        text = re.sub(re.escape(value), lambda _m, v=value: known[v], text, flags=re.I)
    return text.strip()


def _known_values(engagement: dict, log_entries: list, findings: list, identities: dict,
                  ph: Placeholders) -> dict[str, str]:
    """Every client- or team-supplied string we can name, mapped to the
    placeholder that replaces it in free text."""
    known: dict[str, str] = {}

    def add(value, placeholder: str) -> None:
        if isinstance(value, str):
            v = value.strip()
            if len(v) >= 3:
                known.setdefault(v, placeholder)

    add(engagement.get("client"), "ORG")
    add(engagement.get("name"), "ENGAGEMENT")
    add(engagement.get("authorization_ref"), "AUTH-REF")
    for name in identities.get("org_names") or []:
        add(name, "ASSESSOR")
    def add_operator(name) -> None:
        if isinstance(name, str) and len(name.strip()) >= 3:
            add(name, ph.other("OPERATOR", name))

    for name in identities.get("usernames") or []:
        add_operator(name)
    for mail in identities.get("emails") or []:
        add(mail, "[REDACTED-EMAIL]")

    def add_target(raw) -> None:
        if not isinstance(raw, str):
            return
        add(raw, ph.target(raw))
        t = scope.parse(raw)
        if t.host:                       # the bare name inside a URL or wildcard
            add(t.host, ph.target(("*." if t.kind == "wildcard" else "") + t.host))

    for key in ("in_scope_targets", "out_of_scope"):
        for raw in engagement.get(key) or []:
            add_target(raw)
    for doc in (engagement.get("logs") or {}).values():
        if isinstance(doc, dict):
            for raw in doc.get("targets") or []:
                add_target(raw)
            add_operator(doc.get("operator"))
            for ref in doc.get("evidence") or []:
                add(ref, "[REDACTED-EVIDENCE]")
    for e in log_entries:
        add_target(e.get("target"))
        add_operator(e.get("operator"))
        add(e.get("evidence_ref"), "[REDACTED-EVIDENCE]")
        add(e.get("evidence_sha256"), "[REDACTED-TOKEN]")
    for f in findings:
        for raw in f.get("affected_assets") or []:
            add_target(raw)
    return known


# ── YAML (a small, strict emitter — no dependency) ───────────────

def _quote(s: str) -> str:
    """A YAML double-quoted scalar. JSON string syntax is valid there; the few
    characters YAML treats specially beyond JSON are escaped as well."""
    out = []
    for ch in json.dumps(s, ensure_ascii=False):
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            continue
        if 0x7F <= cp <= 0x9F or cp in (0x2028, 0x2029, 0xFEFF, 0xFFFE, 0xFFFF):
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    return "".join(out)


def _inline(v) -> str:
    if v is True:
        return "true"
    if v is False:
        return "false"
    if v is None:
        return "null"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return _quote(v)
    if isinstance(v, list) and not v:
        return "[]"
    if isinstance(v, dict) and not v:
        return "{}"
    raise TypeError(f"cannot emit {type(v).__name__}")


def _emit(value, indent: int = 0) -> list[str]:
    pad = "  " * indent
    lines: list[str] = []
    if isinstance(value, dict):
        for k, v in value.items():
            if not _KEY_RE.match(k):
                raise TypeError("scenario keys are fixed identifiers")
            if isinstance(v, (dict, list)) and v:
                lines.append(f"{pad}{k}:")
                lines += _emit(v, indent + 1)
            else:
                lines.append(f"{pad}{k}: {_inline(v)}")
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, dict) and item:
                sub = _emit(item, indent + 1)
                sub[0] = f"{pad}- {sub[0].lstrip()}"
                lines += sub
            else:
                lines.append(f"{pad}- {_inline(item)}")
    else:
        raise TypeError("top level must be a mapping or list")
    return lines


def to_yaml(doc: dict, header: list[str]) -> str:
    return "\n".join([*(f"# {line}" for line in header), *_emit(doc)]) + "\n"


# ── Building the scenario ────────────────────────────────────────

def _enum_value(value, enum_cls) -> str | None:
    try:
        return enum_cls(value).value
    except ValueError:
        return None


def _label(token: str | None) -> str:
    return (token or "").replace("_", " ").replace("-", " ").title()


def _clock(minutes: int) -> str:
    return f"T+{minutes // 60:02d}:{minutes % 60:02d}"


def build(engagement: dict, log_entries: list, findings: list, plays_by_id: dict,
          *, include_notes: bool = False, identities: dict | None = None) -> dict:
    """Build the export for one engagement.

    ``findings`` must already be the scope-guarded set. ``identities`` carries
    names the free-text scrubber should know about (``org_names``,
    ``usernames``, ``emails``); it is only read when ``include_notes`` is set.
    Returns the file's text and a summary for the preview."""
    plan = [s for s in engagement.get("plan") or [] if isinstance(s, dict)]
    if not plan:
        raise ScenarioError("Save a plan with at least one step before exporting a scenario")
    if len(plan) > GAUNTLET_MAX_INJECTS:
        raise ScenarioError(f"Plan too long for one scenario (max {GAUNTLET_MAX_INJECTS} steps)", 413)

    ph = Placeholders()
    # Placeholders are numbered in a fixed order: the rules of engagement first.
    scope_in = [ph.target(t) for t in engagement.get("in_scope_targets") or [] if isinstance(t, str)]
    scope_out = [ph.target(t) for t in engagement.get("out_of_scope") or [] if isinstance(t, str)]
    standing = engagement_log.for_plan(log_entries, plan)
    docs = engagement.get("logs") or {}
    known = _known_values(engagement, log_entries, findings, identities or {}, ph) \
        if include_notes else {}

    # CWE ids by technique, from findings that passed the scope guard.
    cwe_by_tid: dict[str, list[str]] = {}
    for f in findings:
        cwe = f.get("cwe")
        if not (isinstance(cwe, str) and _CWE_RE.match(cwe)):
            continue
        for tid in f.get("technique_ids") or []:
            if isinstance(tid, str) and _TECH_RE.match(tid):
                bucket = cwe_by_tid.setdefault(attack_index.current_id(tid), [])
                if cwe not in bucket:
                    bucket.append(cwe)

    tactic_names = attack_index.tactic_names()
    objectives: dict[str, dict] = {}
    injects: list[dict] = []
    counts = {"succeeded": 0, "attempted": 0, "stopped": 0, "planned": 0}
    techniques: set[str] = set()
    minutes = notes_bytes = 0
    for i, slot in enumerate(plan, 1):
        raw_tid = slot.get("tid")
        play = plays_by_id.get(raw_tid) if isinstance(raw_tid, str) else None
        # A technique id is used only if it is well-formed AND known to the
        # playbook or the ATT&CK index; a plan can hold any short string.
        tid = None
        if isinstance(raw_tid, str) and _TECH_RE.match(raw_tid):
            current = attack_index.current_id(raw_tid)
            if play is not None or attack_index.technique(current) is not None:
                tid = current
        attack_name = attack_index.technique_name(tid) if tid else None
        tactic = None
        if play is not None:
            tactic = play.tactic.value
        elif tid:
            tactic = next(iter(attack_index.technique_tactics(tid)), None)
        tactic_label = tactic_names.get(tactic) or _label(tactic) or "Unmapped"

        entry = standing.get(slot.get("uid"))
        doc = docs.get(slot.get("uid")) if isinstance(docs.get(slot.get("uid")), dict) else {}
        result = entry["outcome"] if entry and entry.get("outcome") in counts \
            else _RESULT.get(doc.get("outcome"), "planned")
        if result not in counts:
            result = "planned"
        counts[result] += 1

        raw_target = entry.get("target") if entry else None
        if not raw_target:
            raw_target = next((t for t in doc.get("targets") or [] if isinstance(t, str)), None)
        target = ph.target(raw_target) if isinstance(raw_target, str) and raw_target.strip() else ""

        obj = objectives.setdefault(tactic_label, {
            "code": f"OBJ-{len(objectives) + 1}",
            "title": f"Detect and respond to {tactic_label} activity"[:240],
            "description": "",
            "success_criteria": "The activity is identified, escalated and contained "
                                "before the next step succeeds.",
            "eeg": [],
            "meta": {"capability": "detect"},
        })

        title = (play.name if play is not None else attack_name) or f"Plan step {i}"
        sentences = []
        if play is not None and play.summary:
            sentences.append(play.summary.strip())
        elif attack_name:
            sentences.append(f"The red team used {attack_name} ({tid}).")
        sentences.append(_OUTCOME_SENTENCE[result] + (f" against {target}." if target else "."))
        cwes = cwe_by_tid.get(tid, []) if tid else []
        if cwes:
            sentences.append("Related weakness classes found in the engagement: "
                             + ", ".join(cwes) + ".")
        if include_notes:
            notes = [n for n in ((entry or {}).get("notes"), doc.get("notes"))
                     if isinstance(n, str) and n.strip()]
            scrubbed = [s for s in (scrub_text(n, ph, known) for n in notes) if s]
            notes_bytes += sum(len(s) for s in scrubbed)
            if notes_bytes > GAUNTLET_MAX_YAML_BYTES:
                raise ScenarioError(
                    "The notes alone are larger than a Gauntlet scenario may be "
                    f"({GAUNTLET_MAX_YAML_BYTES} bytes). Export without notes.", 413)
            if scrubbed:
                sentences.append("Operator notes (pattern-scrubbed): " + " / ".join(scrubbed))
        expected = []
        if play is not None and play.detection:
            expected.append("Detect: " + play.detection.strip())
        expected += ["Identify the activity and escalate it",
                     "Decide how to contain it and what evidence to preserve"]

        inject = {
            "code": f"INJ-{i:03d}",
            "act": tactic_label[:120],
            "is_start": i == 1,
            "title": title[:240],
            "channel": "briefing",
            "clock": _clock(minutes),
            "narrative": " ".join(sentences),
            "visible_to": ["blue_cell", "white_cell"],
            "expected_actions": expected,
            "attack": [tid] if tid else [],
            "target_asset": target[:120],
            "objective": obj["code"],
            "branches": ([{"when": "proctor_choice", "label": "Advance to the next step",
                           "goto": f"INJ-{i + 1:03d}"}] if i < len(plan) else []),
            "meta": {"generator": GENERATOR, "schema": SCHEMA, "step": i,
                     "outcome": result, "cwe": list(cwes)},
        }
        injects.append(inject)
        if tid:
            techniques.add(tid)
        minutes += play.est_minutes if play is not None else 30

    objective = _enum_value(engagement.get("objective"), Objective)
    box = _enum_value(engagement.get("box_type"), BoxType)
    restrictions = [r for r in (_enum_value(x, Restriction)
                                for x in engagement.get("restrictions") or []) if r]
    name = "Engagement replay" + (f": {_label(objective)}" if objective else "")
    narrative = (
        f"Tabletop replay of an authorised penetration test against ORG. The red team planned "
        f"{len(plan)} step(s) across {len(objectives)} ATT&CK tactic(s): {counts['succeeded']} "
        f"succeeded, {counts['attempted']} attempted, {counts['stopped']} stopped and "
        f"{counts['planned']} not carried out. Each inject presents one step in the order it was "
        "planned. Client details were removed when this scenario was exported from Siege Tower; "
        "systems appear as neutral placeholders.")
    scope_text = "Discussion-based tabletop. No live systems are touched."
    if scope_in:
        scope_text += " In scope in the original engagement: " + ", ".join(dict.fromkeys(scope_in)) + "."
    if scope_out:
        scope_text += " Out of scope: " + ", ".join(dict.fromkeys(scope_out)) + "."
    roe = "Facilitated exercise only."
    if box:
        roe += f" Original engagement: {_label(box)}-box test."
    if restrictions:
        roe += " Restrictions that applied: " + ", ".join(_label(r) for r in restrictions) + "."

    doc = {"scenario": {
        "name": name[:200],
        "threat_actor": "Emulated adversary (red-team plan)",
        "narrative": narrative,
        "scope": scope_text,
        "rules_of_engagement": roe,
        "exercise_type": "tabletop",
        "cells": [
            {"key": "white_cell", "name": "White Cell / Control", "kind": "control"},
            {"key": "blue_cell", "name": "Blue Cell", "kind": "participant"},
        ],
        "variables": {},
        "objectives": list(objectives.values()),
        "injects": injects,
    }}
    header = [
        "Gauntlet scenario exported by Siege Tower.",
        f"schema: {SCHEMA}  generator: {GENERATOR}  format: {FORMAT}",
        f"ATT&CK Enterprise v{attack_index.attack_version()}",
        "Scrubbed: client and operator details are left out or replaced by placeholders.",
        ("Operator notes are included after pattern scrubbing; review them before sharing."
         if include_notes else "Free-text notes are not included."),
        "Import in Gauntlet: Scenarios > Import YAML (POST /api/scenarios/import).",
    ]
    content = to_yaml(doc, header)
    raw = content.encode("utf-8")
    if len(raw) > GAUNTLET_MAX_YAML_BYTES:
        raise ScenarioError(
            f"The scenario is {len(raw)} bytes; Gauntlet accepts at most "
            f"{GAUNTLET_MAX_YAML_BYTES}. Export a shorter plan"
            + (" or leave the notes out." if include_notes else "."), 413)
    return {
        "filename": FILENAME,
        "content": content,
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "format": FORMAT, "schema": SCHEMA, "generator": GENERATOR,
        "scrubbed": True,
        "free_text_included": bool(include_notes),
        "warning": NOTES_WARNING if include_notes else None,
        "summary": {
            "injects": len(injects), "objectives": len(objectives),
            "techniques": len(techniques), "outcomes": counts,
            "placeholders": ph.counts(),
        },
        "left_out": LEFT_OUT,
    }
