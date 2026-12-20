"""
MITRE ATT&CK Navigator layer export.

Turns an engagement's plan (and its documented outcomes) plus its findings into
a Navigator layer JSON that a blue/purple team can open at
https://mitre-attack.github.io/attack-navigator/ — techniques coloured by what
actually happened (worked / attempted / failed / planned). Pure data mapping.

The layer follows the MooseArsenal hand-off contract ``moosearsenal-layer/1``:
the layer names its generator and schema in ``metadata``, and every technique
carries a ``result`` metadata entry (succeeded / attempted / stopped / planned /
finding) that the other products read first when they import the layer.
"""
from __future__ import annotations

from siege_tower import attack_index

GENERATOR = "Siege Tower"
SCHEMA = "moosearsenal-layer/1"

_OUTCOME = {
    "succeeded": ("#3E7A5A", 100, "Worked"),
    "fell_back": ("#3E7A5A", 90, "Worked (fell back)"),
    "attempted": ("#B08814", 60, "Attempted"),
    "failed": ("#9C2B1B", 30, "Failed"),
    "blocked": ("#9C2B1B", 30, "Blocked"),
    "skipped": ("#828A7B", 10, "Skipped"),
    "planned": ("#3E6B72", 40, "Planned"),
    "not_started": ("#3E6B72", 40, "Planned"),
}

# Siege Tower outcome -> contract result.
_RESULT = {
    "succeeded": "succeeded", "fell_back": "succeeded",
    "attempted": "attempted",
    "failed": "stopped", "blocked": "stopped",
    "planned": "planned", "skipped": "planned", "not_started": "planned",
}
# When one technique appears in several plan slots the layer has one cell for
# it, so the cell reports the strongest thing that happened.
_RESULT_RANK = {"planned": 0, "finding": 0, "stopped": 1, "attempted": 2, "succeeded": 3}


def _tactic(tid: str, play) -> str | None:
    """The Navigator tactic for a technique. The play's own tactic is used when
    the index agrees the technique belongs to it; otherwise the layer follows
    the index (so a retired tactic such as defense-evasion never reaches
    Navigator), and falls back to the play when the index does not know."""
    known = attack_index.technique_tactics(tid)
    if play is not None:
        own = play.tactic.value
        if not known or own in known:
            return own
    return known[0] if known else None


def _technique_meta(tid: str) -> list[dict]:
    name = attack_index.technique_name(tid)
    return [{"name": "technique", "value": name}] if name else []


# Engagement-log outcomes are already contract results; this is how they look.
_LOG_STYLE = {
    "succeeded": _OUTCOME["succeeded"], "attempted": _OUTCOME["attempted"],
    "stopped": ("#9C2B1B", 30, "Stopped"),
}


def build_layer(engagement: dict, plays_by_id: dict, findings: list | None = None,
                log_entries: list | None = None) -> dict:
    """``log_entries`` is the engagement's append-only log (``db.list_log``).
    Where a step has a standing log entry, the technique's ``result`` is that
    entry's outcome; steps without one fall back to the step documentation."""
    from . import engagement_log
    plan = engagement.get("plan", []) or []
    logs = engagement.get("logs", {}) or {}
    logged = engagement_log.for_plan(log_entries or [], plan)
    name = (engagement.get("name") or "Siege Tower engagement")[:255]

    techniques: dict[str, dict] = {}
    results: dict[str, str] = {}

    for slot in plan:
        tid = slot.get("tid")
        if not tid:
            continue
        play = plays_by_id.get(tid)
        log = logs.get(slot.get("uid"), {}) or {}
        entry = logged.get(slot.get("uid"))
        if entry and entry.get("outcome") in _LOG_STYLE:
            oc = result = entry["outcome"]
            style = _LOG_STYLE[result]
            operator = entry.get("operator")
        else:
            entry = None
            oc = log.get("outcome") or "planned"
            result = _RESULT.get(oc, "planned")
            style = _OUTCOME.get(oc, _OUTCOME["planned"])
            operator = log.get("operator")
        prior = results.get(tid)
        if prior is not None and _RESULT_RANK[prior] >= _RESULT_RANK[result]:
            continue  # an earlier slot for this technique already says more
        results[tid] = result
        color, score, _label = style
        title = play.name if play else (attack_index.technique_name(tid) or tid)
        comment = title + f" — {oc.replace('_', ' ')}"
        meta = [{"name": "outcome", "value": oc}, {"name": "result", "value": result}]
        if entry:
            meta.append({"name": "source", "value": "engagement-log"})
        if operator:
            meta.append({"name": "operator", "value": operator})
        meta += _technique_meta(tid)
        entry = {
            "techniqueID": tid, "score": score, "color": color,
            "comment": comment, "enabled": True, "metadata": meta,
            "showSubtechniques": "." in tid,
        }
        tactic = _tactic(tid, play)
        if tactic:
            entry["tactic"] = tactic
        techniques[tid] = entry

    # Techniques cited by findings that aren't already in the plan.
    for f in (findings or []):
        for tid in (f.get("technique_ids") or []):
            if tid in techniques:
                techniques[tid].setdefault("metadata", []).append(
                    {"name": "finding", "value": f.get("title") or ""})
                continue
            play = plays_by_id.get(tid)
            entry = {
                "techniqueID": tid, "score": 70, "color": "#B0472C",
                "comment": "Finding: " + (f.get("title") or ""), "enabled": True,
                "metadata": [{"name": "finding", "value": f.get("title") or ""},
                             {"name": "result", "value": "finding"},
                             *_technique_meta(tid)],
                "showSubtechniques": "." in tid,
            }
            tactic = _tactic(tid, play)
            if tactic:
                entry["tactic"] = tactic
            techniques[tid] = entry

    return {
        "name": name,
        "versions": {"attack": attack_index.attack_major_version(),
                     "navigator": "4.9.1", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Exported from Siege Tower — planning and documentation only.",
        "metadata": [
            {"name": "generator", "value": GENERATOR},
            {"name": "schema", "value": SCHEMA},
            {"name": "attack_version", "value": attack_index.attack_version()},
        ],
        "techniques": list(techniques.values()),
        "gradient": {"colors": ["#EFE1D6", "#B0472C"], "minValue": 0, "maxValue": 100},
        "legendItems": [
            {"label": "Worked", "color": "#3E7A5A"},
            {"label": "Attempted", "color": "#B08814"},
            {"label": "Failed / blocked", "color": "#9C2B1B"},
            {"label": "Planned", "color": "#3E6B72"},
            {"label": "Finding", "color": "#B0472C"},
        ],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#2C3540",
        "selectTechniquesAcrossTactics": True,
        "sorting": 0,
        "hideDisabled": False,
    }
