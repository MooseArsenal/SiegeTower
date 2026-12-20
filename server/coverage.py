"""
Detection coverage import — the reverse of ``server/navigator.py``.

A blue team (or a detection coverage layer produced by another tool) describes
which ATT&CK techniques it would see as a MITRE ATT&CK Navigator layer. This
module reads such a layer and reduces it to one status per technique:

  * ``detected`` — the defenders are likely to see it
  * ``partial``  — some coverage, with gaps
  * ``missed``   — a blind spot

so a plan can show, step by step, what is likely to be caught and deliberately
test the gaps.

Three interpretations, tried in this order and reported back to the user:

  1. ``result`` — the suite hand-off contract ``moosearsenal-layer/1``: every
     technique carries a ``result`` metadata entry (detected / partial / missed).
  2. ``score``  — no result metadata, but techniques carry a numeric ``score``.
     The score is placed on the layer's gradient (or 0–1 / 0–100 when the layer
     names none): nothing = blind spot, the top third = detected, anything in
     between = partial.
  3. ``listed`` — neither: a technique that is listed and enabled counts as
     detected, one listed with ``enabled: false`` as a blind spot.

Pure parsing. The file is untrusted: every value is type-checked and capped,
unknown structure is refused, and nothing named in the file (links, URLs, file
paths) is ever opened or fetched.
"""
from __future__ import annotations

import math
import re

from siege_tower import attack_index

from . import env

MAX_LAYER_BYTES = int(env.get("SIEGETOWER_MAX_LAYER_BYTES", str(2 * 1024 * 1024)))
MAX_TECHNIQUES = 5000

STATUSES = ("detected", "partial", "missed")
LABELS = {"detected": "likely detected", "partial": "partly detected",
          "missed": "blind spot", "none": "no data"}
CONTRACT_SCHEMA = "moosearsenal-layer/1"

_TECH_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_ENTERPRISE_DOMAINS = {"enterprise-attack", "mitre-enterprise"}
# Results the contract uses for an attack plan (what Siege Tower itself exports).
_ATTACK_RESULTS = {"succeeded", "attempted", "stopped", "planned", "finding"}

_NOTES = {
    "result": "Read from each technique's \"result\" metadata (detected / partial / "
              "missed), the suite hand-off contract.",
    "score": "No \"result\" metadata in this layer, so each technique's score was "
             "used: a score at the bottom of the scale is a blind spot, the top third "
             "is likely detected, anything in between is partly detected.",
    "listed": "No \"result\" metadata and no scores in this layer, so a technique "
              "that is listed and enabled counts as likely detected and one listed "
              "as disabled counts as a blind spot. Techniques not in the layer have "
              "no data.",
}


class LayerError(ValueError):
    """The uploaded file is not a usable detection coverage layer."""

    def __init__(self, detail: str, status: int = 400) -> None:
        super().__init__(detail)
        self.detail = detail
        self.status = status


def _text(v, n: int = 255) -> str | None:
    """A short display string: printable characters only, clipped."""
    if not isinstance(v, str):
        return None
    v = "".join(ch for ch in v if ch.isprintable()).strip()
    return v[:n] or None


def _num(v) -> float | None:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    f = float(v)
    return f if math.isfinite(f) else None


def _metadata(entry: dict) -> dict[str, str]:
    """Navigator metadata is a list of {name, value}; keep the string pairs."""
    out: dict[str, str] = {}
    meta = entry.get("metadata")
    if not isinstance(meta, list):
        return out
    for m in meta[:50]:
        if isinstance(m, dict) and isinstance(m.get("name"), str) \
                and isinstance(m.get("value"), str):
            out.setdefault(m["name"].strip().lower()[:64], m["value"].strip().lower()[:64])
    return out


def _combine(a: str | None, b: str) -> str:
    """Two statements about one technique (it sits under two tactics, or a
    retired id maps onto a current one): agreement stands, disagreement is
    partial coverage."""
    if a is None or a == b:
        return b
    return "partial"


def _scale(layer: dict, scores: list[float]) -> tuple[float, float]:
    grad = layer.get("gradient")
    if isinstance(grad, dict):
        lo, hi = _num(grad.get("minValue")), _num(grad.get("maxValue"))
        if lo is not None and hi is not None and hi > lo:
            return lo, hi
    top = max(scores) if scores else 0.0
    if top <= 1:
        return 0.0, 1.0
    return 0.0, max(100.0, top)


def _from_score(score: float, lo: float, hi: float) -> str:
    frac = (score - lo) / (hi - lo)
    if frac <= 0:
        return "missed"
    return "detected" if frac >= 2 / 3 else "partial"


def parse_layer(data) -> dict:
    """Validate a Navigator layer and reduce it to ``{technique_id: status}``.

    Raises LayerError (a 4xx) on anything that is not a recognisable Enterprise
    ATT&CK layer."""
    if not isinstance(data, dict):
        raise LayerError("Expected a JSON object (an ATT&CK Navigator layer)")
    entries = data.get("techniques")
    if not isinstance(entries, list):
        raise LayerError("Not an ATT&CK Navigator layer: no \"techniques\" list")
    if not entries:
        raise LayerError("The layer lists no techniques")
    if len(entries) > MAX_TECHNIQUES:
        raise LayerError(f"Too many techniques in one layer (max {MAX_TECHNIQUES})", 413)
    domain = data.get("domain")
    if domain is not None and domain not in _ENTERPRISE_DOMAINS:
        raise LayerError("Only Enterprise ATT&CK layers are supported "
                         "(\"domain\": \"enterprise-attack\")")

    rows: list[tuple[str, dict, dict[str, str]]] = []
    for e in entries:
        if not isinstance(e, dict):
            raise LayerError("The layer contains a malformed technique entry")
        tid = e.get("techniqueID")
        if not isinstance(tid, str) or not _TECH_RE.match(tid.strip().upper()):
            raise LayerError("The layer contains a technique without a valid ATT&CK id "
                             "(expected Tnnnn or Tnnnn.nnn)")
        rows.append((tid.strip().upper(), e, _metadata(e)))

    results = [m["result"] for _, _, m in rows if "result" in m]
    scores = [s for _, e, _ in rows if (s := _num(e.get("score"))) is not None]
    if any(r in STATUSES for r in results):
        mode = "result"
    elif results and all(r in _ATTACK_RESULTS for r in results):
        raise LayerError("This layer records attack results (succeeded / attempted / "
                         "stopped), not detection coverage. Import a layer whose "
                         "techniques carry a detected / partial / missed result.")
    elif results:
        raise LayerError("The layer's \"result\" values are not recognised, so no "
                         "technique carries a usable detection result (expected "
                         "detected / partial / missed)")
    elif scores:
        mode = "score"
    else:
        mode = "listed"
    lo, hi = _scale(data, scores)

    techniques: dict[str, str] = {}
    remapped: dict[str, str] = {}
    skipped = unknown = 0
    for tid, e, meta in rows:
        if mode == "result":
            status = meta.get("result") if meta.get("result") in STATUSES else None
        elif mode == "score":
            score = _num(e.get("score"))
            status = _from_score(score, lo, hi) if score is not None else None
        else:
            status = "missed" if e.get("enabled") is False else "detected"
        if status is None:
            skipped += 1
            continue
        current = attack_index.current_id(tid)
        if current != tid:
            remapped[tid] = current
        if attack_index.technique(current) is None:
            unknown += 1
        techniques[current] = _combine(techniques.get(current), status)

    if not techniques:
        raise LayerError("No technique in the layer carries a usable detection result")

    top_meta = {}
    if isinstance(data.get("metadata"), list):
        for m in data["metadata"][:50]:
            if isinstance(m, dict) and isinstance(m.get("name"), str):
                top_meta.setdefault(m["name"].strip().lower()[:64], _text(m.get("value"), 100))
    counts = {s: 0 for s in STATUSES}
    for status in techniques.values():
        counts[status] += 1
    return {
        "layer_name": _text(data.get("name")),
        "generator": top_meta.get("generator"),
        "schema": top_meta.get("schema"),
        "contract": top_meta.get("schema") == CONTRACT_SCHEMA,
        "interpretation": mode,
        "interpretation_note": _NOTES[mode],
        "attack_version": attack_index.attack_version(),
        "techniques": dict(sorted(techniques.items())),
        "counts": counts,
        "stats": {"entries": len(rows), "techniques": len(techniques),
                  "skipped_no_result": skipped, "unknown_to_index": unknown,
                  "retired_ids_mapped": len(remapped)},
        "remapped": dict(sorted(remapped.items())),
    }


# ── Reading a stored coverage record against a plan ──────────────

def status_for(tid: str | None, techniques: dict[str, str]) -> tuple[str, str | None]:
    """``(status, via)`` for one technique. A sub-technique with no entry of its
    own inherits its parent's; a parent with none is summarised from whichever
    of its sub-techniques the layer covers."""
    if not isinstance(tid, str) or not techniques:
        return "none", None
    tid = attack_index.current_id(tid)
    if tid in techniques:
        return techniques[tid], None
    if "." in tid:
        parent = tid.split(".")[0]
        if parent in techniques:
            return techniques[parent], "parent"
        return "none", None
    status = None
    for other, st in techniques.items():
        if other.startswith(tid + "."):
            status = _combine(status, st)
    return (status, "sub-techniques") if status else ("none", None)


def plan_view(plan: list, techniques: dict[str, str]) -> tuple[list[dict], dict[str, int]]:
    steps = []
    counts = {"detected": 0, "partial": 0, "missed": 0, "none": 0}
    for slot in plan or []:
        if not isinstance(slot, dict):
            continue
        status, via = status_for(slot.get("tid"), techniques)
        counts[status] += 1
        steps.append({"uid": slot.get("uid"), "tid": slot.get("tid"),
                      "status": status, "label": LABELS[status], "via": via})
    return steps, counts


def blind_spots(techniques: dict[str, str], plan: list, plays_by_id: dict) -> list[dict]:
    """Every technique the layer marks as missed, with what a planner needs to
    test it on purpose: its name and tactics, whether the playbook has a play
    for it, and whether the plan already exercises it."""
    in_plan = {attack_index.current_id(s.get("tid")) for s in plan or []
               if isinstance(s, dict) and isinstance(s.get("tid"), str)}
    out = []
    for tid, status in techniques.items():
        if status != "missed":
            continue
        out.append({
            "technique_id": tid,
            "name": attack_index.technique_name(tid),
            "tactics": attack_index.technique_tactics(tid),
            "in_playbook": tid in plays_by_id,
            "in_plan": tid in in_plan,
        })
    out.sort(key=lambda b: (not b["in_playbook"], b["in_plan"], b["technique_id"]))
    return out


def view(record: dict | None, plan: list, plays_by_id: dict) -> dict:
    """What the UI and the report show: the stored summary plus the plan's own
    step-by-step picture."""
    techniques = (record or {}).get("techniques") or {}
    steps, counts = plan_view(plan, techniques)
    out = {"imported": bool(record), "plan": steps, "plan_counts": counts,
           "labels": LABELS,
           "blind_spots": blind_spots(techniques, plan, plays_by_id)}
    if record:
        out.update({k: record.get(k) for k in (
            "layer_name", "generator", "schema", "contract", "interpretation",
            "interpretation_note", "attack_version", "counts", "stats", "remapped",
            "imported_at", "imported_by")})
        out["techniques"] = techniques
    return out
