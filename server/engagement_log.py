"""
The engagement log — what actually happened, step by step.

Each entry records one thing done against one plan step: when (set by the
server), by whom (the signed-in user, never a name from the request), against
what target, how it went, the operator's notes and a reference to the evidence
(a file name or ticket, optionally with its SHA-256 — never the file itself).

The log is append-only. A mistake is corrected by a new entry that supersedes
the earlier one; the earlier entry stays, marked as superseded. Nothing is
edited or deleted in place: the data layer only inserts, and a database trigger
refuses any UPDATE of the table.

Outcomes use the suite hand-off contract's values, so the exported Navigator
layer's ``result`` comes straight from the log:

  * ``succeeded`` — the technique worked
  * ``attempted`` — it was tried; no clear result
  * ``stopped``   — a control, a failure or the rules of engagement stopped it
"""
from __future__ import annotations

OUTCOMES = ("succeeded", "attempted", "stopped")
OUTCOME_LABEL = {"succeeded": "Succeeded", "attempted": "Attempted", "stopped": "Stopped"}
# One engagement's log is bounded so it cannot be used to fill the disk.
MAX_ENTRIES = 10_000


def effective(entries: list[dict]) -> dict[str, dict]:
    """The entry that currently stands for each step: the latest one that has
    not been superseded. ``entries`` is in append order."""
    out: dict[str, dict] = {}
    for e in entries:
        if not e.get("superseded_by"):
            out[e["step_uid"]] = e
    return out


def for_plan(entries: list[dict], plan: list) -> dict[str, dict]:
    """``effective`` restricted to entries that still describe the plan: the
    step exists and is still the technique the entry was written about."""
    tids = {s.get("uid"): s.get("tid") for s in plan or [] if isinstance(s, dict)}
    return {uid: e for uid, e in effective(entries).items()
            if uid in tids and tids[uid] == e.get("technique_id")}
