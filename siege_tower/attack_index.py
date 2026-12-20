"""
Compact MITRE ATT&CK Enterprise index: the one technique list Siege Tower uses.

The index is a small reduction of MITRE's Enterprise STIX bundle:

    {"attack_version": "20.1", "fetched_at": "2026-12-19T00:00:00Z",
     "techniques": {"T1190": {"name": ..., "tactics": [shortname, ...],
                              "deprecated": bool, "revoked": bool,
                              "revoked_by": "T…" | None}, ...},
     "tactics": [{"id": "TA0043", "shortname": "reconnaissance",
                  "name": "Reconnaissance"}, ...]}

Two copies can exist:

  * the **bundled snapshot** (``siege_tower/data/attack_index.json``), shipped in
    the repo and always available;
  * an optional **disk cache** written by ``siege_tower.attack_sync`` after a
    successful download (the server keeps it next to its database).

This module only ever READS those files. It has no network access and imports
nothing outside the standard library, so the planning engine stays offline at
import and plan time. Downloading lives in ``siege_tower.attack_sync`` behind an
explicit function call.

Both files are treated as untrusted input: size-capped, type-checked and
reduced to known fields before use. A cache that fails validation is ignored
and the bundled snapshot is used instead.
"""
from __future__ import annotations

import json
import os
import re
import threading
from pathlib import Path

SNAPSHOT_PATH = Path(__file__).resolve().parent / "data" / "attack_index.json"

# A compact index is ~150 KB; anything far larger is not one.
MAX_INDEX_BYTES = 8 * 1024 * 1024
MAX_TECHNIQUES = 5000
MAX_TACTICS = 64

_TECH_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_TACTIC_ID = re.compile(r"^TA\d{4}$")
_SHORTNAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_VERSION = re.compile(r"^\d{1,3}(?:\.\d{1,3}){0,2}$")
_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

# MITRE split "Defense Evasion" (TA0005) into "Stealth" and "Defense
# Impairment". Stored engagements may still name the old tactic; these are the
# tactics it now stands for.
LEGACY_TACTICS = {"defense-evasion": ("stealth", "defense-impairment")}

_lock = threading.Lock()
_cache_path: Path | None = None
_loaded: dict | None = None


class AttackIndexError(ValueError):
    """The data is not a valid compact ATT&CK index."""


# ── Building the index from a STIX bundle ────────────────────────

def _external_id(obj: dict, pattern: re.Pattern) -> str | None:
    refs = obj.get("external_references")
    if not isinstance(refs, list):
        return None
    for ref in refs:
        if (isinstance(ref, dict) and ref.get("source_name") == "mitre-attack"
                and isinstance(ref.get("external_id"), str)
                and pattern.match(ref["external_id"])):
            return ref["external_id"]
    return None


def bundle_attack_version(bundle: dict) -> str | None:
    for obj in bundle.get("objects", []) or []:
        if isinstance(obj, dict) and obj.get("type") == "x-mitre-collection":
            ver = obj.get("x_mitre_version")
            return ver if isinstance(ver, str) else None
    return None


def build_index(bundle: dict, fetched_at: str | None = None) -> dict:
    """Reduce an Enterprise STIX bundle to the compact index (pure function).

    Raises ``AttackIndexError`` when the bundle is not usable."""
    if not isinstance(bundle, dict) or not isinstance(bundle.get("objects"), list):
        raise AttackIndexError("Not a STIX bundle")
    objects = [o for o in bundle["objects"] if isinstance(o, dict)]

    stix_to_tid: dict[str, str] = {}
    techniques: dict[str, dict] = {}
    for obj in objects:
        if obj.get("type") != "attack-pattern":
            continue
        tid = _external_id(obj, _TECH_ID)
        if not tid or not isinstance(obj.get("id"), str):
            continue
        tactics = []
        for kc in obj.get("kill_chain_phases") or []:
            if (isinstance(kc, dict) and kc.get("kill_chain_name") == "mitre-attack"
                    and isinstance(kc.get("phase_name"), str)
                    and _SHORTNAME.match(kc["phase_name"])):
                tactics.append(kc["phase_name"])
        stix_to_tid[obj["id"]] = tid
        techniques[tid] = {
            "name": str(obj.get("name") or tid)[:200],
            "tactics": tactics[:MAX_TACTICS],
            "deprecated": obj.get("x_mitre_deprecated") is True,
            "revoked": obj.get("revoked") is True,
            "revoked_by": None,
        }

    for obj in objects:
        if obj.get("type") != "relationship" or obj.get("relationship_type") != "revoked-by":
            continue
        src = stix_to_tid.get(obj.get("source_ref"))
        dst = stix_to_tid.get(obj.get("target_ref"))
        if src and dst and techniques[src]["revoked"] and not techniques[src]["revoked_by"]:
            techniques[src]["revoked_by"] = dst

    by_stix: dict[str, dict] = {}
    for obj in objects:
        if obj.get("type") != "x-mitre-tactic" or obj.get("revoked") is True \
                or obj.get("x_mitre_deprecated") is True:
            continue
        ta_id = _external_id(obj, _TACTIC_ID)
        short = obj.get("x_mitre_shortname")
        if ta_id and isinstance(short, str) and _SHORTNAME.match(short) \
                and isinstance(obj.get("id"), str):
            by_stix[obj["id"]] = {"id": ta_id, "shortname": short,
                                  "name": str(obj.get("name") or short)[:100]}
    # Kill-chain order comes from the matrix object; anything it omits follows.
    ordered: list[dict] = []
    for obj in objects:
        if obj.get("type") == "x-mitre-matrix" and isinstance(obj.get("tactic_refs"), list):
            for ref in obj["tactic_refs"]:
                t = by_stix.pop(ref, None) if isinstance(ref, str) else None
                if t:
                    ordered.append(t)
    ordered.extend(sorted(by_stix.values(), key=lambda t: t["id"]))

    index = {
        "attack_version": bundle_attack_version(bundle) or "",
        "fetched_at": fetched_at or "",
        "techniques": dict(sorted(techniques.items())),
        "tactics": ordered,
    }
    return validate_index(index)


# ── Validation (cache and snapshot are untrusted files) ──────────

def validate_index(data) -> dict:
    """Return a cleaned copy holding only known, type-checked fields.

    Raises ``AttackIndexError`` on anything that is not a plausible index."""
    if not isinstance(data, dict):
        raise AttackIndexError("Index is not an object")
    version = data.get("attack_version")
    if not isinstance(version, str) or not _VERSION.match(version):
        raise AttackIndexError("Index has no valid attack_version")
    fetched = data.get("fetched_at")
    if not isinstance(fetched, str) or not (fetched == "" or _TIMESTAMP.match(fetched)):
        raise AttackIndexError("Index has an invalid fetched_at")

    raw_tactics = data.get("tactics")
    if not isinstance(raw_tactics, list) or not 0 < len(raw_tactics) <= MAX_TACTICS:
        raise AttackIndexError("Index has no valid tactics list")
    tactics = []
    for t in raw_tactics:
        if not (isinstance(t, dict) and isinstance(t.get("id"), str)
                and _TACTIC_ID.match(t["id"])
                and isinstance(t.get("shortname"), str) and _SHORTNAME.match(t["shortname"])
                and isinstance(t.get("name"), str) and t["name"]):
            raise AttackIndexError("Index has a malformed tactic")
        tactics.append({"id": t["id"], "shortname": t["shortname"], "name": t["name"][:100]})

    raw_techs = data.get("techniques")
    if not isinstance(raw_techs, dict) or not 0 < len(raw_techs) <= MAX_TECHNIQUES:
        raise AttackIndexError("Index has no valid techniques map")
    techniques = {}
    for tid, t in raw_techs.items():
        if not (isinstance(tid, str) and _TECH_ID.match(tid) and isinstance(t, dict)
                and isinstance(t.get("name"), str) and t["name"]
                and isinstance(t.get("tactics"), list)
                and all(isinstance(s, str) and _SHORTNAME.match(s) for s in t["tactics"])
                and isinstance(t.get("deprecated"), bool)
                and isinstance(t.get("revoked"), bool)):
            raise AttackIndexError("Index has a malformed technique")
        revoked_by = t.get("revoked_by")
        if revoked_by is not None and not (isinstance(revoked_by, str)
                                           and _TECH_ID.match(revoked_by)):
            raise AttackIndexError("Index has a malformed revoked_by")
        techniques[tid] = {
            "name": t["name"][:200], "tactics": list(t["tactics"][:MAX_TACTICS]),
            "deprecated": t["deprecated"], "revoked": t["revoked"],
            "revoked_by": revoked_by,
        }
    return {"attack_version": version, "fetched_at": fetched,
            "techniques": techniques, "tactics": tactics}


def read_index_file(path) -> dict:
    """Read and validate one index file. Raises ``AttackIndexError``/``OSError``."""
    p = Path(path)
    if p.stat().st_size > MAX_INDEX_BYTES:
        raise AttackIndexError("Index file is too large")
    with open(p, "rb") as fh:
        raw = fh.read(MAX_INDEX_BYTES + 1)
    if len(raw) > MAX_INDEX_BYTES:
        raise AttackIndexError("Index file is too large")
    try:
        return validate_index(json.loads(raw.decode("utf-8")))
    except (ValueError, RecursionError) as exc:
        if isinstance(exc, AttackIndexError):
            raise
        raise AttackIndexError("Index file is not valid JSON") from None


def dump_index(index: dict) -> str:
    """Stable, diff-friendly serialisation (one technique per line)."""
    idx = validate_index(index)
    lines = ["{", f' "attack_version": {json.dumps(idx["attack_version"])},',
             f' "fetched_at": {json.dumps(idx["fetched_at"])},', ' "tactics": [']
    lines.append(",\n".join("  " + json.dumps(t, sort_keys=True) for t in idx["tactics"]))
    lines.append(" ],")
    lines.append(' "techniques": {')
    lines.append(",\n".join(
        f"  {json.dumps(tid)}: {json.dumps(t, sort_keys=True)}"
        for tid, t in sorted(idx["techniques"].items())))
    lines.append(" }")
    lines.append("}")
    return "\n".join(lines) + "\n"


# ── Loading ──────────────────────────────────────────────────────

def is_offline() -> bool:
    """True when SIEGETOWER_ATTACK_OFFLINE disables all fetching."""
    return (os.environ.get("SIEGETOWER_ATTACK_OFFLINE") or "").strip().lower() in (
        "1", "true", "yes", "on")


def configure(cache_path) -> None:
    """Point the loader at a disk cache (or None for the bundled snapshot only)
    and drop the in-memory copy so the next read picks it up."""
    global _cache_path, _loaded
    with _lock:
        _cache_path = Path(cache_path) if cache_path else None
        _loaded = None


def reload() -> None:
    """Forget the in-memory copy (call after the cache file changes)."""
    global _loaded
    with _lock:
        _loaded = None


def cache_path() -> Path | None:
    return _cache_path


def load_bundled() -> dict:
    return read_index_file(SNAPSHOT_PATH)


def load_index() -> dict:
    """The current index: the disk cache when one is configured, valid and at
    least as new as the bundled snapshot; otherwise the bundled snapshot.
    Offline mode always uses the bundled snapshot. Never touches the network."""
    global _loaded
    with _lock:
        if _loaded is not None:
            return _loaded
        index = load_bundled()
        index["source"] = "bundled"
        if _cache_path is not None and not is_offline():
            try:
                cached = read_index_file(_cache_path)
                if cached["fetched_at"] >= index["fetched_at"]:
                    cached["source"] = "cache"
                    index = cached
            except (OSError, AttackIndexError):
                pass  # missing or bad cache: keep the bundled snapshot
        _loaded = index
        return index


# ── Lookups ──────────────────────────────────────────────────────

def attack_version() -> str:
    return load_index()["attack_version"]


def attack_major_version() -> str:
    return attack_version().split(".")[0]


def technique(tid: str) -> dict | None:
    return load_index()["techniques"].get(tid)


def technique_name(tid: str, default: str | None = None) -> str | None:
    t = technique(tid)
    return t["name"] if t else default


def technique_tactics(tid: str) -> list[str]:
    t = technique(tid)
    return list(t["tactics"]) if t else []


def technique_status(tid: str) -> str:
    """'ok' | 'deprecated' | 'revoked' | 'unknown'."""
    t = technique(tid)
    if t is None:
        return "unknown"
    if t["revoked"]:
        return "revoked"
    if t["deprecated"]:
        return "deprecated"
    return "ok"


def current_id(tid: str) -> str:
    """The id a retired technique was replaced by (following MITRE's
    ``revoked-by`` chain), or ``tid`` itself when it is current, merely
    deprecated, or unknown to the index."""
    seen = {tid}
    for _ in range(8):  # chains are short; the bound stops a malformed loop
        t = technique(tid)
        nxt = t.get("revoked_by") if t and t.get("revoked") else None
        if not nxt or nxt in seen:
            break
        seen.add(nxt)
        tid = nxt
    return tid


def tactics() -> list[dict]:
    return [dict(t) for t in load_index()["tactics"]]


def tactic_order() -> list[str]:
    return [t["shortname"] for t in load_index()["tactics"]]


def tactic_names() -> dict[str, str]:
    return {t["shortname"]: t["name"] for t in load_index()["tactics"]}


def expand_tactic(shortname: str) -> tuple[str, ...]:
    """A tactic shortname plus, for a retired tactic, the tactics that replaced
    it — so stored data naming 'defense-evasion' keeps its meaning."""
    return (shortname, *LEGACY_TACTICS.get(shortname, ()))
