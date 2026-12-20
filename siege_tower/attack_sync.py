"""
ATT&CK sync and currency check for Siege Tower.

Two jobs, both kept *out* of the planning path (the engine never imports this
module, and nothing here runs at import time):

  1. **Sync** — download MITRE's Enterprise STIX bundle, reduce it to the
     compact index (see ``siege_tower.attack_index``) and write it to the disk
     cache (the server does this in a background thread at start-up) or to the
     bundled snapshot (maintainers, ``--update-snapshot``).
  2. **Currency check** — validate every technique ID in the playbook against a
     bundle or the bundled snapshot and report drift: techniques ATT&CK has
     **revoked**, **deprecated**, or no longer knows (**unknown**).

The network is touched only inside ``fetch_bundle`` and only when a caller asks:
the server start-up task, ``--fetch`` or ``--update-snapshot``. Setting
``SIEGETOWER_ATTACK_OFFLINE=1`` disables every fetch. See docs/PLAYBOOK.md.

Usage:
    python -m siege_tower.attack_sync                    # check vs bundled snapshot (offline)
    python -m siege_tower.attack_sync --bundle enterprise-attack.json
    python -m siege_tower.attack_sync --fetch            # check vs latest (downloads)
    python -m siege_tower.attack_sync --fetch --json     # machine-readable
    python -m siege_tower.attack_sync --update-snapshot  # download + rewrite the bundled snapshot
    python -m siege_tower.attack_sync --update-snapshot --bundle enterprise-attack.json
"""
from __future__ import annotations

import json
import logging
import os
import sys
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import attack_index
from .playbook import DEFAULT_PLAYBOOK

log = logging.getLogger("siege_tower.attack_sync")

# Canonical latest Enterprise ATT&CK STIX bundle. Only this host, only https.
ALLOWED_HOST = "raw.githubusercontent.com"
DEFAULT_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
               "master/enterprise-attack/enterprise-attack.json")
MAX_BUNDLE_BYTES = 120 * 1024 * 1024
MAX_AGE = timedelta(hours=24)


class SyncError(RuntimeError):
    """The bundle could not be fetched or was not usable."""


def load_bundle(path: str) -> dict:
    if os.path.getsize(path) > MAX_BUNDLE_BYTES:
        raise SyncError("Bundle file is too large")
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _check_url(url: str) -> None:
    from urllib.parse import urlsplit
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname != ALLOWED_HOST \
            or parts.port not in (None, 443) or parts.username or parts.password:
        raise SyncError("Refusing to fetch ATT&CK data from anywhere but "
                        f"https://{ALLOWED_HOST}")


def fetch_bundle(url: str = DEFAULT_URL, timeout: int = 60) -> dict:
    """Download an ATT&CK STIX bundle. Network access is used ONLY here, and
    only when the caller asks for it (import stays network-free).

    https only, the MITRE-on-GitHub host only, no redirects to any other host,
    a timeout, and a hard size cap. The body is parsed as JSON and nothing else.
    """
    if attack_index.is_offline():
        raise SyncError("SIEGETOWER_ATTACK_OFFLINE is set; not fetching")
    _check_url(url)
    import urllib.error
    import urllib.request  # lazy: keep module import side-effect free

    class _SameHostRedirects(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            _check_url(newurl)  # raises on any other scheme/host
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    opener = urllib.request.build_opener(_SameHostRedirects())
    req = urllib.request.Request(url, headers={"User-Agent": "siege-tower-attack-sync"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            _check_url(resp.geturl())
            declared = resp.headers.get("Content-Length")
            if declared and declared.isdigit() and int(declared) > MAX_BUNDLE_BYTES:
                raise SyncError("ATT&CK bundle is larger than the size cap")
            chunks, total = [], 0
            while True:
                chunk = resp.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_BUNDLE_BYTES:
                    raise SyncError("ATT&CK bundle is larger than the size cap")
                chunks.append(chunk)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise SyncError(f"Could not download the ATT&CK bundle ({type(exc).__name__})") from None
    try:
        bundle = json.loads(b"".join(chunks).decode("utf-8"))
    except (ValueError, RecursionError):
        raise SyncError("ATT&CK bundle is not valid JSON") from None
    if not isinstance(bundle, dict):
        raise SyncError("ATT&CK bundle is not a JSON object")
    return bundle


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _stamp(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def write_index(index: dict, path) -> None:
    """Validate and atomically write a compact index file (LF newlines)."""
    text = attack_index.dump_index(index)
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".attack-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def cache_is_fresh(path, max_age: timedelta = MAX_AGE) -> bool:
    """True when a valid cache file exists and is younger than ``max_age``."""
    try:
        idx = attack_index.read_index_file(path)
        fetched = datetime.strptime(idx["fetched_at"], "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc)
    except (OSError, ValueError):
        return False
    return _now() - fetched < max_age


def refresh_cache(path, *, force: bool = False, fetch=None) -> str:
    """Bring the disk cache up to date. Returns 'offline', 'fresh', 'updated'
    or 'failed'; never raises for network or data problems."""
    if attack_index.is_offline():
        return "offline"
    if not force and cache_is_fresh(path):
        return "fresh"
    try:
        bundle = (fetch or fetch_bundle)()
        index = attack_index.build_index(bundle, fetched_at=_stamp(_now()))
        write_index(index, path)
    except (SyncError, ValueError, OSError) as exc:
        log.warning("ATT&CK sync failed (%s); using the existing technique list.",
                    type(exc).__name__)
        return "failed"
    attack_index.reload()
    log.info("ATT&CK index refreshed (v%s, %d techniques).",
             index["attack_version"], len(index["techniques"]))
    return "updated"


def refresh_in_background(path, *, fetch=None) -> threading.Thread | None:
    """Start ``refresh_cache`` in a daemon thread so start-up never waits on the
    network. Returns the thread, or None when offline (nothing is started)."""
    if attack_index.is_offline():
        return None
    t = threading.Thread(target=refresh_cache, args=(path,), kwargs={"fetch": fetch},
                         name="attack-sync", daemon=True)
    t.start()
    return t


def update_snapshot(bundle: dict | None = None, path=None) -> dict:
    """Rewrite the bundled snapshot from a bundle (downloaded when not given)."""
    if bundle is None:
        bundle = fetch_bundle()
    index = attack_index.build_index(bundle, fetched_at=_stamp(_now()))
    write_index(index, path or attack_index.SNAPSHOT_PATH)
    attack_index.reload()
    return index


def bundle_attack_version(bundle: dict) -> str | None:
    for obj in bundle.get("objects", []):
        if obj.get("type") == "x-mitre-collection":
            return obj.get("x_mitre_version")
    return None


def index_techniques(bundle: dict) -> dict[str, dict]:
    """attack_id (e.g. 'T1087' / 'T1087.001') -> {name, deprecated, revoked}."""
    index: dict[str, dict] = {}
    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        attack_id = None
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                attack_id = ref["external_id"]
                break
        if not attack_id:
            continue
        index[attack_id] = {
            "name": obj.get("name"),
            "deprecated": bool(obj.get("x_mitre_deprecated", False)),
            "revoked": bool(obj.get("revoked", False)),
        }
    return index


def _status(entry: dict | None) -> str:
    if entry is None:
        return "unknown"
    if entry["revoked"]:
        return "revoked"
    if entry["deprecated"]:
        return "deprecated"
    return "ok"


def check_playbook(playbook, index: dict[str, dict]) -> list[dict]:
    """Return one record per playbook technique with its ATT&CK status, plus
    one per fallback technique ID that is not itself a play."""
    out = []
    seen = set()
    for play in playbook:
        tid = play.technique_id
        seen.add(tid)
        entry = index.get(tid)
        out.append({
            "technique_id": tid,
            "play": play.name,
            "status": _status(entry),
            "attack_name": (entry or {}).get("name"),
            "revoked_by": (entry or {}).get("revoked_by"),
        })
    for play in playbook:
        for tid in getattr(play, "fallback_technique_ids", ()) or ():
            if tid in seen:
                continue
            seen.add(tid)
            entry = index.get(tid)
            out.append({
                "technique_id": tid,
                "play": f"fallback of {play.technique_id}",
                "status": _status(entry),
                "attack_name": (entry or {}).get("name"),
                "revoked_by": (entry or {}).get("revoked_by"),
            })
    return out


def summarize(records: list[dict]) -> dict:
    counts: dict[str, int] = {}
    for r in records:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    return counts


def _main(argv: list[str]) -> int:
    bundle_path = None
    do_fetch = False
    as_json = False
    strict = False
    do_snapshot = False
    it = iter(argv)
    for a in it:
        if a == "--bundle":
            bundle_path = next(it, None)
        elif a == "--fetch":
            do_fetch = True
        elif a == "--json":
            as_json = True
        elif a == "--strict":
            strict = True
        elif a == "--update-snapshot":
            do_snapshot = True
        elif a in ("-h", "--help"):
            print(__doc__)
            return 0

    try:
        if do_snapshot:
            bundle = load_bundle(bundle_path) if bundle_path else None
            if bundle is None:
                sys.stderr.write(f"Fetching {DEFAULT_URL} ...\n")
            snap = update_snapshot(bundle)
            sys.stderr.write(
                f"Wrote {attack_index.SNAPSHOT_PATH} (ATT&CK v{snap['attack_version']}, "
                f"{len(snap['techniques'])} techniques).\n")
            index, attack_ver = snap["techniques"], snap["attack_version"]
        elif bundle_path:
            bundle = load_bundle(bundle_path)
            index, attack_ver = index_techniques(bundle), bundle_attack_version(bundle)
        elif do_fetch:
            sys.stderr.write(f"Fetching {DEFAULT_URL} ...\n")
            bundle = fetch_bundle()
            index, attack_ver = index_techniques(bundle), bundle_attack_version(bundle)
        else:
            snap = attack_index.load_bundled()
            index, attack_ver = snap["techniques"], snap["attack_version"]
    except (SyncError, ValueError, OSError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2

    records = check_playbook(DEFAULT_PLAYBOOK, index)
    counts = summarize(records)
    issues = [r for r in records if r["status"] in ("unknown", "revoked")]
    warnings = [r for r in records if r["status"] == "deprecated"]

    if as_json:
        print(json.dumps({
            "attack_version": attack_ver, "counts": counts,
            "records": records,
        }, indent=2))
    else:
        print(f"ATT&CK bundle version: {attack_ver or 'unknown'}")
        print(f"Playbook techniques:   {len(records)}")
        print("Status: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
        for r in issues + warnings:
            hint = f"  -> use {r['revoked_by']}" if r.get("revoked_by") else ""
            print(f"  [{r['status'].upper():10}] {r['technique_id']:12} {r['play']}{hint}")
        if not issues and not warnings:
            print("All techniques current.")

    if issues:
        return 1
    if warnings and strict:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))
