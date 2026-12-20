"""
Scope guard — is a finding's asset inside the rules of engagement?

Each asset a finding names (a hostname, a URL, an IP address or a network) is
compared with the engagement's in-scope targets and out-of-scope list and
classified:

  * ``in``      — matches an in-scope entry and no out-of-scope entry
  * ``out``     — matches an out-of-scope entry (this always wins)
  * ``unknown`` — matches neither, or is not something that can be compared
                  (a source file path, free text)

A finding is ``out`` if any of its assets is out of scope, ``in`` if every
asset is in scope, and ``unknown`` otherwise. Findings are never dropped: an
out-of-scope finding is stored, shown and flagged, and is held back from plans,
reports and exports until someone records an explicit decision to include it.

Scope entries understood:

  * an exact host — ``app.example.com`` (in scope: that host only; out of
    scope: that host and everything under it)
  * a wildcard — ``*.example.com`` or ``.example.com`` (any sub-domain, at any
    depth; not ``example.com`` itself — list that too if it is meant)
  * an IP address, a CIDR network — ``10.0.0.5``, ``10.0.0.0/8``, ``2001:db8::/32``
  * an address range — ``10.0.0.10-10.0.0.50`` or ``10.0.0.10-50``
  * a URL — ``https://app.example.com/portal`` (the host, plus the port and
    the path prefix when the entry gives them)

Anything else in the scope lists is free text and matches nothing.

Parsing uses ``urllib.parse`` and ``ipaddress`` only. Nothing is resolved,
fetched or connected to: a hostname is never turned into an address, so a
hostname asset cannot match an IP-range entry (it is ``unknown``).
"""
from __future__ import annotations

import ipaddress
import posixpath
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

IN, OUT, UNKNOWN = "in", "out", "unknown"
LABELS = {IN: "in scope", OUT: "out of scope", UNKNOWN: "scope unknown"}
_DEFAULT_PORT = {"http": 80, "https": 443, "ws": 80, "wss": 443, "ftp": 21, "ssh": 22}
_MAX_LEN = 2048
_HOST_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-_")


@dataclass(frozen=True)
class Target:
    """One parsed scope entry or asset."""
    raw: str
    kind: str                       # "host" | "wildcard" | "net" | "text"
    host: str | None = None         # lower-case, no trailing dot (wildcard: the suffix)
    nets: tuple = ()                # ip_network objects (an address is a /32 or /128)
    port: int | None = None
    path: str | None = None         # normalised, no trailing slash; None = any


def _host(h: str | None) -> str | None:
    """A normalised DNS name, or None when ``h`` is not one."""
    if not h:
        return None
    h = h.strip().rstrip(".").lower()
    if not h.isascii():
        try:
            h = h.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    if not h or len(h) > 253:
        return None
    for label in h.split("."):
        if not 1 <= len(label) <= 63 or not set(label) <= _HOST_CHARS:
            return None
    return h


def _nets(s: str) -> tuple:
    """Networks for an address, a CIDR block or an ``a-b`` range; () otherwise."""
    try:
        return (ipaddress.ip_network(s, strict=False),)
    except ValueError:
        pass
    if "-" in s and "/" not in s:
        lo, _, hi = s.partition("-")
        lo, hi = lo.strip(), hi.strip()
        if hi.isdigit() and lo.count(".") == 3:      # 10.0.0.10-50
            hi = lo.rsplit(".", 1)[0] + "." + hi
        try:
            a, b = ipaddress.ip_address(lo), ipaddress.ip_address(hi)
            if a.version == b.version and a <= b:
                return tuple(ipaddress.summarize_address_range(a, b))
        except (ValueError, TypeError):
            pass
    return ()


def _path(p: str) -> str | None:
    if not p or p == "/":
        return None
    p = posixpath.normpath("/" + unquote(p).lstrip("/"))
    return None if p == "/" else p


def parse(raw) -> Target:
    """Parse a scope entry or an asset. Never raises; what cannot be compared
    comes back as kind ``text``."""
    if not isinstance(raw, str):
        return Target(raw=str(raw)[:_MAX_LEN], kind="text")
    s = raw.strip()
    text = Target(raw=s[:_MAX_LEN], kind="text")
    # Whitespace, control characters and backslashes have no place in a host or
    # URL, and parsers disagree about them — such a value is never compared.
    if not s or len(s) > _MAX_LEN or "\\" in s \
            or any(ch.isspace() or not ch.isprintable() for ch in s):
        return text
    nets = _nets(s)
    if nets:
        return Target(raw=s, kind="net", nets=nets)
    try:
        parts = urlsplit(s if "://" in s else "//" + s)
        hostname, port = parts.hostname, parts.port
    except ValueError:
        return text
    if not hostname:
        return text
    if port is None:
        port = _DEFAULT_PORT.get((parts.scheme or "").lower())
    path = _path(parts.path)
    try:
        ip = ipaddress.ip_address(hostname)
        return Target(raw=s, kind="net", nets=(ipaddress.ip_network(ip),), port=port, path=path)
    except ValueError:
        pass
    wildcard = False
    if hostname.startswith("*."):
        wildcard, hostname = True, hostname[2:]
    elif hostname.startswith("."):
        wildcard, hostname = True, hostname[1:]
    host = _host(hostname)
    if not host:
        return text
    return Target(raw=s, kind="wildcard" if wildcard else "host", host=host, port=port, path=path)


def _matches(rule: Target, asset: Target, mode: str) -> bool:
    """Does scope entry ``rule`` cover ``asset``? ``mode`` is IN or OUT: a
    network asset is in scope only if it lies wholly inside an in-scope network,
    but is out of scope as soon as it overlaps an out-of-scope one."""
    if rule.kind == "text" or asset.kind in ("text", "wildcard"):
        return False
    if rule.kind == "net":
        if asset.kind != "net":
            return False

        def covered(a) -> bool:
            same = [r for r in rule.nets if r.version == a.version]
            if mode == OUT:
                return any(a.overlaps(r) for r in same)
            return any(a.subnet_of(r) for r in same)

        if not (any if mode == OUT else all)(covered(a) for a in asset.nets):
            return False
    elif asset.kind != "host":
        return False
    elif rule.kind == "host":
        # In scope, a host entry is exactly that host. Out of scope, it also
        # takes its sub-domains with it: excluding too much costs a question,
        # excluding too little costs a breach of the rules.
        if asset.host != rule.host and not (
                mode == OUT and asset.host.endswith("." + rule.host)):
            return False
    elif not asset.host.endswith("." + rule.host):
        return False
    # An entry that names a port or a path only covers assets that say they are
    # on that port / under that path.
    if rule.port is not None and asset.port != rule.port:
        return False
    if rule.path is not None:
        if asset.path is None or not (asset.path == rule.path
                                      or asset.path.startswith(rule.path + "/")):
            return False
    return True


def _first(rules: list[Target], asset: Target, mode: str) -> Target | None:
    return next((r for r in rules if _matches(r, asset, mode)), None)


def rules_for(engagement: dict) -> tuple[list[Target], list[Target]]:
    """The engagement's parsed (in-scope, out-of-scope) entries."""
    def load(key):
        return [parse(x) for x in engagement.get(key) or [] if isinstance(x, str)]
    return load("in_scope_targets"), load("out_of_scope")


def classify_asset(raw, in_rules: list[Target], out_rules: list[Target]) -> dict:
    asset = parse(raw)
    shown = asset.raw[:300]
    hit = _first(out_rules, asset, OUT)
    if hit:
        # An explicit out-of-scope entry beats any in-scope entry, wildcards included.
        return {"asset": shown, "status": OUT, "matched": hit.raw,
                "reason": f"matches the out-of-scope entry {hit.raw}"}
    hit = _first(in_rules, asset, IN)
    if hit:
        return {"asset": shown, "status": IN, "matched": hit.raw,
                "reason": f"matches the in-scope entry {hit.raw}"}
    if asset.kind == "text":
        reason = "not a host name, URL, IP address or network, so it cannot be compared"
    elif not any(r.kind != "text" for r in in_rules):
        reason = "the engagement lists no in-scope target it could be compared with"
    else:
        reason = "matches no in-scope or out-of-scope entry"
    return {"asset": shown, "status": UNKNOWN, "matched": None, "reason": reason}


def classify_finding(finding: dict, engagement: dict,
                     rules: tuple[list[Target], list[Target]] | None = None) -> dict:
    """The scope picture for one finding: its status, each asset's status and
    why, and whether it is held back from plans, reports and exports."""
    in_rules, out_rules = rules or rules_for(engagement)
    assets = [classify_asset(a, in_rules, out_rules)
              for a in (finding.get("affected_assets") or [])[:1000]]
    if any(a["status"] == OUT for a in assets):
        status = OUT
    elif assets and all(a["status"] == IN for a in assets):
        status = IN
    else:
        status = UNKNOWN
    out_assets = sorted(a["asset"] for a in assets if a["status"] == OUT)
    decision = finding.get("scope_decision")
    # A decision to include covers the out-of-scope assets it was made about;
    # if the finding has since gained another one, it has to be made again.
    included = bool(status == OUT and isinstance(decision, dict) and decision.get("include")
                    and set(out_assets) <= set(decision.get("assets") or []))
    return {
        "status": status, "label": LABELS[status],
        "assets": assets,
        "included_by_decision": included,
        "held_back": status == OUT and not included,
        "decision": decision if isinstance(decision, dict) else None,
    }


def partition(findings: list[dict], engagement: dict) -> tuple[list[dict], dict]:
    """Split findings into those that may feed plans, reports and exports, and
    a summary of what was held back. Each kept finding carries its ``scope``."""
    rules = rules_for(engagement)
    kept = []
    summary = {IN: 0, OUT: 0, UNKNOWN: 0, "held_back": 0, "included_by_decision": 0}
    for f in findings:
        sc = classify_finding(f, engagement, rules)
        summary[sc["status"]] += 1
        if sc["held_back"]:
            summary["held_back"] += 1
            continue
        if sc["included_by_decision"]:
            summary["included_by_decision"] += 1
        kept.append({**f, "scope": sc})
    return kept, summary


def notes(summary: dict) -> list[str]:
    """Plain sentences for a report, so nothing is left out silently."""
    out = []
    if summary.get("held_back"):
        n = summary["held_back"]
        out.append(f"{n} finding{'' if n == 1 else 's'} on out-of-scope assets "
                   f"{'is' if n == 1 else 'are'} held back from this report.")
    if summary.get("included_by_decision"):
        n = summary["included_by_decision"]
        out.append(f"{n} finding{'' if n == 1 else 's'} on out-of-scope assets "
                   f"{'is' if n == 1 else 'are'} included by a recorded decision.")
    return out
