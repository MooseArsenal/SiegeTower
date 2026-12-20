"""
Scan importers — turn scanner output into Siege Tower findings.

Supports two input shapes, auto-detected:
  * Bulwark result JSON — both the CLI's ``--json`` output (top-level ``target``
    and full finding dicts) and the dashboard export (``{"scan": {"target": …},
    "findings": [...]}``, with or without the fuller per-finding fields)
  * SARIF 2.1.0                 ({"runs": [{"results": [...], ...}]})

SARIF support means the same path also ingests other scanners that emit SARIF
(many do), so Bulwark is the first-class case but not the only one. Pure parsing
— no network, no execution. The file is untrusted: every value is type-checked
and length-capped here, and the caller validates each finding again.
"""
from __future__ import annotations

import re

_SEV = {
    "CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium",
    "LOW": "low", "INFO": "informational", "INFORMATIONAL": "informational",
    "ERROR": "high", "WARNING": "medium", "NOTE": "low", "NONE": "informational",
}
# Bulwark records checks that passed; they are not findings.
_NOT_A_FINDING = {"PASS", "PASSED"}
_SARIF_LEVEL = {"error": "high", "warning": "medium", "note": "low", "none": "informational"}

_CWE_RE = re.compile(r"(?i)\bCWE[-_ ]?(\d{1,7})\b")
_TECH_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_TITLE_MAX = 160
_PLACEHOLDER_HELP = {"see finding details."}


# ── Small, defensive coercions (the file is untrusted) ───────────

def _d(v) -> dict:
    return v if isinstance(v, dict) else {}


def _l(v) -> list:
    return v if isinstance(v, list) else []


def _s(v, n: int = 20000) -> str | None:
    """A non-empty string (numbers are accepted and stringified), clipped."""
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        v = str(v)
    if not isinstance(v, str):
        return None
    v = v.strip()
    return v[:n] if v else None


def _strs(v, max_items: int = 200, n: int = 2000) -> list[str]:
    out = []
    for item in _l(v):
        s = _s(item, n)
        if s and s not in out:
            out.append(s)
        if len(out) >= max_items:
            break
    return out


def _score(v) -> float | None:
    if isinstance(v, bool):
        return None
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return f if 0.0 <= f <= 10.0 else None


def _norm_cwe(cwe) -> str | None:
    """'CWE-79' from 79, '79', 'cwe-79', 'CWE_79', 'external/cwe/cwe-79'."""
    if isinstance(cwe, bool) or cwe is None:
        return None
    if isinstance(cwe, int):
        return f"CWE-{cwe}" if 0 < cwe < 10_000_000 else None
    if not isinstance(cwe, str):
        return None
    s = cwe.strip()
    if s.isdigit() and len(s) <= 7:
        return f"CWE-{int(s)}"
    m = _CWE_RE.search(s)
    return f"CWE-{int(m.group(1))}" if m else None


def _first_cwe(*candidates) -> str | None:
    for c in candidates:
        for item in (c if isinstance(c, list) else [c]):
            cwe = _norm_cwe(item)
            if cwe:
                return cwe
    return None


def _clip(s, n=20000):
    return _s(s, n)


def _title_from(text: str | None) -> str | None:
    """First non-empty line of a message, capped at a sensible length."""
    if not text:
        return None
    for line in text.splitlines():
        line = line.strip()
        if line:
            if len(line) > _TITLE_MAX:
                line = line[:_TITLE_MAX - 1].rstrip() + "…"
            return line
    return None


# ── Bulwark JSON ─────────────────────────────────────────────────

def _bulwark_finding(f: dict, target: str | None) -> dict | None:
    sev_word = (_s(f.get("severity"), 40) or "").upper()
    if sev_word in _NOT_A_FINDING:
        return None
    refs = _strs(f.get("references"))
    cve = _s(f.get("cve_id"), 64)
    if cve and cve not in refs:
        refs.append(cve)

    desc = _s(f.get("description")) or ""
    evidence = _s(f.get("evidence"))
    if evidence:
        desc = (desc + f"\n\nEvidence: {evidence}").strip()

    # Where it is: the finding's own URL/asset when it has one, else the scan's.
    assets = []
    for key in ("url", "affected_url", "asset", "target", "host"):
        loc = _s(f.get(key), 2000)
        if loc and loc not in assets:
            assets.append(loc)
    if not assets and target:
        assets = [target]

    tags = ["imported", "bulwark"]
    for extra in (_s(f.get("source"), 100), _s(f.get("owasp_category"), 100)):
        if extra and extra not in tags:
            tags.append(extra)
    if f.get("is_in_kev") is True:
        tags.append("cisa-kev")

    technique = _s(f.get("mitre_technique_id"), 16)
    return {
        "title": (_s(f.get("title"), 300) or "Imported finding"),
        "severity": _SEV.get(sev_word),
        "cvss_score": _score(f.get("cvss_score")),
        "description": _clip(desc),
        "remediation": _clip(f.get("remediation")),
        "affected_assets": assets[:1000],
        "references": refs[:200],
        "technique_ids": [technique] if technique and _TECH_RE.match(technique) else [],
        "cwe": _first_cwe(f.get("cwe_id"), f.get("cwe")),
        "tags": tags[:100],
        "status": "open",
    }


def _parse_bulwark(data: dict) -> list[dict]:
    # CLI output has a top-level target; the dashboard export nests it in "scan".
    target = _s(data.get("target"), 2000) or _s(_d(data.get("scan")).get("target"), 2000)
    out = []
    for f in _l(data.get("findings")):
        if not isinstance(f, dict):
            raise ValueError("Import contains a malformed finding")
        parsed = _bulwark_finding(f, target)
        if parsed is not None:
            out.append(parsed)
    return _dedupe(out)


# ── SARIF 2.1.0 ──────────────────────────────────────────────────

_HELP_MARKERS = re.compile(
    r"(?:^|\n\s*\n)[ \t]*(\*\*Remediation:\*\*|OWASP:|\*\*References:\*\*)[ \t]*")


def split_help(text: str | None) -> tuple[str | None, list[str], str | None]:
    """Split a rule's help text into (remediation, references, owasp).

    Bulwark writes one combined block — ``**Remediation:** …``, ``OWASP: …``,
    ``**References:**`` followed by a bullet list. When that pattern is present
    the parts are separated; otherwise the whole text is the remediation."""
    text = _s(text)
    if not text or text.lower() in _PLACEHOLDER_HELP:
        return None, [], None
    if "**Remediation:**" not in text and "**References:**" not in text:
        return text, [], None
    parts = _HELP_MARKERS.split(text)
    # parts = [preamble, marker, body, marker, body, ...]
    remediation = parts[0].strip() or None
    refs: list[str] = []
    owasp = None
    for marker, body in zip(parts[1::2], parts[2::2]):
        body = body.strip()
        if marker == "**Remediation:**":
            remediation = body or remediation
        elif marker == "OWASP:":
            owasp = body.splitlines()[0].strip()[:100] if body else None
        else:
            for line in body.splitlines():
                line = line.strip().lstrip("-*•").strip()
                if line and line not in refs:
                    refs.append(line[:2000])
    return remediation, refs[:200], owasp


def _rule_cwe(rule_id: str | None, rule: dict, props: dict) -> str | None:
    rprops = _d(rule.get("properties"))
    tags = [t for t in _l(rprops.get("tags")) if isinstance(t, str) and _CWE_RE.search(t)]
    return _first_cwe(props.get("cwe_id"), props.get("cwe"),
                      rprops.get("cwe"), rprops.get("cwe_id"),
                      rule_id if isinstance(rule_id, str) and _CWE_RE.search(rule_id) else None,
                      tags)


def _parse_sarif(data: dict) -> list[dict]:
    out: list[dict] = []
    seen: set = set()
    for run in _l(data.get("runs")):
        run = _d(run)
        driver = _d(_d(run.get("tool")).get("driver"))
        tool_name = _s(driver.get("name"), 100) or "scanner"
        info_uri = _s(driver.get("informationUri"), 2000)
        rules = {}
        for r in _l(driver.get("rules")):
            if isinstance(r, dict) and isinstance(r.get("id"), str):
                rules.setdefault(r["id"], r)
        target = _s(_d(run.get("properties")).get("target"), 2000)
        for res in _l(run.get("results")):
            if not isinstance(res, dict):
                raise ValueError("Import contains a malformed result")
            rid = _s(res.get("ruleId"), 300) or _s(_d(res.get("rule")).get("id"), 300)
            rule = _d(rules.get(rid))
            props = _d(res.get("properties"))

            sev_word = (_s(props.get("severity"), 40) or "").upper()
            if sev_word in _NOT_A_FINDING or _s(res.get("kind"), 20) == "pass":
                continue
            level = (_s(res.get("level"), 20)
                     or _s(_d(rule.get("defaultConfiguration")).get("level"), 20)
                     or "note").lower()
            sev = _SEV.get(sev_word) or _SARIF_LEVEL.get(level, "informational")

            cvss = _score(props.get("cvss_score"))
            if cvss is None:
                cvss = _score(_d(rule.get("properties")).get("security-severity"))

            assets = []
            for loc in _l(res.get("locations")):
                uri = _s(_d(_d(_d(loc).get("physicalLocation")).get("artifactLocation")).get("uri"), 2000)
                if uri and uri not in assets:
                    assets.append(uri)
            if not assets and target:
                assets = [target]

            message = _s(_d(res.get("message")).get("text"))
            rule_title = _s(_d(rule.get("shortDescription")).get("text"), 300)
            rule_full = _s(_d(rule.get("fullDescription")).get("text"))

            # One finding per distinct result: the same rule firing with a
            # different message or location is a different finding.
            key = (rid, message, tuple(assets))
            if key in seen:
                continue
            seen.add(key)

            # Each result is titled from its own message, so results that share
            # a rule stay distinguishable; the rule's text is the fallback.
            title = (_s(props.get("title"), 300) or _title_from(message)
                     or rule_title or rid or "Finding")
            desc = message or rule_full

            remediation, help_refs, owasp = split_help(
                _d(rule.get("help")).get("text"))
            refs = []
            help_uri = _s(rule.get("helpUri"), 2000)
            if help_uri and help_uri != info_uri:
                refs.append(help_uri)
            for r in help_refs:
                if r not in refs:
                    refs.append(r)
            cve = _s(props.get("cve_id"), 64)
            if cve and cve not in refs:
                refs.append(cve)

            tags = ["imported"]
            for extra in (tool_name.lower(), _s(props.get("source"), 100), owasp):
                if extra and extra not in tags:
                    tags.append(extra)
            if props.get("in_kev") is True:
                tags.append("cisa-kev")

            out.append({
                "title": str(title)[:300],
                "severity": sev,
                "cvss_score": cvss,
                "description": _clip(desc),
                "remediation": _clip(remediation),
                "affected_assets": assets[:1000],
                "references": refs[:200],
                "cwe": _rule_cwe(rid, rule, props),
                "tags": tags[:100],
                "status": "open",
            })
    return out


def parse(data) -> tuple[str, list[dict]]:
    """Detect the format and return (source_label, findings). Raises ValueError
    on an unrecognized shape."""
    if not isinstance(data, dict):
        raise ValueError("Expected a JSON object")
    if isinstance(data.get("runs"), list):
        return "sarif", _parse_sarif(data)
    if isinstance(data.get("findings"), list):
        return "bulwark", _parse_bulwark(data)
    raise ValueError("Unrecognized scan format (expected Bulwark JSON or SARIF)")


def _dedupe(findings: list[dict]) -> list[dict]:
    """Drop exact duplicates (same title + first asset) within one import."""
    seen = set()
    out = []
    for f in findings:
        key = (f.get("title", "").lower(), tuple(f.get("affected_assets") or [])[:1])
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out
