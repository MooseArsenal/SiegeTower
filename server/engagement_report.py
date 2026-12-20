"""
The engagement report — a client-ready account of one engagement.

Built from what the team recorded: the rules of engagement, the plan, the
append-only engagement log (as a timeline), the findings (CWE, description,
remediation, affected assets), an ATT&CK summary by tactic and, when detection
coverage was imported, what the defenders are likely to have seen and where
they are blind.

Two renderings of the same context:

  * ``to_html`` — one self-contained HTML document: inline CSS, no script, no
    external resource, and a Content-Security-Policy of its own.
  * ``to_pdf``  — the same content through the report exporter's ReportLab
    set-up (no new dependency).

Every value comes from user input or an imported file and is treated as
untrusted: each renderer escapes each value for its own format, and nothing
named in the data (a URL, a path) is opened or fetched.
"""
from __future__ import annotations

import html
import io
import re
from datetime import datetime, timezone

from siege_tower import attack_index

from . import engagement_log
from .coverage import LABELS as _COV_LABEL
from .navigator import _RESULT, _RESULT_RANK
from .report_export import (
    _SEV_LABEL, _SEVERITY_COLOR, _TEAL, _lbl, _logo_bytes, _severity_counts,
    _sorted_findings,
)

# A report is a document, not a data dump: very long logs are cut with a note.
MAX_TIMELINE_ROWS = 2000
MAX_BLIND_SPOT_ROWS = 60

_HEX6 = re.compile(r"^[0-9A-Fa-f]{6}$")
_DATA_IMG = re.compile(r"^data:image/(?:png|jpeg|gif|webp);base64,[A-Za-z0-9+/=\s]+$")
_RESULT_LABEL = {"succeeded": "Succeeded", "attempted": "Attempted", "stopped": "Stopped",
                 "planned": "Planned", "finding": "Finding"}
_RESULT_COLOR = {"succeeded": "3E7A5A", "attempted": "B08814", "stopped": "9C2B1B",
                 "planned": "3E6B72", "finding": "B0472C"}
_COV_COLOR = {"detected": "3E7A5A", "partial": "B08814", "missed": "9C2B1B", "none": "79806F"}


def _accent(branding: dict) -> str:
    acc = str((branding or {}).get("accent") or "").lstrip("#")
    return acc if _HEX6.match(acc) else "B0472C"


def _when(iso) -> str:
    return str(iso or "")[:19].replace("T", " ") + " UTC" if iso else "—"


def _tactic_of(tid: str, pb: dict) -> str | None:
    known = attack_index.technique_tactics(tid)
    own = (pb.get(tid) or {}).get("tactic")
    if own and (not known or own in known):
        return own
    return known[0] if known else (own or None)


def build_context(rep: dict, engagement: dict, log_entries: list, coverage: dict | None,
                  pb: dict) -> dict:
    """Everything the report shows, as plain data. ``rep`` is the assembled
    field report (engagement, RoE, steps, findings, branding); ``coverage`` is
    ``server.coverage.view`` for the engagement, or None."""
    plan = [s for s in engagement.get("plan") or [] if isinstance(s, dict)]
    step_no = {s.get("uid"): i + 1 for i, s in enumerate(plan)}
    standing = engagement_log.for_plan(log_entries, plan)
    names = attack_index.tactic_names()
    cov_by_uid = {s["uid"]: s for s in (coverage or {}).get("plan") or []} \
        if coverage and coverage.get("imported") else {}

    # Plan, with the result that stands for each step.
    steps = []
    docs = {s.get("index"): s for s in rep.get("steps") or []}
    for i, slot in enumerate(plan):
        tid = slot.get("tid") or ""
        entry = standing.get(slot.get("uid"))
        doc = docs.get(i) or {}
        result = entry["outcome"] if entry else _RESULT.get(doc.get("outcome"), "planned")
        tactic = _tactic_of(tid, pb)
        cov = cov_by_uid.get(slot.get("uid"))
        steps.append({
            "step": i + 1, "technique_id": tid,
            "name": (pb.get(tid) or {}).get("name") or attack_index.technique_name(tid) or tid,
            "attack_name": attack_index.technique_name(tid),
            "tactic": tactic, "tactic_name": names.get(tactic, _lbl(tactic)),
            "result": result, "result_source": "log" if entry else "step notes",
            "detection": cov["status"] if cov else None,
        })

    # Timeline: the entries that stand, in the order they were written.
    live = [e for e in log_entries if not e.get("superseded_by")]
    timeline = []
    for e in live[:MAX_TIMELINE_ROWS]:
        tid = e.get("technique_id") or ""
        timeline.append({
            "at": e.get("at"), "step": step_no.get(e.get("step_uid")),
            "technique_id": tid,
            "technique_name": (pb.get(tid) or {}).get("name") or attack_index.technique_name(tid),
            "operator": e.get("operator"), "target": e.get("target"),
            "outcome": e.get("outcome"), "notes": e.get("notes"),
            "evidence_ref": e.get("evidence_ref"), "evidence_sha256": e.get("evidence_sha256"),
            "corrects_earlier": bool(e.get("supersedes")),
        })

    # ATT&CK summary: one row per technique, grouped by tactic in matrix order.
    techs: dict[str, dict] = {}
    for s in steps:
        t = techs.get(s["technique_id"])
        if t is None or _RESULT_RANK[s["result"]] > _RESULT_RANK[t["result"]]:
            techs[s["technique_id"]] = {
                "technique_id": s["technique_id"], "name": s["attack_name"] or s["name"],
                "tactic": s["tactic"], "result": s["result"], "detection": s["detection"],
                "findings": 0}
    findings = rep.get("findings") or []
    for f in findings:
        for tid in f.get("technique_ids") or []:
            if not isinstance(tid, str):
                continue
            t = techs.setdefault(tid, {
                "technique_id": tid, "name": attack_index.technique_name(tid) or tid,
                "tactic": _tactic_of(tid, pb), "result": "finding", "detection": None,
                "findings": 0})
            t["findings"] += 1
    order = attack_index.tactic_order()
    by_tactic = []
    for tac in order + sorted({t["tactic"] for t in techs.values()
                               if t["tactic"] not in order}, key=str):
        rows = sorted((t for t in techs.values() if t["tactic"] == tac),
                      key=lambda t: t["technique_id"])
        if rows:
            by_tactic.append({"tactic": tac, "name": names.get(tac, _lbl(tac)), "techniques": rows})
    result_counts = {k: 0 for k in ("succeeded", "attempted", "stopped", "planned")}
    for s in steps:
        result_counts[s["result"]] = result_counts.get(s["result"], 0) + 1

    detection = None
    if coverage and coverage.get("imported"):
        blind = coverage.get("blind_spots") or []
        untested = [b for b in blind if not b.get("in_plan")]
        detection = {
            "layer_name": coverage.get("layer_name"),
            "interpretation": coverage.get("interpretation"),
            "interpretation_note": coverage.get("interpretation_note"),
            "imported_at": coverage.get("imported_at"),
            "plan_counts": coverage.get("plan_counts") or {},
            "layer_counts": coverage.get("counts") or {},
            # The findings that matter most to a defender.
            "succeeded_unseen": [s for s in steps
                                 if s["result"] == "succeeded" and s["detection"] == "missed"],
            "blind_spots_tested": [s for s in steps if s["detection"] == "missed"],
            "blind_spots_untested": untested[:MAX_BLIND_SPOT_ROWS],
            "blind_spots_untested_total": len(untested),
        }

    branding = rep.get("branding") or {}
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "engagement": rep.get("engagement") or {},
        "roe": rep.get("roe") or {},
        "org_name": branding.get("company_name") or rep.get("org_name"),
        "confidentiality": branding.get("confidentiality") or "CONFIDENTIAL",
        "footer": branding.get("footer"),
        "accent": _accent(branding),
        "logo_data_uri": branding.get("logo_data_uri"),
        "steps": steps,
        "result_counts": result_counts,
        "timeline": timeline,
        "timeline_total": len(live),
        "timeline_superseded": len(log_entries) - len(live),
        "attack": {"attack_version": attack_index.attack_version(), "by_tactic": by_tactic,
                   "techniques": len(techs)},
        "detection": detection,
        "scope_notes": list((rep.get("scope") or {}).get("notes") or []),
        "findings": _sorted_findings(findings),
        "severity_counts": _severity_counts(findings),
    }


def public_json(ctx: dict) -> dict:
    """The context as returned by the API (the logo is fetched separately)."""
    out = dict(ctx)
    out["has_logo"] = bool(out.pop("logo_data_uri", None))
    return out


# ── HTML ──────────────────────────────────────────────────────────

CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"

_CSS = """
:root{--accent:#ACCENT;--ink:#20261E;--soft:#464D42;--faint:#79806F;--line:#CBBFA4;--paper:#FFFFFF}
*{box-sizing:border-box}
body{font-family:Georgia,'Times New Roman',serif;color:var(--ink);background:var(--paper);margin:0;line-height:1.5}
main{max-width:920px;margin:0 auto;padding:40px 32px 64px}
h1{font-size:30px;margin:0 0 6px;color:var(--accent)}
h2{font-size:20px;margin:34px 0 10px;color:var(--accent);border-bottom:2px solid var(--line);padding-bottom:4px}
h3{font-size:16px;margin:20px 0 6px}
p{margin:6px 0}
.cover{text-align:center;padding:36px 0 26px;border-bottom:3px double var(--line)}
.cover img{max-width:200px;max-height:120px;margin-bottom:18px}
.sub{color:var(--soft)} .faint{color:var(--faint);font-size:13px}
.conf{font-style:italic;color:var(--faint);margin-top:12px}
table{border-collapse:collapse;width:100%;margin:8px 0 4px;font-size:13.5px}
th,td{border:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top;overflow-wrap:anywhere}
th{background:#3E6B72;color:#fff;font-family:Arial,Helvetica,sans-serif;font-size:12px}
dl{display:grid;grid-template-columns:200px 1fr;gap:4px 14px;margin:6px 0}
dt{font-weight:bold} dd{margin:0;overflow-wrap:anywhere}
.tag{display:inline-block;font-family:Arial,Helvetica,sans-serif;font-size:11px;font-weight:bold;padding:1px 7px;border-radius:4px;color:#fff;white-space:nowrap}
.pre{white-space:pre-wrap}
.mono{font-family:'Courier New',monospace;font-size:12px}
.finding{border:1px solid var(--line);border-radius:6px;padding:12px 16px;margin:12px 0;page-break-inside:avoid}
.note{background:#F7F3EB;border-left:4px solid var(--accent);padding:8px 12px;margin:10px 0;font-size:13.5px}
footer{margin-top:40px;border-top:1px solid var(--line);padding-top:10px;text-align:center}
@media print{main{padding:0} h2{page-break-after:avoid}}
"""


def _e(v) -> str:
    """Escape one untrusted value for HTML text and attribute contexts."""
    return html.escape("—" if v is None or v == "" else str(v), quote=True)


def _join(v) -> str:
    if isinstance(v, list):
        return ", ".join(str(x) for x in v) or "—"
    return "—" if v is None or v == "" else str(v)


def _tag(label: str, color: str) -> str:
    color = color if _HEX6.match(color) else "79806F"
    return f'<span class="tag" style="background:#{color}">{_e(label)}</span>'


def _result_tag(result) -> str:
    return _tag(_RESULT_LABEL.get(result, str(result or "—")), _RESULT_COLOR.get(result, "79806F"))


def _cov_tag(status) -> str:
    if status is None:
        return "—"
    return _tag(_COV_LABEL.get(status, str(status)), _COV_COLOR.get(status, "79806F"))


def _table(head: list[str], rows: list[list[str]]) -> str:
    """``rows`` hold already-escaped cell HTML."""
    out = ["<table><thead><tr>", *(f"<th>{_e(h)}</th>" for h in head), "</tr></thead><tbody>"]
    for r in rows:
        out.append("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>")
    out.append("</tbody></table>")
    return "".join(out)


def _dl(pairs) -> str:
    return "<dl>" + "".join(f"<dt>{_e(k)}</dt><dd>{_e(_join(v))}</dd>" for k, v in pairs) + "</dl>"


def to_html(ctx: dict) -> str:
    eng, roe = ctx["engagement"], ctx["roe"]
    det = ctx.get("detection")
    o: list[str] = []
    title = eng.get("name") or "Engagement report"
    o.append("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">")
    o.append(f'<meta http-equiv="Content-Security-Policy" content="{_e(CSP)}">')
    o.append('<meta name="viewport" content="width=device-width, initial-scale=1">')
    o.append('<meta name="referrer" content="no-referrer">')
    o.append(f"<title>{_e(title)} — Engagement report</title>")
    o.append("<style>" + _CSS.replace("#ACCENT", "#" + ctx["accent"]) + "</style></head><body><main>")

    o.append('<section class="cover">')
    logo = ctx.get("logo_data_uri")
    if isinstance(logo, str) and _DATA_IMG.match(logo):
        o.append(f'<img alt="" src="{_e(logo)}">')
    o.append(f"<h1>{_e(title)}</h1><p class=\"sub\">Engagement report</p>")
    o.append(f"<p>Client: {_e(eng.get('client'))} · Prepared by: {_e(ctx.get('org_name'))}</p>")
    o.append(f"<p class=\"faint\">Generated {_e(_when(ctx['generated_at']))}</p>")
    o.append(f"<p class=\"conf\">{_e(ctx['confidentiality'])} — record of an authorised "
             "assessment.</p></section>")

    o.append("<h2>Overview</h2>")
    o.append(_dl([("Client", eng.get("client")), ("Authorisation", eng.get("authorization_ref")),
                  ("Objective", _lbl(eng.get("objective"))), ("Box type", _lbl(eng.get("box_type"))),
                  ("Status", _lbl(eng.get("status")))]))
    rc, sc = ctx["result_counts"], ctx["severity_counts"]
    o.append(f"<p>{len(ctx['steps'])} planned step(s): {rc.get('succeeded', 0)} succeeded, "
             f"{rc.get('attempted', 0)} attempted, {rc.get('stopped', 0)} stopped, "
             f"{rc.get('planned', 0)} not carried out. {len(ctx['findings'])} finding(s) recorded.</p>")
    o.append(_table(["Severity", "Findings"],
                    [[_tag(_SEV_LABEL[s], _SEVERITY_COLOR[s]), _e(sc[s])]
                     for s in ("critical", "high", "medium", "low", "informational")]))

    o.append("<h2>Rules of engagement</h2>")
    o.append(_dl([("In-scope platforms", roe.get("scope_platforms")),
                  ("In-scope targets", roe.get("in_scope_targets")),
                  ("Out of scope", roe.get("out_of_scope")),
                  ("Restrictions", roe.get("restrictions")),
                  ("Forbidden techniques", roe.get("forbidden_technique_ids")),
                  ("Time budget (hours)", roe.get("time_budget_hours"))]))
    if roe.get("roe_notes"):
        o.append(f"<h3>Notes</h3><p class=\"pre\">{_e(roe['roe_notes'])}</p>")

    o.append("<h2>Plan</h2>")
    if ctx["steps"]:
        head = ["#", "Technique", "Step", "Tactic", "Result"] + (["Detection"] if det else [])
        rows = []
        for s in ctx["steps"]:
            row = [_e(s["step"]), f'<span class="mono">{_e(s["technique_id"])}</span>',
                   _e(s["name"]), _e(s["tactic_name"]), _result_tag(s["result"])]
            if det:
                row.append(_cov_tag(s["detection"]))
            rows.append(row)
        o.append(_table(head, rows))
    else:
        o.append("<p>No plan was saved for this engagement.</p>")

    o.append("<h2>Timeline</h2>")
    if ctx["timeline"]:
        rows = []
        for t in ctx["timeline"]:
            what = f'<span class="mono">{_e(t["technique_id"])}</span>'
            if t["technique_name"]:
                what += " " + _e(t["technique_name"])
            if t["step"]:
                what = f"Step {_e(t['step'])} · " + what
            detail = f'<div class="pre">{_e(t["notes"])}</div>' if t["notes"] else ""
            if t["evidence_ref"]:
                detail += f'<div class="faint">Evidence: {_e(t["evidence_ref"])}'
                if t["evidence_sha256"]:
                    detail += f' · <span class="mono">sha256 {_e(t["evidence_sha256"])}</span>'
                detail += "</div>"
            if t["corrects_earlier"]:
                detail += '<div class="faint">Corrects an earlier entry.</div>'
            rows.append([f'<span class="mono">{_e(_when(t["at"]))}</span>', what,
                         _e(t["target"]), _result_tag(t["outcome"]), _e(t["operator"]),
                         detail or "—"])
        o.append(_table(["When", "Step", "Target", "Outcome", "Operator", "Notes and evidence"], rows))
        extra = []
        if ctx["timeline_total"] > len(ctx["timeline"]):
            extra.append(f"Showing the first {len(ctx['timeline'])} of {ctx['timeline_total']} entries.")
        if ctx["timeline_superseded"]:
            extra.append(f"{ctx['timeline_superseded']} superseded entr"
                         f"{'y is' if ctx['timeline_superseded'] == 1 else 'ies are'} kept in the "
                         "engagement log and not shown here.")
        if extra:
            o.append(f"<p class=\"faint\">{_e(' '.join(extra))}</p>")
    else:
        o.append("<p>No engagement log entries were recorded.</p>")

    o.append("<h2>ATT&amp;CK summary</h2>")
    o.append(f"<p class=\"faint\">MITRE ATT&amp;CK Enterprise v{_e(ctx['attack']['attack_version'])} · "
             f"{_e(ctx['attack']['techniques'])} technique(s)</p>")
    if ctx["attack"]["by_tactic"]:
        head = ["Tactic", "Technique", "Name", "Result", "Findings"] + (["Detection"] if det else [])
        rows = []
        for tac in ctx["attack"]["by_tactic"]:
            for t in tac["techniques"]:
                row = [_e(tac["name"]), f'<span class="mono">{_e(t["technique_id"])}</span>',
                       _e(t["name"]), _result_tag(t["result"]), _e(t["findings"] or "—")]
                if det:
                    row.append(_cov_tag(t["detection"]))
                rows.append(row)
        o.append(_table(head, rows))
    else:
        o.append("<p>No techniques were planned or cited.</p>")

    if det:
        o.append("<h2>Detection picture</h2>")
        pc = det["plan_counts"]
        o.append(f"<p>Of the plan's {len(ctx['steps'])} step(s): {pc.get('detected', 0)} likely "
                 f"detected, {pc.get('partial', 0)} partly detected, {pc.get('missed', 0)} in a "
                 f"blind spot, {pc.get('none', 0)} with no data.</p>")
        o.append(f"<div class=\"note\">{_e(det.get('interpretation_note'))} "
                 f"Coverage layer: {_e(det.get('layer_name'))}, imported "
                 f"{_e(_when(det.get('imported_at')))}.</div>")
        if det["succeeded_unseen"]:
            o.append("<h3>Succeeded where the defenders are blind</h3>")
            o.append(_table(["#", "Technique", "Step"], [
                [_e(s["step"]), f'<span class="mono">{_e(s["technique_id"])}</span>', _e(s["name"])]
                for s in det["succeeded_unseen"]]))
        if det["blind_spots_tested"]:
            o.append("<h3>Blind spots the plan tested</h3>")
            o.append(_table(["#", "Technique", "Step", "Result"], [
                [_e(s["step"]), f'<span class="mono">{_e(s["technique_id"])}</span>', _e(s["name"]),
                 _result_tag(s["result"])] for s in det["blind_spots_tested"]]))
        if det["blind_spots_untested"]:
            o.append("<h3>Blind spots not tested in this engagement</h3>")
            o.append(_table(["Technique", "Name"], [
                [f'<span class="mono">{_e(b.get("technique_id"))}</span>', _e(b.get("name"))]
                for b in det["blind_spots_untested"]]))
            more = det["blind_spots_untested_total"] - len(det["blind_spots_untested"])
            if more > 0:
                o.append(f"<p class=\"faint\">…and {_e(more)} more.</p>")

    o.append("<h2>Findings</h2>")
    for line in ctx.get("scope_notes") or []:
        o.append(f"<div class=\"note\">{_e(line)}</div>")
    if not ctx["findings"]:
        o.append("<p>No findings recorded.</p>")
    for i, f in enumerate(ctx["findings"], 1):
        sev = f.get("severity")
        o.append('<div class="finding">')
        o.append(f"<h3>{i}. {_e(f.get('title') or 'Untitled')} "
                 f"{_tag(_SEV_LABEL.get(sev, 'Unrated'), _SEVERITY_COLOR.get(sev, '79806F'))}</h3>")
        pairs = [("CWE", f.get("cwe")), ("Affected assets", f.get("affected_assets")),
                 ("Status", _lbl(f.get("status")))]
        if f.get("cvss_score") is not None:
            pairs.append(("CVSS", f"{f.get('cvss_score')} {f.get('cvss_vector') or ''}".strip()))
        if f.get("technique_ids"):
            pairs.append(("ATT&CK techniques", f.get("technique_ids")))
        o.append(_dl(pairs))
        for label, key in (("Description", "description"), ("Impact", "impact"),
                           ("Reproduction", "reproduction"), ("Remediation", "remediation")):
            if f.get(key):
                o.append(f"<h3>{label}</h3><p class=\"pre\">{_e(f[key])}</p>")
        if f.get("references"):
            o.append(f"<p class=\"faint\">References: {_e(_join(f['references']))}</p>")
        ev = f.get("evidence") or []
        if ev:
            shown = "; ".join(f"{x.get('filename', '?')} (sha256 {str(x.get('sha256', ''))[:12]}…)"
                              for x in ev)
            o.append(f"<p class=\"faint\">Evidence: {_e(shown)}</p>")
        o.append("</div>")

    o.append("<footer class=\"faint\">")
    if ctx.get("footer"):
        o.append(f"<p>{_e(ctx['footer'])}</p>")
    o.append("<p>Compiled by Siege Tower from the engagement record. Planning and "
             "documentation only.</p></footer></main></body></html>")
    return "".join(o)


# ── PDF ───────────────────────────────────────────────────────────

def _clip(text, chars: int = 1200, lines: int = 25) -> str:
    """A table cell cannot be taller than a page, so long notes are cut in the
    PDF timeline (the HTML report and the log itself keep the full text)."""
    text = str(text)
    kept = "\n".join(text.splitlines()[:lines])[:chars]
    return kept if kept == text else kept.rstrip() + " … (cut; full text in the engagement log)"


def to_pdf(ctx: dict) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import inch
    from reportlab.platypus import (
        Image, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle,
    )
    from xml.sax.saxutils import escape
    # As in report_export: paragraph markup must never make the server fetch.
    from reportlab import rl_config
    rl_config.trustedHosts = ["siege-tower.invalid"]
    rl_config.trustedSchemes = ["data"]

    eng, roe, det = ctx["engagement"], ctx["roe"], ctx.get("detection")
    accent = colors.HexColor("#" + ctx["accent"])
    styles = getSampleStyleSheet()
    body = styles["BodyText"]
    h1 = ParagraphStyle("er-h1", parent=styles["Heading1"], textColor=accent)
    h2 = ParagraphStyle("er-h2", parent=styles["Heading2"])
    center = ParagraphStyle("er-center", parent=body, alignment=TA_CENTER)
    cell = ParagraphStyle("er-cell", parent=body, fontSize=8, leading=10)
    head = ParagraphStyle("er-head", parent=cell, textColor=colors.white, fontName="Helvetica-Bold")
    cover = ParagraphStyle("er-cover", parent=styles["Title"], fontSize=26, spaceAfter=12,
                           textColor=accent)

    def esc(v) -> str:
        return escape("—" if v is None or v == "" else str(v))

    def pre(v) -> str:
        return esc(v).replace("\n", "<br/>")

    def colored(label, color) -> str:
        color = color if _HEX6.match(color) else "79806F"
        return f'<font color="#{color}"><b>{esc(label)}</b></font>'

    def result(r) -> str:
        return colored(_RESULT_LABEL.get(r, str(r or "—")), _RESULT_COLOR.get(r, "79806F"))

    def cov(s) -> str:
        return "—" if s is None else colored(_COV_LABEL.get(s, str(s)), _COV_COLOR.get(s, "79806F"))

    def table(header, rows, widths):
        """``rows`` hold already-escaped paragraph markup."""
        data = [[Paragraph(esc(h), head) for h in header]]
        data += [[Paragraph(c, cell) for c in r] for r in rows]
        t = Table(data, colWidths=[w * inch for w in widths], repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#" + _TEAL)),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        return t

    def kv(k, v):
        return Paragraph(f"<b>{esc(k)}:</b> {esc(_join(v))}", body)

    story: list = []
    logo = _logo_bytes({"logo_data_uri": ctx.get("logo_data_uri")})
    story.append(Spacer(1, 1.0 * inch))
    if logo:
        try:
            img = Image(io.BytesIO(logo))
            ratio = (img.imageHeight / img.imageWidth) if img.imageWidth else 1
            img.drawWidth, img.drawHeight = 1.8 * inch, 1.8 * inch * ratio
            img.hAlign = "CENTER"
            story += [img, Spacer(1, 0.35 * inch)]
        except Exception:
            pass
    story.append(Paragraph(esc(eng.get("name") or "Engagement report"), cover))
    story.append(Paragraph("Engagement report", center))
    story.append(Spacer(1, 0.3 * inch))
    story.append(Paragraph(
        f"Client: {esc(eng.get('client'))} &nbsp;·&nbsp; Prepared by: {esc(ctx.get('org_name'))}",
        center))
    story.append(Paragraph(f"Generated {esc(_when(ctx['generated_at']))}", center))
    story.append(Spacer(1, 0.3 * inch))
    story.append(Paragraph(
        f"<i>{esc(ctx['confidentiality'])} — record of an authorised assessment.</i>", center))
    story.append(PageBreak())

    story.append(Paragraph("Overview", h1))
    for k, v in (("Client", eng.get("client")), ("Authorisation", eng.get("authorization_ref")),
                 ("Objective", _lbl(eng.get("objective"))), ("Box type", _lbl(eng.get("box_type"))),
                 ("Status", _lbl(eng.get("status")))):
        story.append(kv(k, v))
    rc, sc = ctx["result_counts"], ctx["severity_counts"]
    story.append(Paragraph(esc(
        f"{len(ctx['steps'])} planned step(s): {rc.get('succeeded', 0)} succeeded, "
        f"{rc.get('attempted', 0)} attempted, {rc.get('stopped', 0)} stopped, "
        f"{rc.get('planned', 0)} not carried out. {len(ctx['findings'])} finding(s) recorded."), body))
    story.append(Spacer(1, 6))
    story.append(table(["Severity", "Findings"],
                       [[colored(_SEV_LABEL[s], _SEVERITY_COLOR[s]), esc(sc[s])]
                        for s in ("critical", "high", "medium", "low", "informational")],
                       [2.5, 1.0]))

    story.append(Paragraph("Rules of engagement", h1))
    for k, v in (("In-scope platforms", roe.get("scope_platforms")),
                 ("In-scope targets", roe.get("in_scope_targets")),
                 ("Out of scope", roe.get("out_of_scope")),
                 ("Restrictions", roe.get("restrictions")),
                 ("Forbidden techniques", roe.get("forbidden_technique_ids")),
                 ("Time budget (hours)", roe.get("time_budget_hours"))):
        story.append(kv(k, v))
    if roe.get("roe_notes"):
        story.append(Paragraph(f"<b>Notes:</b> {pre(roe['roe_notes'])}", body))

    story.append(Paragraph("Plan", h1))
    if ctx["steps"]:
        rows = []
        for s in ctx["steps"]:
            row = [esc(s["step"]), esc(s["technique_id"]), esc(s["name"]),
                   esc(s["tactic_name"]), result(s["result"])]
            if det:
                row.append(cov(s["detection"]))
            rows.append(row)
        story.append(table(["#", "Technique", "Step", "Tactic", "Result"] + (["Detection"] if det else []),
                           rows, [0.35, 0.8, 2.35, 1.3, 0.85] + ([1.0] if det else [])))
    else:
        story.append(Paragraph("No plan was saved for this engagement.", body))

    story.append(Paragraph("Timeline", h1))
    if ctx["timeline"]:
        rows = []
        for t in ctx["timeline"]:
            what = f"{esc(t['technique_id'])} {esc(t['technique_name'] or '')}"
            if t["step"]:
                what = f"Step {esc(t['step'])} · " + what
            detail = pre(_clip(t["notes"])) if t["notes"] else ""
            if t["evidence_ref"]:
                detail += ("<br/>" if detail else "") + f"<i>Evidence: {esc(t['evidence_ref'])}"
                if t["evidence_sha256"]:
                    detail += f" · sha256 {esc(t['evidence_sha256'])}"
                detail += "</i>"
            if t["corrects_earlier"]:
                detail += ("<br/>" if detail else "") + "<i>Corrects an earlier entry.</i>"
            rows.append([esc(_when(t["at"])), what, esc(t["target"]), result(t["outcome"]),
                         esc(t["operator"]), detail or "—"])
        story.append(table(["When", "Step", "Target", "Outcome", "Operator", "Notes and evidence"],
                           rows, [0.95, 1.3, 1.25, 0.85, 0.7, 1.65]))
        extra = []
        if ctx["timeline_total"] > len(ctx["timeline"]):
            extra.append(f"Showing the first {len(ctx['timeline'])} of {ctx['timeline_total']} entries.")
        if ctx["timeline_superseded"]:
            extra.append(f"{ctx['timeline_superseded']} superseded entr"
                         f"{'y is' if ctx['timeline_superseded'] == 1 else 'ies are'} kept in the "
                         "engagement log and not shown here.")
        if extra:
            story.append(Paragraph(f"<i>{esc(' '.join(extra))}</i>", body))
    else:
        story.append(Paragraph("No engagement log entries were recorded.", body))

    story.append(Paragraph("ATT&amp;CK summary", h1))
    story.append(Paragraph(esc(
        f"MITRE ATT&CK Enterprise v{ctx['attack']['attack_version']} · "
        f"{ctx['attack']['techniques']} technique(s)"), body))
    if ctx["attack"]["by_tactic"]:
        rows = []
        for tac in ctx["attack"]["by_tactic"]:
            for t in tac["techniques"]:
                row = [esc(tac["name"]), esc(t["technique_id"]), esc(t["name"]),
                       result(t["result"]), esc(t["findings"] or "—")]
                if det:
                    row.append(cov(t["detection"]))
                rows.append(row)
        story.append(table(["Tactic", "Technique", "Name", "Result", "Findings"]
                           + (["Detection"] if det else []),
                           rows, [1.25, 0.75, 2.2, 0.85, 0.7] + ([1.05] if det else [])))
    else:
        story.append(Paragraph("No techniques were planned or cited.", body))

    if det:
        story.append(Paragraph("Detection picture", h1))
        pc = det["plan_counts"]
        story.append(Paragraph(esc(
            f"Of the plan's {len(ctx['steps'])} step(s): {pc.get('detected', 0)} likely detected, "
            f"{pc.get('partial', 0)} partly detected, {pc.get('missed', 0)} in a blind spot, "
            f"{pc.get('none', 0)} with no data."), body))
        story.append(Paragraph(
            f"<i>{esc(det.get('interpretation_note'))} Coverage layer: {esc(det.get('layer_name'))}, "
            f"imported {esc(_when(det.get('imported_at')))}.</i>", body))
        if det["succeeded_unseen"]:
            story.append(Paragraph("Succeeded where the defenders are blind", h2))
            story.append(table(["#", "Technique", "Step"],
                               [[esc(s["step"]), esc(s["technique_id"]), esc(s["name"])]
                                for s in det["succeeded_unseen"]], [0.4, 1.0, 5.2]))
        if det["blind_spots_tested"]:
            story.append(Paragraph("Blind spots the plan tested", h2))
            story.append(table(["#", "Technique", "Step", "Result"],
                               [[esc(s["step"]), esc(s["technique_id"]), esc(s["name"]),
                                 result(s["result"])] for s in det["blind_spots_tested"]],
                               [0.4, 1.0, 4.2, 1.0]))
        if det["blind_spots_untested"]:
            story.append(Paragraph("Blind spots not tested in this engagement", h2))
            story.append(table(["Technique", "Name"],
                               [[esc(b.get("technique_id")), esc(b.get("name"))]
                                for b in det["blind_spots_untested"]], [1.2, 5.4]))
            more = det["blind_spots_untested_total"] - len(det["blind_spots_untested"])
            if more > 0:
                story.append(Paragraph(f"<i>…and {esc(more)} more.</i>", body))

    story.append(Paragraph("Findings", h1))
    for line in ctx.get("scope_notes") or []:
        story.append(Paragraph(f"<i>{esc(line)}</i>", body))
    if not ctx["findings"]:
        story.append(Paragraph("No findings recorded.", body))
    for i, f in enumerate(ctx["findings"], 1):
        sev = f.get("severity")
        story.append(Paragraph(
            f"{i}. {colored('[' + _SEV_LABEL.get(sev, 'Unrated') + ']', _SEVERITY_COLOR.get(sev, '79806F'))} "
            f"{esc(f.get('title') or 'Untitled')}", h2))
        story.append(kv("CWE", f.get("cwe")))
        story.append(kv("Affected assets", f.get("affected_assets")))
        story.append(kv("Status", _lbl(f.get("status"))))
        if f.get("cvss_score") is not None:
            story.append(kv("CVSS", f"{f.get('cvss_score')} {f.get('cvss_vector') or ''}".strip()))
        if f.get("technique_ids"):
            story.append(kv("ATT&CK techniques", f.get("technique_ids")))
        for label, key in (("Description", "description"), ("Impact", "impact"),
                           ("Reproduction", "reproduction"), ("Remediation", "remediation")):
            if f.get(key):
                story.append(Paragraph(f"<b>{label}:</b> {pre(f[key])}", body))
        if f.get("references"):
            story.append(kv("References", f.get("references")))
        ev = f.get("evidence") or []
        if ev:
            story.append(kv("Evidence", "; ".join(
                f"{x.get('filename', '?')} (sha256 {str(x.get('sha256', ''))[:12]}…)" for x in ev)))
        story.append(Spacer(1, 6))

    story.append(Spacer(1, 0.3 * inch))
    if ctx.get("footer"):
        story.append(Paragraph(f"<i>{esc(ctx['footer'])}</i>", center))
    story.append(Paragraph(
        "<i>Compiled by Siege Tower from the engagement record. Planning and documentation "
        "only.</i>", center))

    buf = io.BytesIO()
    SimpleDocTemplate(buf, pagesize=letter, leftMargin=0.9 * inch, rightMargin=0.9 * inch,
                      topMargin=0.9 * inch, bottomMargin=0.8 * inch,
                      title="Engagement report").build(story)
    return buf.getvalue()
