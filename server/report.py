"""
Engagement report compiler for the standalone app.

Compiles the report from a stored engagement (its ROE, the built plan, and the
per-step documentation) into a structured dict and Markdown. Pure and
side-effect free — it reformats what the team entered; it runs nothing and
reads no client systems.
"""
from __future__ import annotations

from datetime import datetime

from siege_tower import attack_index

_RESOLVED = {"succeeded", "fell_back", "failed", "blocked", "skipped"}
_TACTIC_LABEL = {
    "reconnaissance": "Reconnaissance", "initial-access": "Initial Access",
    "execution": "Execution", "persistence": "Persistence",
    "privilege-escalation": "Privilege Escalation", "credential-access": "Credential Access",
    "discovery": "Discovery", "lateral-movement": "Lateral Movement",
    "collection": "Collection", "command-and-control": "C2",
    "exfiltration": "Exfiltration", "impact": "Impact",
    "resource-development": "Resource Development", "stealth": "Stealth",
    "defense-impairment": "Defense Impairment", "defense-evasion": "Defense Evasion",
}
_OUTCOME_LABEL = {
    "attempted": "Attempted", "succeeded": "Succeeded", "fell_back": "Fell back",
    "failed": "Failed", "blocked": "Blocked", "skipped": "Skipped", "not_started": "Not started",
}


def build_report(eng: dict, pb: dict) -> dict:
    plan = eng.get("plan", [])
    logs = eng.get("logs", {})
    steps = []
    worked = 0
    exercised, succeeded, operators = set(), set(), set()
    by_outcome: dict[str, int] = {}
    for i, slot in enumerate(plan):
        tid = slot.get("tid")
        attack_name = attack_index.technique_name(tid) if isinstance(tid, str) else None
        p = pb.get(tid, {"name": attack_name or tid, "tactic": ""})
        log = logs.get(slot.get("uid"), {}) or {}
        oc = log.get("outcome") or "not_started"
        by_outcome[oc] = by_outcome.get(oc, 0) + 1
        if oc in _RESOLVED and oc != "skipped":
            worked += 1
        if tid:
            exercised.add(tid)
            if oc in ("succeeded", "fell_back"):
                succeeded.add(tid)
        if log.get("operator"):
            operators.add(log["operator"])
        steps.append({
            "index": i, "technique_id": tid, "name": p.get("name"),
            "attack_name": attack_name,
            "tactic": p.get("tactic"), "outcome": oc,
            "operator": log.get("operator", ""), "notes": log.get("notes", ""),
            "evidence": log.get("evidence", []), "targets": log.get("targets", []),
            "started_at": log.get("startedAt"), "completed_at": log.get("completedAt"),
        })
    total = len(plan)
    return {
        "generated_at": datetime.utcnow().isoformat(),
        "engagement": {k: eng.get(k) for k in (
            "id", "name", "client", "authorization_ref", "objective", "box_type", "status")},
        "roe": {k: eng.get(k) for k in (
            "scope_platforms", "in_scope_targets", "out_of_scope", "restrictions",
            "forbidden_technique_ids", "roe_notes", "time_budget_hours")},
        "ai_plan_notes": _plan_notes(eng, pb),
        "coverage": {
            "total_steps": total, "steps_worked": worked,
            "coverage_pct": round(100.0 * worked / total, 1) if total else 0.0,
        },
        "summary": {
            "by_outcome": by_outcome,
            "techniques_exercised": sorted(exercised),
            "techniques_succeeded": sorted(succeeded),
            "operators": sorted(operators),
        },
        "steps": steps,
    }


def _plan_notes(eng: dict, pb: dict) -> dict | None:
    """AI-drafted plan notes the team chose to keep, re-checked against the
    current plan so a note can only ever refer to one of its techniques."""
    notes = eng.get("ai_plan_notes") or {}
    plan = eng.get("plan", [])
    index = {s.get("uid"): i for i, s in enumerate(plan)}
    tids = {s.get("tid") for s in plan}
    steps = [{"step": index[s["uid"]] + 1, "tid": s["tid"],
              "name": pb.get(s["tid"], {}).get("name"), "rationale": s.get("rationale")}
             for s in notes.get("steps") or []
             if s.get("uid") in index and plan[index[s["uid"]]].get("tid") == s.get("tid")]
    dets = [{"technique_id": d["technique_id"],
             "name": pb.get(d["technique_id"], {}).get("name"),
             "telemetry": d.get("telemetry") or [], "detections": d.get("detections") or []}
            for d in notes.get("detections") or [] if d.get("technique_id") in tids]
    if not steps and not dets:
        return None
    return {"steps": sorted(steps, key=lambda s: s["step"]), "detections": dets,
            "generated_at": notes.get("generated_at"), "model": notes.get("model")}


def render_markdown(rep: dict) -> str:
    e, roe, cov = rep["engagement"], rep["roe"], rep["coverage"]
    out = [f"# Engagement Report — {e.get('name') or 'Untitled'}", "",
           f"*Generated {(rep.get('generated_at') or '')[:16].replace('T', ' ')} · Siege Tower*", "",
           "> Authorized red-team assessment record. Planning and documentation only.", "",
           "## Overview", ""]
    out += [f"- **Client:** {e.get('client') or '—'}",
            f"- **Authorization:** {e.get('authorization_ref') or '—'}",
            f"- **Objective:** {_lbl(e.get('objective'))}",
            f"- **Box type:** {_lbl(e.get('box_type'))}",
            f"- **Status:** {_lbl(e.get('status'))}", "",
            "## Rules of engagement", "",
            f"- **In-scope platforms:** {_join(roe.get('scope_platforms'))}",
            f"- **In-scope targets:** {_join(roe.get('in_scope_targets'))}",
            f"- **Out of scope:** {_join(roe.get('out_of_scope'))}",
            f"- **Forbidden techniques:** {_join(roe.get('forbidden_technique_ids'))}",
            f"- **Restrictions:** {_join(roe.get('restrictions')) or 'None'}",
            f"- **Time budget:** {roe.get('time_budget_hours') or '—'} h",
            *([f"- **RoE notes:** {roe.get('roe_notes')}"] if roe.get("roe_notes") else []), "",
            "## Execution coverage", "",
            f"- **Coverage:** {cov['coverage_pct']}% ({cov['steps_worked']} of {cov['total_steps']} steps worked)"]
    bo = rep["summary"]["by_outcome"]
    if bo:
        out.append(f"- **By outcome:** " + ", ".join(f"{_lbl(k)}: {v}" for k, v in sorted(bo.items())))
    # Say so when findings on out-of-scope assets were held back or included.
    for line in (rep.get("scope") or {}).get("notes") or []:
        out.append(f"- **Scope:** {line}")
    findings = rep.get("findings") or []
    if findings:
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
        findings = sorted(findings, key=lambda f: (order.get(f.get("severity"), 5),
                                                   str(f.get("title") or "")))
        out += ["", "## Findings", ""]
        for i, f in enumerate(findings, 1):
            sev = _lbl(f.get("severity"))
            cvss = f.get("cvss_score")
            head = f"### {i}. {f.get('title') or 'Untitled'} — {sev}"
            if cvss is not None:
                head += f" (CVSS {cvss})"
            out.append(head)
            drafted = [k for k in ("description", "impact", "remediation")
                       if k in (f.get("ai_drafted_fields") or [])]
            if drafted:
                out.append("- *AI-drafted (not yet edited): "
                           + ", ".join(k.title() for k in drafted) + "*")
            for label, key in (("Status", "status"), ("Affected assets", "affected_assets"),
                               ("Description", "description"), ("Impact", "impact"),
                               ("Reproduction", "reproduction"), ("Remediation", "remediation"),
                               ("ATT&CK", "technique_ids"), ("References", "references")):
                v = f.get(key)
                if not v:
                    continue
                shown = _join(v) if isinstance(v, list) else v
                out.append(f"- **{label}:** {shown}")
            ev = f.get("evidence") or []
            if ev:
                out.append("- **Evidence:** " + _join(
                    [f"{e.get('filename','?')} (sha256 {str(e.get('sha256',''))[:12]}…)" for e in ev]))
            out.append("")

    notes = rep.get("ai_plan_notes")
    if notes:
        out += ["", "## Plan rationale and detection notes (AI-drafted)", "",
                "*Drafted by an AI assistant and kept by the team; review before relying on it.*", ""]
        for s in notes.get("steps") or []:
            out.append(f"- **Step {s['step']} · {s['tid']} {s.get('name') or ''}:** {s.get('rationale')}")
        for d in notes.get("detections") or []:
            out.append(f"- **Detection · {d['technique_id']} {d.get('name') or ''}**")
            if d.get("telemetry"):
                out.append(f"  - Telemetry: {'; '.join(map(str, d['telemetry']))}")
            if d.get("detections"):
                out.append(f"  - Detections: {'; '.join(map(str, d['detections']))}")

    out += ["", "## Execution log", ""]
    if not rep["steps"]:
        out.append("_No steps documented._")
    for s in rep["steps"]:
        when = (s.get("started_at") or "")[:16].replace("T", " ")
        out.append(f"### {s['index']+1}. {s['name']} — {_lbl(s['outcome'])}")
        meta = [_tech_label(s), _TACTIC_LABEL.get(s['tactic'], s['tactic'])]
        if s.get("operator"):
            meta.append(f"operator {s['operator']}")
        if when:
            meta.append(when)
        out.append("*" + " · ".join(meta) + "*")
        if s.get("notes"):
            out += ["", s["notes"]]
        if s.get("evidence"):
            out.append(f"*Evidence:* {_join(s['evidence'])}")
        out.append("")
    return "\n".join(out)


def _tech_label(s: dict) -> str:
    """'T1190 Exploit Public-Facing Application' — the ID plus the official
    ATT&CK name when the index knows it and it adds something to the title."""
    tid = str(s.get("technique_id") or "")
    name = s.get("attack_name")
    if name and name != s.get("name"):
        return f"{tid} {name}".strip()
    return tid


def _lbl(v):
    return str(v).replace("_", " ").replace("-", " ").title() if v else "—"


def _join(v):
    return ", ".join(str(x) for x in (v or [])) or "—"
