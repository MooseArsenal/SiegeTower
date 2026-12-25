"""A sample engagement, so a new install can see a finished one before planning.

Siege Tower's records are evidence of what a team did under an authorization,
so a made-up engagement must never sit among them. This one is kept apart:

  - it is never written to the database, so it is not in the engagement
    list, has no findings or evidence, and cannot be reported on or shared;
  - it has no id, and the page refuses to save while it is open;
  - it is marked `sample: true`, and its client, hosts and addresses are
    made up, using names and ranges reserved for documentation.

The plan uses real playbook entries, so every step shows the playbook's own
guidance. The outcomes and notes are written by hand to show each kind of
result: a step that worked, one that was blocked, one that failed and one
that was skipped.
"""
from __future__ import annotations

OPERATOR = "sample operator"

# (technique id, outcome, targets, evidence, started, completed, notes)
_STEPS = [
    ("T1087", "succeeded", ["corp.example"], ["bloodhound-collection.zip"],
     "2026-01-12 09:10", "2026-01-12 10:25",
     "Collected the directory with the provided domain user. One path stood out: the "
     "service account svc-backup can be roasted and holds replication rights on the domain."),
    ("T1649", "blocked", ["ca01.corp.example"], ["certipy-find.txt"],
     "2026-01-12 10:40", "2026-01-12 11:30",
     "No template lets a low-privilege user supply the subject name, and enrolment on the "
     "one loose template needs manager approval. Recorded as a control that held."),
    ("T1558.003", "succeeded", ["svc-backup"], ["tgs-svc-backup.hash", "crack-log.txt"],
     "2026-01-12 11:45", "2026-01-12 14:05",
     "Requested a service ticket for svc-backup and cracked it offline in under two hours. "
     "The password was a dictionary word with a year. One ticket request only, to stay quiet."),
    ("T1552", "failed", ["fs01.corp.example"], [],
     "2026-01-12 14:20", "2026-01-12 15:00",
     "Searched SYSVOL and the readable shares for stored passwords. Nothing usable: no "
     "Group Policy Preferences passwords and no scripts with credentials."),
    ("T1003.006", "succeeded", ["dc01.corp.example"], ["dcsync-krbtgt-redacted.txt"],
     "2026-01-13 09:05", "2026-01-13 09:20",
     "Used svc-backup's replication rights to request one account's secrets from the "
     "domain controller. Objective reached. Stopped at one account, per the rules."),
    ("T1021.002", "skipped", [], [], None, None,
     "Not needed once replication rights were proven, and moving laterally to the domain "
     "controller would have added noise the rules asked us to avoid."),
]


def build() -> dict:
    """The sample in the shape of a saved engagement, minus an id."""
    plan, logs = [], {}
    for number, (tid, outcome, targets, evidence, started, completed, notes) in enumerate(_STEPS, start=1):
        uid = f"s{number}"
        plan.append({"uid": uid, "tid": tid})
        logs[uid] = {"outcome": outcome, "operator": OPERATOR, "notes": notes,
                     "evidence": list(evidence), "targets": list(targets),
                     "startedAt": started, "completedAt": completed}
    return {
        "sample": True,
        "notice": ("Sample engagement. The client, hosts and results are made up for "
                   "illustration. It is not saved, cannot be saved, and does not appear "
                   "in your engagement history."),
        "id": None,
        "name": "Sample: internal assessment",
        "client": "Example Corp (made up)",
        "authorization_ref": "SAMPLE-0000 (not a real authorization)",
        "objective": "domain_admin", "box_type": "grey", "status": "complete",
        "scope_platforms": ["windows", "active_directory", "network"],
        "restrictions": ["stealth_required", "no_phishing"],
        "in_scope_targets": ["corp.example", "192.0.2.0/24"],
        "out_of_scope": ["mail.corp.example"],
        "forbidden_technique_ids": ["T1486"],
        "roe_notes": "Sample rules: prove a path to domain admin from a standard domain "
                     "user, without phishing, keeping noise low.",
        "time_budget_hours": 40,
        "ai_plan_notes": None,
        "plan": plan, "logs": logs,
    }
