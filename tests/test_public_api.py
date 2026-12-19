"""
The engine's public API for host adapters (see integrations/bulwark/README.md).

A host such as Bulwark imports these names from ``siege_tower``. If one moves or
changes shape, this test fails here before an adapter breaks there.
"""
import dataclasses
import enum
import json

import siege_tower
from siege_tower import (
    CAPABILITY_LABELS, DEFAULT_PLAYBOOK, BoxType, EngagementInput, Objective,
    Platform, Restriction, Tactic, build_plans, plan_result_to_dict,
    playbook_by_id, playbook_meta,
)


def test_names_an_adapter_imports_exist():
    for name in ("__version__", "EngagementInput", "build_plans", "Objective", "BoxType",
                 "Platform", "Restriction", "Tactic", "DEFAULT_PLAYBOOK", "playbook_by_id",
                 "CAPABILITY_LABELS", "playbook_meta", "plan_result_to_dict", "Play",
                 "PlanResult", "ATTACK_VERSION", "PLAYBOOK_VERSION"):
        assert hasattr(siege_tower, name), name
        assert name in siege_tower.__all__, name
    assert isinstance(siege_tower.__version__, str) and siege_tower.__version__
    # The submodules an adapter may import by path.
    import siege_tower.capabilities as caps
    import siege_tower.schema as schema
    assert schema.EngagementInput is EngagementInput and schema.Tactic is Tactic
    assert caps.CAPABILITY_LABELS is CAPABILITY_LABELS


def test_enums_are_string_enums_with_stable_values():
    for cls in (Objective, BoxType, Platform, Restriction, Tactic):
        assert issubclass(cls, enum.Enum) and issubclass(cls, str)
    assert Objective("domain_admin") is Objective.DOMAIN_ADMIN
    assert BoxType("grey") is BoxType.GREY
    assert Platform("active_directory") is Platform.ACTIVE_DIRECTORY
    assert Restriction("no_phishing") is Restriction.NO_PHISHING
    assert {b.value for b in BoxType} == {"black", "grey", "white"}


def test_engagement_input_fields_an_adapter_sets():
    fields = {f.name for f in dataclasses.fields(EngagementInput)}
    assert {"objective", "box_type", "scope_platforms", "provided_access", "restrictions",
            "forbidden_technique_ids", "forbidden_tactics", "time_budget_hours",
            "allow_evidence_removal", "emulate_adversary", "max_plans",
            "objective_note"} <= fields
    # Only the objective is required.
    assert EngagementInput(objective=Objective.DOMAIN_ADMIN).box_type is BoxType.BLACK


def test_build_plans_result_serialises_to_plain_json():
    roe = EngagementInput(
        objective=Objective.DOMAIN_ADMIN, box_type=BoxType.GREY,
        scope_platforms=[Platform.WINDOWS, Platform.ACTIVE_DIRECTORY],
        restrictions=[Restriction.NO_PHISHING], forbidden_technique_ids=["T1110"],
        forbidden_tactics=[Tactic.IMPACT], time_budget_hours=40,
    )
    data = plan_result_to_dict(build_plans(roe))
    assert json.loads(json.dumps(data)) == data
    assert {"objective", "goal_capability", "start_capabilities", "options",
            "considered_play_count", "excluded_by_constraints", "notes"} <= set(data)
    assert data["options"], "a grey-box domain-admin ROE should produce plans"
    opt = data["options"][0]
    assert {"plan_id", "title", "fit_score", "rationale", "steps", "est_total_minutes",
            "covered_tactics", "warnings"} <= set(opt)
    assert {"technique_id", "name", "tactic", "summary", "steps",
            "fallback_technique_ids", "detection"} <= set(opt["steps"][0])


def test_catalogs():
    assert len(DEFAULT_PLAYBOOK) >= 40
    by_id = playbook_by_id()
    assert set(by_id) == {p.technique_id for p in DEFAULT_PLAYBOOK}
    assert all(isinstance(k, str) and isinstance(v, str) for k, v in CAPABILITY_LABELS.items())
    meta = playbook_meta()
    assert {"playbook_version", "attack_version", "updated"} <= set(meta)
    assert json.loads(json.dumps(meta)) == meta
