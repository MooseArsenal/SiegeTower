# Using the Siege Tower engine from Bulwark (or any host app)

Siege Tower's engine (`siege_tower/`) is a standalone package with no
third-party dependencies, so a larger platform can import it directly instead of
running this app's server. [Bulwark](https://github.com/MooseArsenal/bulwark)
does this through an optional adapter: a stateless service and router that
import `siege_tower` when it is installed, return ranked plans for a posted
rules-of-engagement, and expose the engine's catalogs (objectives, box types,
platforms, restrictions, the playbook) to Bulwark's own UI. When the package is
not installed, Bulwark's adapter reports the feature as unavailable and the rest
of Bulwark runs as normal.

## The pattern

1. **Install the engine package from this repository** into the host's
   environment. The engine needs nothing else; the host never needs `server/`
   or `web/`.

   ```bash
   pip install "git+https://github.com/MooseArsenal/SiegeTower.git"
   # or, from a checkout:  pip install -e /path/to/SiegeTower
   ```

2. **Map the host's own record to `EngagementInput`**, call `build_plans`, and
   serialise the result (`plan_result_to_dict`, or `dataclasses.asdict`).

   ```python
   from siege_tower import (
       BoxType, EngagementInput, Objective, Platform, Restriction,
       build_plans, plan_result_to_dict,
   )

   roe = EngagementInput(
       objective=Objective(record["objective"]),
       box_type=BoxType(record["box_type"]),
       scope_platforms=[Platform(p) for p in record["platforms"]],
       restrictions=[Restriction(r) for r in record["restrictions"]],
       forbidden_technique_ids=record["forbidden_technique_ids"],
       time_budget_hours=record.get("time_budget_hours"),
   )
   plans = plan_result_to_dict(build_plans(roe))
   ```

   Validate the host's input before building the enums (an unknown value raises
   `ValueError`), and keep the adapter stateless: `build_plans` is a pure
   function of its input and the playbook.

3. **Offer the catalogs** the host UI needs from the same package: the enums
   (`Objective`, `BoxType`, `Platform`, `Restriction`, `Tactic`),
   `DEFAULT_PLAYBOOK` / `playbook_by_id()`, `CAPABILITY_LABELS`,
   `playbook_meta()` (playbook and ATT&CK versions) and `__version__`.

These names are the engine's public API for adapters. They are importable from
`siege_tower` and covered by `tests/test_public_api.py`, so a change that would
break an adapter fails this repository's tests first.

## What the engine can and cannot do

The engine has no network access and starts no process: importing it and calling
`build_plans` reads only the package's own data (the playbook and the bundled
ATT&CK index). It plans and documents; it cannot act on a target. Keeping it a
separate package is what lets that hold in every host.

Refreshing the ATT&CK index from MITRE is a separate, explicit step
(`python -m siege_tower.attack_sync`, or the Siege Tower server's start-up
task). A host that only calls `build_plans` never triggers it.

## The example files

`adapter_example.py` and `report_example.py` are **examples**, not Bulwark's
shipped code and not runnable here: they import a host application's own modules
(`app.*`) and illustrate the two seams, mapping a host engagement record to the
engine and back, and compiling a report from already-serialised plan and log
data. Bulwark's actual adapter lives in the Bulwark repository; treat these
files as a starting point for your own host.
