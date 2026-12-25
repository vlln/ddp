---
name: paper-repro
description: Verifiable scientific paper reproduction workflow on top of DDP v2.
---
# Paper Reproduction Protocol (`paper-repro`)

1. Inspect the registered paper and data inputs via `ddp_list` / `ddp_read`.
2. Register `targets.json` (`{"targets": ["fig1", "table2", ...]}`) enumerating every claim/figure to reproduce.
3. Register `scope.json` (`{"included": [...], "excluded": {"<id>": "<reason>"}}`) accounting for 100% of targets.
4. For each included target, register a `decision` and run reproduction code via `ddp_exec`, emitting `results/<target_id>.json` (`{"target_id": "<id>", ...}`).
5. Optionally open a Human Gate (`ddp_submit(to="human", rule=[])`) for sign-off.
6. Close the task via `ddp_deliver` including all latest `results/<target_id>.json` coordinates.
