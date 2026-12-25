# DDP v2 Formal Verification (TLA+ / TLC)

Exhaustively model-checked TLA+ specifications for DDP v2 using TLC (`TLC2 Version 2026.12.16.022133`, OpenJDK 17.0.21.1).

## 1. `DDPLayer2Slice.tla` (`DDPLayer2Slice.cfg`)

Models the DDP v2 Layer 2 semantic protocol state machine and the Spec 01 §3.2 6-rule reverse causal slice closure `Closure(T)` anchored at genesis `#1`:

- **Roles**: `Host`, `Human`, `Agent`, `Env`
- **Operations**: `submit` (nested delegations with `parent`, `caller`, `to`, `rule`, `status \in {"open", "closed"}`), `register` (`kind \in {"input", "orient", "decision", "file", "exec_out"}`, `scope`, `refs`), `deliver` (closes open scope, exposes `delivered_refs` to `caller` and parent).
- **Dynamic `OriginInScope(p, s, w)`**: `"internal"` iff `p` is a `register` authored by `w` in scope `s`; otherwise `"external"`.
- **OODA predecessor rules**: in `"ooda"` scopes, `orient` ← `external:* | internal:orient`; `decision` ← `internal:orient`; `file` / child `Env` `submit` ← `internal:decision`.
- **6-rule reverse closure `Closure(T)`**: fixed point over `T \cup {1}` closed under `RefsEdge`, `ScopeEdge`, `IntroEdge`, `ChildDeliverEdge`, and `PriorRegistersInScopeEdge`.

### Invariants (`MaxSeq = 6`, ref fan-in `<= 1`)
- `TypeOK`: structural bounds, role/op/kind/rule typing, acyclic `refs \subseteq 1..(i-1)`.
- `InvRoleSeparation`: `Agent` never produces `exec_out`.
- `InvOodaPrecedence`: every `file` register or child `Env` `submit` in an `ooda` scope has a prior `decision` ← `orient` chain in that scope.
- `InvClosedImmutability`: no `register` targets an already-closed (`deliver`ed) scope.
- `InvSliceCompleteness`: for every non-empty `T \subseteq Seqs`, `Closure(T)` contains `#1`, `T`, all transitive `refs`, `scope`/`parent_scope`, writer/`to` role introducers, child `deliver` visibility witnesses, and prior `register`s in the same scope.

### Exact TLC Command
```bash
java -XX:+UseParallelGC \
  -cp "${TLA2TOOLS_JAR:-tla2tools.jar}" \
  tlc2.TLC -workers auto -cleanup -config DDPLayer2Slice.cfg DDPLayer2Slice.tla
```

### Verified Result
- **Status**: PASS (exit 0, 0 errors)
- **States generated**: 30,609
- **Distinct states**: 15,962
- **Search depth (diameter)**: 6
- **Runtime**: 30s

## 2. `DDPFenceCrash.tla` (`DDPFenceCrash.cfg`)

Models the `wrapper-cow` 3-state execution fence across non-atomic I/O, arbitrary `SIGKILL` crashes, recovery, operator resolution, and idempotent retries:

- **Actions**: `WriteFenceStarted`, `SpawnChild`, `ChildSideEffect`, `CommitRecord`, `MarkFenceCommitted`, `Crash` (allowed at any non-crashed point), `Recover`, `ResolveUncertain`, `IdempotentRetry`.

### Invariants & Properties (`Intents = {1, 2}`, `MaxRetries = 1`)
- `TypeOK`: variable domain invariants.
- `InvNoSilentLoss`: if `spawned[i]` occurred without a durable SQLite record, the fence is never `"none"` (and after recovery with `phase[i] = "crashed"`, is `"uncertain"` or `"resolved"`).
- `InvNoDoubleCommit`: `committedCount[i] <= 1` per `intent_id` under arbitrary crashes and retries.
- `InvTerminalStates` (and temporal property `PropTerminalStates`): `"committed"` and `"resolved"` never regress.

### Exact TLC Command
```bash
java -XX:+UseParallelGC \
  -cp "${TLA2TOOLS_JAR:-tla2tools.jar}" \
  tlc2.TLC -workers auto -cleanup -config DDPFenceCrash.cfg DDPFenceCrash.tla
```

### Verified Result
- **Status**: PASS (exit 0, 0 errors)
- **States generated**: 1,918
- **Distinct states**: 968
- **Search depth (diameter)**: 14
- **Runtime**: 00s

## 3. Anti-False-Green Mutation Calibration (run in `/tmp`)

| Spec | Mutation | Violated Invariant | Exit Code | States Generated | Distinct States | Depth | Time |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| `DDPLayer2Slice` | Omit `PriorRegistersInScopeEdge(S)` from `ClosureStep(S)` | `InvSliceCompleteness` (State 3) | 12 | 38 | 38 | 4 | 00s |
| `DDPFenceCrash` | Allow `SpawnChild` when `phase[i] \in {"idle", "fence_written"}` (skip `fence = "started"` guard) | `InvNoSilentLoss` (State 3) | 12 | 17 | 15 | 3 | 00s |

## 4. Rust → TLC Trace Checking (`DDPLayer2Trace.tla` + `scripts/trace-check.py`)

Prevents specification–implementation drift by exporting a live, verified 10-record Rust workflow (`tests/trace_export_for_tlc.rs`: genesis → input → root `ooda` submit → `orient` → `decision` → `file` → child `Env` execution `submit`/`register`/`deliver` → multi-ref final `deliver`) and replaying it step-by-step through `DDPLayer2Slice`'s exact `Submit`/`Register`/`Deliver` actions with all 5 invariants (including `InvSliceCompleteness` over all $2^{10}-1$ target subsets).

```bash
TLA2TOOLS_JAR=/path/to/tla2tools.jar python3 scripts/trace-check.py
```

- **Valid Rust trace**: PASS (exit 0, all 9 transitions + all 5 invariants verified)
- **Anti-false-green mutated trace** (`file` referencing `orient` #4 instead of `decision` #5): FAIL (exit 11, deadlock caught by TLC)
