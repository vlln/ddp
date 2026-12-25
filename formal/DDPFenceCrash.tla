---------------------------- MODULE DDPFenceCrash ----------------------------
EXTENDS Naturals, FiniteSets

CONSTANTS Intents, MaxRetries

FenceStates == {"none", "started", "uncertain", "committed", "resolved"}
Phases      == {"idle", "fence_written", "child_spawned", "side_effect",
                "record_committed", "done", "crashed"}

VARIABLES
    fence,          \* [Intents -> FenceStates]
    phase,          \* [Intents -> Phases]
    spawned,        \* [Intents -> BOOLEAN]
    sideEffect,     \* [Intents -> BOOLEAN]
    committedCount, \* [Intents -> Nat]
    recordExists,   \* [Intents -> BOOLEAN]  (durable SQLite record)
    retries,        \* [Intents -> 0..MaxRetries]
    crashed,        \* BOOLEAN (global crash flag representing SIGKILL)
    everTerminal    \* [Intents -> {"none", "committed", "resolved"}]

vars == <<fence, phase, spawned, sideEffect, committedCount,
          recordExists, retries, crashed, everTerminal>>

Init ==
    /\ fence          = [i \in Intents |-> "none"]
    /\ phase          = [i \in Intents |-> "idle"]
    /\ spawned        = [i \in Intents |-> FALSE]
    /\ sideEffect     = [i \in Intents |-> FALSE]
    /\ committedCount = [i \in Intents |-> 0]
    /\ recordExists   = [i \in Intents |-> FALSE]
    /\ retries        = [i \in Intents |-> 0]
    /\ crashed        = FALSE
    /\ everTerminal   = [i \in Intents |-> "none"]

(* 1. WriteFenceStarted: durably write fence = "started" before spawning child *)
WriteFenceStarted(i) ==
    /\ ~crashed
    /\ phase[i] = "idle"
    /\ fence[i] = "none"
    /\ ~recordExists[i]
    /\ fence' = [fence EXCEPT ![i] = "started"]
    /\ phase' = [phase EXCEPT ![i] = "fence_written"]
    /\ UNCHANGED <<spawned, sideEffect, committedCount, recordExists,
                   retries, crashed, everTerminal>>

(* 2. SpawnChild: launch sandboxed child process only after fence is durable *)
SpawnChild(i) ==
    /\ ~crashed
    /\ phase[i] = "fence_written"
    /\ fence[i] = "started"
    /\ phase' = [phase EXCEPT ![i] = "child_spawned"]
    /\ spawned' = [spawned EXCEPT ![i] = TRUE]
    /\ UNCHANGED <<fence, sideEffect, committedCount, recordExists,
                   retries, crashed, everTerminal>>

(* 3. ChildSideEffect: child executes external/sandbox side effect *)
ChildSideEffect(i) ==
    /\ ~crashed
    /\ phase[i] = "child_spawned"
    /\ phase' = [phase EXCEPT ![i] = "side_effect"]
    /\ sideEffect' = [sideEffect EXCEPT ![i] = TRUE]
    /\ UNCHANGED <<fence, spawned, committedCount, recordExists,
                   retries, crashed, everTerminal>>

(* 4. CommitRecord: commit the SQLite record (at most once per intent_id) *)
CommitRecord(i) ==
    /\ ~crashed
    /\ phase[i] \in {"child_spawned", "side_effect"}
    /\ ~recordExists[i]
    /\ recordExists' = [recordExists EXCEPT ![i] = TRUE]
    /\ committedCount' = [committedCount EXCEPT ![i] = @ + 1]
    /\ phase' = [phase EXCEPT ![i] = "record_committed"]
    /\ UNCHANGED <<fence, spawned, sideEffect, retries, crashed, everTerminal>>

(* 5. MarkFenceCommitted: transition fence from started -> committed *)
MarkFenceCommitted(i) ==
    /\ ~crashed
    /\ phase[i] = "record_committed"
    /\ fence[i] = "started"
    /\ recordExists[i]
    /\ fence' = [fence EXCEPT ![i] = "committed"]
    /\ phase' = [phase EXCEPT ![i] = "done"]
    /\ everTerminal' = [everTerminal EXCEPT ![i] = "committed"]
    /\ UNCHANGED <<spawned, sideEffect, committedCount, recordExists,
                   retries, crashed>>

(* 6. Crash: SIGKILL allowed at ANY point while running *)
Crash ==
    /\ ~crashed
    /\ crashed' = TRUE
    /\ phase' = [i \in Intents |-> IF phase[i] = "done" THEN "done" ELSE "crashed"]
    /\ UNCHANGED <<fence, spawned, sideEffect, committedCount, recordExists,
                   retries, everTerminal>>

(* 7. Recover: restart after crash, converting every "started" fence deterministically *)
Recover ==
    /\ crashed
    /\ crashed' = FALSE
    /\ fence' = [i \in Intents |->
        IF fence[i] = "started" THEN
            IF recordExists[i] THEN "committed" ELSE "uncertain"
        ELSE fence[i]]
    /\ everTerminal' = [i \in Intents |->
        IF fence[i] = "started" /\ recordExists[i] THEN "committed" ELSE everTerminal[i]]
    /\ phase' = [i \in Intents |->
        IF fence[i] = "committed" \/ (fence[i] = "started" /\ recordExists[i])
        THEN "done"
        ELSE IF fence[i] = "resolved"
        THEN "done"
        ELSE IF fence[i] = "started" \/ fence[i] = "uncertain"
        THEN "crashed"
        ELSE "idle"]
    /\ UNCHANGED <<spawned, sideEffect, committedCount, recordExists, retries>>

(* 8. ResolveUncertain: operator inspects external state and marks fence resolved *)
ResolveUncertain(i) ==
    /\ ~crashed
    /\ fence[i] = "uncertain"
    /\ fence' = [fence EXCEPT ![i] = "resolved"]
    /\ phase' = [phase EXCEPT ![i] = "done"]
    /\ everTerminal' = [everTerminal EXCEPT ![i] = "resolved"]
    /\ UNCHANGED <<spawned, sideEffect, committedCount, recordExists,
                   retries, crashed>>

(* 9. IdempotentRetry: caller retries with the same intent_id
      - "none": allowed to start fresh (handled by WriteFenceStarted)
      - "committed": returns existing record (no new commit!)
      - "uncertain": refuses replay (FENCE_UNCERTAIN)
      - "resolved": terminal, requires new intent_id
*)
IdempotentRetry(i) ==
    /\ ~crashed
    /\ retries[i] < MaxRetries
    /\ fence[i] \in {"committed", "uncertain", "resolved"}
    /\ retries' = [retries EXCEPT ![i] = @ + 1]
    /\ UNCHANGED <<fence, phase, spawned, sideEffect, committedCount,
                   recordExists, crashed, everTerminal>>

Done ==
    /\ ~crashed
    /\ \A i \in Intents :
        fence[i] \in {"committed", "resolved"}
        /\ retries[i] = MaxRetries
    /\ UNCHANGED vars

Next ==
    \/ Crash
    \/ Recover
    \/ \E i \in Intents :
        \/ WriteFenceStarted(i)
        \/ SpawnChild(i)
        \/ ChildSideEffect(i)
        \/ CommitRecord(i)
        \/ MarkFenceCommitted(i)
        \/ ResolveUncertain(i)
        \/ IdempotentRetry(i)
    \/ Done

Spec == Init /\ [][Next]_vars

(* ---- Invariants ---- *)

TypeOK ==
    /\ fence \in [Intents -> FenceStates]
    /\ phase \in [Intents -> Phases]
    /\ spawned \in [Intents -> BOOLEAN]
    /\ sideEffect \in [Intents -> BOOLEAN]
    /\ committedCount \in [Intents -> Nat]
    /\ recordExists \in [Intents -> BOOLEAN]
    /\ retries \in [Intents -> 0..MaxRetries]
    /\ crashed \in BOOLEAN
    /\ everTerminal \in [Intents -> {"none", "committed", "resolved"}]

InvNoSilentLoss ==
    \A i \in Intents :
        (spawned[i] /\ ~recordExists[i]) =>
            IF crashed
            THEN fence[i] \in {"started", "uncertain", "resolved"}
            ELSE fence[i] \in {"started", "uncertain", "resolved"}
        /\ (spawned[i] /\ ~recordExists[i] /\ ~crashed /\ phase[i] = "crashed") =>
            fence[i] \in {"uncertain", "resolved"}

InvNoDoubleCommit ==
    \A i \in Intents :
        committedCount[i] <= 1

InvTerminalStates ==
    \A i \in Intents :
        everTerminal[i] # "none" => fence[i] = everTerminal[i]

PropTerminalStates ==
    [][ \A i \in Intents :
        fence[i] \in {"committed", "resolved"} => fence'[i] = fence[i] ]_vars

=============================================================================
