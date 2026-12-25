-------------------------- MODULE DDPLayer2Trace --------------------------
(*
 * Refinement / Trace Checker for DDP v2 Layer 2.
 * Replays an exported Rust execution trace (TraceData!Trace) step-by-step
 * through the exact Submit / Register / Deliver actions of DDPLayer2Slice.
 * Any step that violates DDPLayer2Slice preconditions triggers a TLC deadlock
 * before pc reaches Len(Trace) + 1.
 *)
EXTENDS DDPLayer2Slice, TraceData

VARIABLE pc

traceVars == <<vars, pc>>

TraceInit ==
    /\ Init
    /\ pc = 1

StepMatches ==
    /\ pc <= Len(Trace)
    /\ LET step == Trace[pc] IN
       /\ IF step.op = "submit" THEN
              Submit(step.writer, step.to, step.parent, step.rule, step.refs)
          ELSE IF step.op = "register" THEN
              Register(step.writer, step.scope, step.kind, step.refs)
          ELSE IF step.op = "deliver" THEN
              Deliver(step.writer, step.scope, step.refs)
          ELSE FALSE
       /\ pc' = pc + 1

TraceDone ==
    /\ pc = Len(Trace) + 1
    /\ UNCHANGED traceVars

TraceNext == StepMatches \/ TraceDone

TraceSpec == TraceInit /\ [][TraceNext]_traceVars

===========================================================================
