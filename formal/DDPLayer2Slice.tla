--------------------------- MODULE DDPLayer2Slice ---------------------------
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS MaxSeq

Roles == {"Host", "Human", "Agent", "Env"}
Kinds == {"input", "orient", "decision", "file", "exec_out"}
Rules == {"none", "ooda", "execution"}
Ops   == {"submit", "register", "deliver"}
Statuses == {"open", "closed"}

NullRec == [
    op     |-> "submit",
    writer |-> "Host",
    to     |-> "Human",
    scope  |-> 0,
    parent |-> 0,
    rule   |-> "none",
    kind   |-> "input",
    refs   |-> {}
]

VARIABLES
    records,    \* Sequence of record structs, indexed 1..Len(records)
    roleMap,    \* Function from Roles to BOOLEAN (whether introduced by <= seq)
    roleIntro,  \* Function from Roles to Nat (earliest seq introducing role)
    scopeStat,  \* Function from 1..MaxSeq to {"none", "open", "closed"}
    scopeTo,    \* Function from 1..MaxSeq to Roles
    scopeCaller,\* Function from 1..MaxSeq to Roles
    scopeParent,\* Function from 1..MaxSeq to 0..MaxSeq
    scopeRule,  \* Function from 1..MaxSeq to Rules
    scopeIn,    \* Function from 1..MaxSeq to SUBSET (1..MaxSeq)
    scopeDeliv, \* Function from 1..MaxSeq to SUBSET (1..MaxSeq)
    vis         \* Function from Roles to SUBSET (1..MaxSeq)

vars == <<records, roleMap, roleIntro, scopeStat, scopeTo, scopeCaller,
          scopeParent, scopeRule, scopeIn, scopeDeliv, vis>>

(* Helpers *)
Seqs == 1..Len(records)

Max(a, b) == IF a >= b THEN a ELSE b

MinSet(S) == CHOOSE x \in S : \A y \in S : x <= y

DeliveredFromChildOf(s) ==
    UNION { scopeDeliv[c] : c \in { k \in Seqs :
        records[k].op = "submit" /\ scopeParent[k] = s /\ scopeStat[k] = "closed" } }

OriginInScope(p, s, w) ==
    IF records[p].op = "register" /\ records[p].writer = w /\ records[p].scope = s
    THEN "internal"
    ELSE "external"

OodaValid(s, w, knd, rfs) ==
    IF scopeRule[s] # "ooda" THEN TRUE
    ELSE IF knd = "orient" THEN
        rfs # {} /\ \A p \in rfs :
            OriginInScope(p, s, w) = "external" \/ records[p].kind = "orient"
    ELSE IF knd = "decision" THEN
        rfs # {} /\ \A p \in rfs :
            OriginInScope(p, s, w) = "internal" /\ records[p].kind = "orient"
    ELSE IF knd = "file" THEN
        rfs # {} /\ \A p \in rfs :
            OriginInScope(p, s, w) = "internal" /\ records[p].kind = "decision"
    ELSE TRUE

(* Initial state: genesis record #1 (Host -> Human, rule = "none", permanently open) *)
Init ==
    /\ records = << [
            op     |-> "submit",
            writer |-> "Host",
            to     |-> "Human",
            scope  |-> 0,
            parent |-> 0,
            rule   |-> "none",
            kind   |-> "input",
            refs   |-> {}
       ] >>
    /\ roleMap = [r \in Roles |-> r \in {"Host", "Human"}]
    /\ roleIntro = [r \in Roles |-> IF r \in {"Host", "Human"} THEN 1 ELSE 0]
    /\ scopeStat = [s \in 1..MaxSeq |-> IF s = 1 THEN "open" ELSE "none"]
    /\ scopeTo = [s \in 1..MaxSeq |-> "Human"]
    /\ scopeCaller = [s \in 1..MaxSeq |-> "Host"]
    /\ scopeParent = [s \in 1..MaxSeq |-> 0]
    /\ scopeRule = [s \in 1..MaxSeq |-> "none"]
    /\ scopeIn = [s \in 1..MaxSeq |-> {}]
    /\ scopeDeliv = [s \in 1..MaxSeq |-> {}]
    /\ vis = [r \in Roles |-> {}]

(* Action 1: submit a nested delegation *)
Submit(w, t, pScope, rl, rfs) ==
    /\ Len(records) < MaxSeq
    /\ pScope \in Seqs
    /\ scopeStat[pScope] = "open"
    /\ roleMap[w]
    /\ w # t
    /\ (pScope = 1 => w \in {"Host", "Human"})
    /\ (pScope > 1 => w = scopeTo[pScope])
    /\ (t = "Env" => w \in {"Host", "Human", "Agent"})
    /\ (t = "Agent" => rl \in {"ooda", "none"})
    /\ (t = "Env" => rl = "execution")
    /\ (t = "Human" => rl = "none")
    /\ (w = "Agent" /\ pScope > 1 => scopeRule[pScope] = "ooda")
    /\ (t = "Env" /\ scopeRule[pScope] = "ooda" =>
            rfs # {} /\ \A p \in rfs : OriginInScope(p, pScope, w) = "internal" /\ records[p].kind = "decision")
    /\ rfs \subseteq vis[w]
    /\ \A p \in rfs :
        (records[p].op = "register" /\ records[p].scope = pScope)
        \/ p \in scopeIn[pScope]
        \/ p \in DeliveredFromChildOf(pScope)
    /\ LET newId == Len(records) + 1
           rec == [
               op     |-> "submit",
               writer |-> w,
               to     |-> t,
               scope  |-> 0,
               parent |-> pScope,
               rule   |-> rl,
               kind   |-> "input",
               refs   |-> rfs
           ]
       IN /\ records' = Append(records, rec)
          /\ roleMap' = [roleMap EXCEPT ![t] = TRUE]
          /\ roleIntro' = [roleIntro EXCEPT ![t] = IF roleIntro[t] = 0 THEN newId ELSE @]
          /\ scopeStat' = [scopeStat EXCEPT ![newId] = "open"]
          /\ scopeTo' = [scopeTo EXCEPT ![newId] = t]
          /\ scopeCaller' = [scopeCaller EXCEPT ![newId] = w]
          /\ scopeParent' = [scopeParent EXCEPT ![newId] = pScope]
          /\ scopeRule' = [scopeRule EXCEPT ![newId] = rl]
          /\ scopeIn' = [scopeIn EXCEPT ![newId] = rfs]
          /\ scopeDeliv' = scopeDeliv
          /\ vis' = [vis EXCEPT ![t] = @ \cup rfs]

(* Action 2: register a single content item in an open scope *)
Register(w, s, knd, rfs) ==
    /\ Len(records) < MaxSeq
    /\ s \in Seqs
    /\ scopeStat[s] = "open"
    /\ w = scopeTo[s]
    /\ roleMap[w]
    \* Role separation: only Env produces exec_out; Human produces input; Agent produces orient/decision/file
    /\ (w = "Env" => knd = "exec_out")
    /\ (w = "Human" => knd = "input")
    /\ (w = "Agent" => knd \in {"orient", "decision", "file"})
    /\ (w = "Host" => knd = "input")
    /\ rfs \subseteq vis[w]
    /\ \A p \in rfs :
        (records[p].op = "register" /\ records[p].scope = s)
        \/ p \in scopeIn[s]
        \/ p \in DeliveredFromChildOf(s)
    /\ (scopeRule[s] = "ooda" => rfs # {})
    /\ OodaValid(s, w, knd, rfs)
    /\ LET newId == Len(records) + 1
           rec == [
               op     |-> "register",
               writer |-> w,
               to     |-> w,
               scope  |-> s,
               parent |-> 0,
               rule   |-> "none",
               kind   |-> knd,
               refs   |-> rfs
           ]
       IN /\ records' = Append(records, rec)
          /\ UNCHANGED <<roleMap, roleIntro, scopeStat, scopeTo, scopeCaller,
                         scopeParent, scopeRule, scopeIn, scopeDeliv>>
          /\ vis' = [vis EXCEPT ![w] = @ \cup {newId}]

(* Action 3: deliver outputs and permanently close a non-genesis scope *)
Deliver(w, s, rfs) ==
    /\ Len(records) < MaxSeq
    /\ s \in Seqs
    /\ s > 1
    /\ scopeStat[s] = "open"
    /\ w = scopeTo[s]
    /\ rfs \subseteq vis[w]
    \* Anti-laundering: cannot passthrough input_refs
    /\ \A p \in rfs :
        ((records[p].op = "register" /\ records[p].scope = s)
         \/ p \in DeliveredFromChildOf(s))
        /\ p \notin scopeIn[s]
    /\ LET newId == Len(records) + 1
           rec == [
               op     |-> "deliver",
               writer |-> w,
               to     |-> scopeCaller[s],
               scope  |-> s,
               parent |-> 0,
               rule   |-> "none",
               kind   |-> "input",
               refs   |-> rfs
           ]
       IN /\ records' = Append(records, rec)
          /\ scopeStat' = [scopeStat EXCEPT ![s] = "closed"]
          /\ scopeDeliv' = [scopeDeliv EXCEPT ![s] = rfs]
          /\ vis' = [vis EXCEPT ![scopeCaller[s]] = @ \cup rfs]
          /\ UNCHANGED <<roleMap, roleIntro, scopeTo, scopeCaller, scopeParent, scopeRule, scopeIn>>

Next ==
    \/ \E w \in Roles, t \in {"Agent", "Env"}, pScope \in Seqs, rl \in Rules :
          \E rfs \in { S \in SUBSET vis[w] : Cardinality(S) <= 1 } :
            /\ (pScope = 1 => w = "Human")
            /\ (t = "Agent" => rl = "ooda")
            /\ Submit(w, t, pScope, rl, rfs)
    \/ \E w \in Roles, s \in Seqs, knd \in Kinds :
          \E rfs \in { S \in SUBSET vis[w] : Cardinality(S) <= 1 } :
            Register(w, s, knd, rfs)
    \/ \E w \in Roles, s \in Seqs :
          \E rfs \in { S \in SUBSET vis[w] : Cardinality(S) <= 1 } :
            Deliver(w, s, rfs)
    \/ (Len(records) = MaxSeq /\ UNCHANGED vars)

Spec == Init /\ [][Next]_vars

(* ---- 6-Rule Causal Slice Closure C(T) anchored at #1 ---- *)

(* Rule 1: refs *)
RefsEdge(S) ==
    UNION { records[r].refs : r \in S }

(* Rule 2: scope / parent_scope *)
ScopeEdge(S) ==
    { records[r].scope : r \in { k \in S : records[k].op \in {"register", "deliver"} /\ records[k].scope > 0 } }
    \cup
    { records[r].parent : r \in { k \in S : records[k].op = "submit" /\ records[k].parent > 0 } }

(* Rule 3 & 4: first introduction of writer / to *)
IntroEdge(S) ==
    { roleIntro[records[r].writer] : r \in { k \in S : roleIntro[records[k].writer] > 0 } }
    \cup
    { roleIntro[records[r].to] : r \in { k \in S : records[k].op = "submit" /\ roleIntro[records[k].to] > 0 } }

(* Rule 5: first visibility / child deliver making a ref visible in scope *)
ChildDeliverEdge(S) ==
    { d \in Seqs :
        /\ records[d].op = "deliver"
        /\ \E r \in S :
            /\ r > d
            /\ \E p \in records[r].refs :
                /\ p \in records[d].refs
                /\ ( (records[r].op = "register" /\ scopeParent[records[d].scope] = records[r].scope)
                  \/ (records[r].op = "submit" /\ scopeParent[records[d].scope] = records[r].parent)
                  \/ (records[r].op = "deliver" /\ scopeParent[records[d].scope] = records[r].scope) ) }

(* Rule 6: prior registers in same scope *)
PriorRegistersInScopeEdge(S) ==
    { q \in Seqs :
        /\ records[q].op = "register"
        /\ \E r \in S :
            /\ q < r
            /\ records[r].op \in {"register", "deliver"}
            /\ records[q].scope = records[r].scope }

ClosureStep(S) ==
    S \cup RefsEdge(S) \cup ScopeEdge(S) \cup IntroEdge(S)
      \cup ChildDeliverEdge(S) \cup PriorRegistersInScopeEdge(S)

RECURSIVE ClosureIter(_, _)
ClosureIter(S, n) ==
    IF n = 0 THEN S
    ELSE LET nextS == ClosureStep(S)
         IN IF nextS = S THEN S ELSE ClosureIter(nextS, n - 1)

Closure(T) ==
    ClosureIter(T \cup {1}, MaxSeq)

(* ---- Invariants ---- *)

TypeOK ==
    /\ Len(records) >= 1 /\ Len(records) <= MaxSeq
    /\ \A i \in Seqs :
        /\ records[i].op \in Ops
        /\ records[i].writer \in Roles
        /\ records[i].to \in Roles
        /\ records[i].kind \in Kinds
        /\ records[i].rule \in Rules
        /\ records[i].refs \subseteq 1..(i-1)
    /\ \A s \in 1..MaxSeq : scopeStat[s] \in {"none", "open", "closed"}

InvRoleSeparation ==
    \A i \in Seqs :
        (records[i].writer = "Agent") => (records[i].kind # "exec_out")

InvOodaPrecedence ==
    \A i \in Seqs :
        IF records[i].op = "register" /\ records[i].kind = "file" /\ scopeRule[records[i].scope] = "ooda"
        THEN \E d \in records[i].refs :
                records[d].op = "register" /\ records[d].kind = "decision"
                /\ records[d].scope = records[i].scope
                /\ \E o \in records[d].refs :
                    records[o].op = "register" /\ records[o].kind = "orient"
                    /\ records[o].scope = records[i].scope
        ELSE IF records[i].op = "submit" /\ records[i].to = "Env" /\ scopeRule[records[i].parent] = "ooda"
        THEN \E d \in records[i].refs :
                records[d].op = "register" /\ records[d].kind = "decision"
                /\ records[d].scope = records[i].parent
                /\ \E o \in records[d].refs :
                    records[o].op = "register" /\ records[o].kind = "orient"
                    /\ records[o].scope = records[i].parent
        ELSE TRUE

InvClosedImmutability ==
    \A i \in Seqs :
        (records[i].op = "register") =>
            \A j \in Seqs : (records[j].op = "deliver" /\ records[j].scope = records[i].scope) => i < j

InvSliceCompleteness ==
    \A T \in (SUBSET Seqs) \ {{}} :
        LET C == Closure(T) IN
        /\ 1 \in C
        /\ T \subseteq C
        \* Closed under all refs
        /\ \A r \in C : records[r].refs \subseteq C
        \* Closed under scope / parent_scope
        /\ \A r \in C :
            /\ (records[r].op \in {"register", "deliver"} => records[r].scope \in C)
            /\ (records[r].op = "submit" /\ records[r].parent > 0 => records[r].parent \in C)
        \* Closed under role introducer
        /\ \A r \in C :
            roleIntro[records[r].writer] \in C
            /\ (records[r].op = "submit" => roleIntro[records[r].to] \in C)
        \* Closed under child deliver visibility
        /\ \A r \in C : \A p \in records[r].refs :
            \A d \in Seqs :
                (records[d].op = "deliver" /\ d < r /\ p \in records[d].refs
                 /\ ( (records[r].op = "register" /\ scopeParent[records[d].scope] = records[r].scope)
                   \/ (records[r].op = "submit" /\ scopeParent[records[d].scope] = records[r].parent)
                   \/ (records[r].op = "deliver" /\ scopeParent[records[d].scope] = records[r].scope) ))
                => d \in C
        \* Closed under prior registers in same scope
        /\ \A r \in C :
            (records[r].op \in {"register", "deliver"}) =>
                \A q \in Seqs :
                    (records[q].op = "register" /\ q < r /\ records[q].scope = records[r].scope) => q \in C

=============================================================================
