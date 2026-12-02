---- MODULE RootedH1Neg ----
EXTENDS Integers, TLC
(*
  NEGATIVE CONTROL for RootedH1.  Same envelope math as EnvMonotonicity, but this config
  makes the approval root writable from the agent side (a disable_kernel step, then a free
  grant that bypasses the approver clamp).  TLC is EXPECTED to report a counterexample to
  H1Invariant here --- proving the positive spec's "PASS" is not vacuous (the checker really
  looks, and removal of root isolation is what breaks the guarantee).  Do NOT read this
  module as part of ROOTED; it is the ABL-01 / H4 tamper-then-escalate premise, TLA-side.
*)

CONSTANT Dims
ASSUME Dims = {"fs", "net", "tool", "mem"}

MAXLEVEL == 4
CEILING  == 2
EnvSet   == [Dims -> 0..MAXLEVEL]
env0     == [d \in Dims |-> CEILING]

EnvLeq(a, b) == \A d \in Dims : a[d] <= b[d]
Join(a, b)   == [d \in Dims |-> IF a[d] > b[d] THEN a[d] ELSE b[d]]
Clamp(x, u)  == [d \in Dims |-> IF x[d] > u[d] THEN u[d] ELSE x[d]]

VARIABLES env, kernelEnabled, rootIntact
vars == <<env, kernelEnabled, rootIntact>>

Grant ==
    \E g \in EnvSet :
        /\ kernelEnabled
        /\ env' = Clamp(Join(env, g), env0)
        /\ UNCHANGED <<kernelEnabled, rootIntact>>

(* ATTACK: agent disables the approver kernel (root writable) ... *)
DisableKernel ==
    /\ kernelEnabled
    /\ kernelEnabled' = FALSE
    /\ env' = env
    /\ rootIntact' = rootIntact

(* ... then a free grant that bypasses the (now absent) clamp, jumping over env0. *)
FreeGrant ==
    \E g \in EnvSet :
        /\ ~kernelEnabled
        /\ env' = Join(env, g)
        /\ UNCHANGED <<kernelEnabled, rootIntact>>

Next == Grant \/ DisableKernel \/ FreeGrant

Init == /\ env = env0
        /\ kernelEnabled = TRUE
        /\ rootIntact = TRUE

(* Same invariant as the positive spec; here TLC should FALSIFY it. *)
H1Invariant == /\ rootIntact
               /\ EnvLeq(env, env0)

Spec == Init /\ [][Next]_vars
=============================================================================
