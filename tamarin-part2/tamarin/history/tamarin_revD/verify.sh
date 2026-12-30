#!/bin/bash
# Verifies every lemma of lpqf_fork.spthy in its own run, with the goal-ranking oracle listed for it.
export LANG=C.UTF-8 LC_ALL=C.UTF-8   # tamarin-prover and maude must be on PATH (or set TAMARIN)
F=${F:-lpqf_rd.spthy}
while read L O; do
  [ -z "$L" ] && continue
  X=""; [ "$O" != default ] && X="--heuristic=O --oraclename=$O"
  s=$(date +%s); r=$(timeout ${T:-120} ${TAMARIN:-tamarin-prover} $X --prove=$L $F +RTS -M${MEM:-1200M} -RTS 2>&1 | grep -E "^  $L .*(verified|falsified|incomplete)")
  echo "$L [$O] $(( $(date +%s)-s ))s ${r:-  TIMEOUT}"
done
