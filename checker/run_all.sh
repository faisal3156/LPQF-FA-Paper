#!/bin/bash
# Bounded check of all variants (depth 6), as in Table 4 of the paper. Run from the repository root.
# Each variant writes fork_bmc_<variant>.json to the current directory; a variant takes a few minutes.
set -e
P=protocol/lpqf_protocol_revE.py
for v in "" nofirstbind noretrybind noproof nofork nograce noretx extracted; do
  python3 checker/fork_check6.py "$P" 6 $v > "log_${v:-impl}.txt"
done
