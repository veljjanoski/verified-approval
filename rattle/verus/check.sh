#!/usr/bin/env bash
# Proves count.rs, and makes sure that Verus refuses five broken versions of it.
# Set VERUS to the verus binary, as for scripts/verify.sh.
set -euo pipefail
cd "$(dirname "$0")"
folder=$(mktemp -d)
trap 'rm -rf "$folder"' EXIT
prove() { "${VERUS:-verus}" --crate-type=lib --no-cheating "$1" 2>&1; }

prove count.rs | grep "verification results:: 4 verified, 0 errors"

n=0 jobs=()
while IFS='~' read -r name old new; do
  n=$((n + 1))
  python3 - "$old" "$new" "$folder/$n.rs" << 'P'
import sys
old, new, output = sys.argv[1:]
text = open("count.rs").read()
assert text.count(old) == 1, old
open(output, "w").write(text.replace(old, new))
P
  { # A proof has to fail. A version that doesn't compile shows nothing.
    result=$(prove "$folder/$n.rs" || true)
    if grep -qE "verification results:: [0-9]+ verified, [1-9][0-9]* errors" <<< "$result"; then echo "refused: $name"
    else echo "NOT REFUSED: $name"; exit 1; fi
  } &
  jobs+=($!)
done << 'B'
either signature is enough~if classical_ok && pq_ok {~if classical_ok || pq_ok {
ignore the mode~if classical_ok && pq_ok {~if v.classical && v.pq {
count signatures~            n += 1;~            n += if v.classical && v.pq { 2 } else { 1 };
start at 1~let mut n: usize = 0;~let mut n: usize = 1;
skip the last signer~while i < verdicts.len()~while i + 1 < verdicts.len()
B
for job in "${jobs[@]}"; do wait "$job"; done
