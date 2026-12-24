#!/usr/bin/env bash
# Proves the function and the example with Rattle, and makes sure that Rattle refuses broken versions.
# Needs a built Rattle checkout, as README.md says. Extra arguments go to Bazel, such as --jobs=4.
set -euo pipefail
cd "$(dirname "$0")"
bazel=(${BAZEL:-bazel})
options=(--color=no --curses=no --noshow_progress "$@")

"${bazel[@]}" build "${options[@]}" //:approvals //example
code=0
bazel-bin/example/example || code=$?
[ $code = 3 ] || { echo "The example answers $code instead of 3."; exit 1; }
echo "proved: the function and the example, which answers 3"

[ ! -e broken ] || { echo "The folder 'broken' is in the way."; exit 1; }
trap 'rm -rf "$PWD/broken"' EXIT
n=0 names=()
while IFS='~' read -r name file old new; do
  n=$((n + 1)) names+=("$name")
  mkdir -p "broken/$n"
  if [[ $file == example/* ]]; then cp -r example/. "broken/$n"; else cp -r BUILD.bazel src specs proofs "broken/$n"; fi
  python3 - "$old" "$new" "broken/$n/${file#example/}" << 'P'
import sys
old, new, path = sys.argv[1:]
text = open(path, encoding="utf-8").read()
assert text.count(old) == 1, old
open(path, "w", encoding="utf-8").write(text.replace(old, new))
P
done << 'B'
either signature is enough~src/lib.rt~if classical_ok && pq_ok {~if classical_ok || pq_ok {
ignore the mode~src/lib.rt~if classical_ok && pq_ok {~if v.classical && v.pq {
count signatures~src/lib.rt~            n += 1;~            n += if v.classical && v.pq { 2 } else { 1 };
start at 1~src/lib.rt~let mut n = 0;~let mut n = 1;
skip the last signer~src/lib.rt~in verdicts {~in &verdicts[..verdicts.len().saturating_sub(1)] {
the example promises 4~example/src/main.rt~ensures { result ≡ 3 }~ensures { result ≡ 4 }
B
sed -i 's/status ≡ 3/status ≡ 4/' broken/6/proofs/Guarantee.antt

for i in $(seq $n); do
  name=${names[i - 1]} target=//broken/$i:approvals
  [ -e "broken/$i/src/lib.rt" ] || target=//broken/$i:example
  code=0
  "${bazel[@]}" build "${options[@]}" "$target" > "broken/$i.log" 2>&1 || code=$?
  # A proof goal has to be left open. A version that doesn't compile shows nothing.
  goals=$(sed -nE 's/^ *goal ([a-z0-9-]+),.*/\1/p' "broken/$i.log" | sort -u | paste -sd' ')
  if [ $code != 0 ] && grep -q "has goals that its tactic doesn't prove" "broken/$i.log" && [ -n "$goals" ]; then
    echo "refused: $name (open: $goals)"
  else
    echo "NOT REFUSED: $name"; tail -n 20 "broken/$i.log"; exit 1
  fi
done
