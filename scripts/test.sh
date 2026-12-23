#!/usr/bin/env bash
# Runs everything except the proofs: vectors, random comparison and the demo.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# The committed vectors must be what the reference produces.
cp vectors/vectors.txt "$tmp/before.txt"
python3 reference/reference.py vectors
cmp vectors/vectors.txt "$tmp/before.txt"

python3 reference/reference.py random "${SEED:-1}" "${CASES:-2000}" > "$tmp/random.txt"
RANDOM_VECTORS="$tmp/random.txt" cargo test --locked --release -p verified-approval -- --nocapture
cargo run --locked --release -p demo
