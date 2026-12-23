#!/usr/bin/env bash
# Checks every proof. --no-cheating rejects any assumed or skipped step.
# Set VERUS to the verus binary from release 0.2026.12.20.7c69201.
set -euo pipefail
cd "$(dirname "$0")/.."
"${VERUS:-verus}" --crate-type=lib --triggers-mode silent --no-cheating verified/src/lib.rs "$@"
