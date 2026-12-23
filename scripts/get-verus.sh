#!/usr/bin/env bash
# Downloads the exact Verus release used here (Linux x86-64) into the given folder.
set -euo pipefail
dir="${1:?usage: get-verus.sh FOLDER}"
version=0.2026.12.20.7c69201
zip="verus-$version-x86-linux.zip"
mkdir -p "$dir"
cd "$dir"
curl -fsSLO "https://github.com/verus-lang/verus/releases/download/release/$version/$zip"
echo "eadaef1792343e7bb8c220d63411d228d898085f5a66bca79e15754cf443b365  $zip" | sha256sum -c
python3 -c "import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall()" "$zip"
chmod +x verus-x86-linux/{verus,rust_verify,z3,cargo-verus}
echo "VERUS=$PWD/verus-x86-linux/verus"
