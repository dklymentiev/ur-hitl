#!/usr/bin/env bash
# Run the hitl model and each ablation through ProVerif; one summary line per query.
# Needs the hitl-proverif image (Dockerfile here) and cpp on the host.
set -uo pipefail
cd "$(dirname "$0")"
mkdir -p out
for v in FULL NO_SEALED_COPY_CHECK NO_CROSS_BINDING NO_CREATION_HASH NO_SINGLE_USE NO_RECORD_CHECK; do
  cpp -P -traditional-cpp -D"$v" hitl.pv.in > "out/$v.pv"
  sudo docker run --rm -v "$PWD/out":/m hitl-proverif "$v.pv" > "out/$v.log" 2>&1
  echo "== $v"
  grep -E '^(RESULT|Error)' "out/$v.log" | sed 's/^RESULT /  /'
done
