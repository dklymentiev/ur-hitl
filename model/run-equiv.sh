#!/usr/bin/env bash
# Run the answer-indistinguishability model (hitl-equiv.pv.in), its ablations and the sanity check.
# A run ends with "Observational equivalence is true" or with a trace. After a trace ProVerif goes on
# looking for simplified biprocesses for a long time, so the container is stopped at the first
# RESULT line: the trace is already the answer.
set -uo pipefail
cd "$(dirname "$0")"
mkdir -p out
for v in FULL CONTENT_DIFF NO_SEALED_COPY_CHECK NO_CROSS_BINDING LEAK_ANSWER; do
  cpp -P -traditional-cpp -D"$v" hitl-equiv.pv.in > "out/equiv-$v.pv"
  name="hitl-equiv-$v"
  sudo docker rm -f "$name" >/dev/null 2>&1
  sudo docker run -d --name "$name" -v "$PWD/out":/m hitl-proverif "equiv-$v.pv" >/dev/null
  start=$(date +%s)
  while :; do
    sudo docker logs "$name" > "out/equiv-$v.log" 2>&1
    grep -qE '^(RESULT|Error)' "out/equiv-$v.log" && break
    [ "$(sudo docker inspect -f '{{.State.Running}}' "$name")" = true ] || break
    [ $(( $(date +%s) - start )) -ge 1800 ] && { echo "  timeout"; break; }
    sleep 5
  done
  sudo docker rm -f "$name" >/dev/null 2>&1
  echo "== $v ($(( $(date +%s) - start ))s)"
  grep -E '^(RESULT|Error)' "out/equiv-$v.log" | head -1 | sed 's/^RESULT /  /'
done
