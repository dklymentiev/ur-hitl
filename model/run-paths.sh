#!/usr/bin/env bash
# Run the session-path model (hitl-session.pv.in) and the key-chain model (hitl-chain.pv.in) with
# their variants; one summary line per query. Same image and host needs as run.sh.
set -uo pipefail
cd "$(dirname "$0")"
mkdir -p out
run() {  # run <model> <variant flags...>
  local model="$1"; shift
  local name="$model-$(echo "${*:-FULL}" | tr ' ' '+')"
  local flags=""; for f in "$@"; do flags="$flags -D$f"; done
  cpp -P -traditional-cpp $flags "hitl-$model.pv.in" > "out/$name.pv"
  sudo docker run --rm -v "$PWD/out":/m hitl-proverif "$name.pv" > "out/$name.log" 2>&1
  echo "== $name"
  grep -E '^(RESULT|Error)' "out/$name.log" | sed 's/^RESULT /  /'
}
run session
run session LEAK_SESSION
run session NO_POLICY_CHECK
run session NO_POLICY_CHECK LEAK_SESSION
run session PAGE_IGNORES_POLICY
run chain
run chain NO_SIGNER_CHECK
run chain NO_PREV_CHECK
run chain NO_FINGERPRINT
