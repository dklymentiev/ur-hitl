#!/usr/bin/env bash
# One run of the test suites on the tree in the current directory, for tests/mutation.py.
#   mutation_suite.sh caller|page|all
# Needs the Python requirements, Node with puppeteer-core, Chromium and a writable /var/hitl-data; it
# empties that directory and stops every gunicorn it can see, so run it in a throwaway container.
# Exit 0: every suite passed. Exit 1: a suite failed; "KILLED_BY <suite>" says which.
# Cheap suites first, stop at the first failure. tools/release.py check is left out on purpose: it
# fails on any changed byte of app.js, which says nothing about whether a check is tested.
set -u
side="$1"
W="$PWD"
export HITL_ORIGIN=http://localhost:8080 HITL_DB=/var/hitl-data/hitl.sqlite

fail() { echo "KILLED_BY $1"; grep -m3 '^FAIL' /tmp/suite.log; tail -n 3 /tmp/suite.log; stop_service; exit 1; }

py() {
  timeout 900 python "$1" > /tmp/suite.log 2>&1
  local rc=$?
  { [ $rc -ne 0 ] || grep -q '^FAIL' /tmp/suite.log; } && fail "$1"
  echo "ok $1"
}

start_service() {
  rm -rf /var/hitl-data/* /tmp/hs-*
  (cd "$W/server" && exec gunicorn -c ../deploy/gunicorn.conf.py hitl.app:application > /tmp/gunicorn.log 2>&1) &
  for i in $(seq 1 60); do curl -fs http://localhost:8080/ >/dev/null && return 0; sleep 0.5; done
  echo "KILLED_BY service-start"; tail -n 5 /tmp/gunicorn.log; exit 1
}
stop_service() { pkill -f 'gunicorn' >/dev/null 2>&1; sleep 1; }

js() {
  local state; state=$(mktemp -d /tmp/hs-XXXX)
  HITL_URL=http://localhost:8080 ADMIN="python $W/server/bin/admin.py" \
  CALLER="env HITL_STATE=$state HITL_URL=http://localhost:8080 python $W/caller/hitl.py" \
  DB=/var/hitl-data/hitl.sqlite PY=python CHROME=/usr/bin/chromium \
  COPY=true COPY_TARGET= DB_PY="python -c" \
  timeout 1200 node "$1" > /tmp/suite.log 2>&1
  local rc=$?
  { [ $rc -ne 0 ] || grep -q '^FAIL' /tmp/suite.log; } && fail "$1"
  echo "ok $1"
}

if [ "$side" = caller ] || [ "$side" = all ]; then
  py tests/vectors.py
  py tests/hostile.py
  py tests/relay.py
fi
if [ "$side" = page ] || [ "$side" = all ]; then
  timeout 300 node tests/vectors.mjs > /tmp/suite.log 2>&1 && ! grep -q '^FAIL' /tmp/suite.log || fail tests/vectors.mjs
  echo "ok tests/vectors.mjs"
fi
start_service
js tests/e2e.mjs
js tests/relay.mjs
js tests/literature.mjs
stop_service
exit 0
