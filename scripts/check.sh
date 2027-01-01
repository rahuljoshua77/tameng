#!/usr/bin/env bash
# check.sh: runs the checks of this project and prints one line for each.
#
#   ./scripts/check.sh quick   format, build, vet, dashboards, detection rules
#   ./scripts/check.sh         the same, all tests and the evaluation
#   ./scripts/check.sh race    the same, and the tests with the race detector
#
# The full output of each step is in bin/check/. Nothing in the project is
# changed, and no server is started that stays.
set -u
cd "$(dirname "$0")/.." || exit 1
mode=${1:-full}
case $mode in quick | full | race) ;; *) sed -n '2,9p' "$0"; exit 2 ;; esac
logs=bin/check
mkdir -p "$logs" && rm -f "$logs"/*.txt
failed=()

step() { # name, command...
  local name=$1 log="$logs/$1.txt" from=$SECONDS
  shift
  printf '%-12s' "$name"
  if "$@" >"$log" 2>&1; then
    echo "PASS  $((SECONDS - from)) s"
    return
  fi
  echo "FAIL  $((SECONDS - from)) s"
  failed+=("$name")
}

format() { local l; l=$(gofmt -l cmd embed internal tools caddy) && [ -z "$l" ] || { echo "run gofmt -w on:"; echo "$l"; return 1; }; }
dashboards() {
  command -v node >/dev/null || { echo "node is not installed"; return 1; }
  local f bad=0
  for f in internal/admin/ui/*.js internal/soc/ui/static/js/*.js; do node --check "$f" || bad=1; done
  return $bad
}

step format format
step build make build
step vet go vet ./...
step dashboards dashboards
step rules ./bin/tameng rules test internal/soc/rules/*.yml
if [ "$mode" != quick ]; then
  step modules go mod tidy -diff
  step tests go test ./...
  step evaluation make eval
fi
[ "$mode" = race ] && step race make race

echo
if [ ${#failed[@]} -eq 0 ]; then
  echo "Everything passed ($mode)."
  exit 0
fi
echo "Failed: ${failed[*]}. The lines that matter:"
for name in "${failed[@]}"; do
  echo
  echo "== $name ($logs/$name.txt)"
  # Tests that passed say nothing about the failure.
  grep -vE '^ok |no test files|^(=== |--- PASS|PASS$)' "$logs/$name.txt" | tail -n 25 | cut -c1-300
done
exit 1
