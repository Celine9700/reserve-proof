#!/usr/bin/env bash
# Drop one rule at a time and check that the bad input now slips through.
# A Go build overlay keeps the edits out of the source files.
set -euo pipefail
cd "$(dirname "$0")/.."
src=$PWD/internal/proof/circuit.go
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
survived=0
mutants=$(grep -nE '^\s*(api\.AssertIs|bits\.ToBinary)' "$src" | cut -d: -f1)
for line in $mutants; do
  # Keep the arguments in use so the mutant still compiles.
  sed -E "${line}s/api\.AssertIsEqual\((.*)\)$/_, _ = \1/; ${line}s/api\.AssertIsBoolean\((.*)\)$/_ = \1/; ${line}s/bits\.ToBinary\(api, ([a-z]+),.*$/_ = \1/" "$src" > "$tmp/circuit.go"
  printf '{"Replace":{"%s":"%s"}}' "$src" "$tmp/circuit.go" > "$tmp/overlay.json"
  text=$(sed -n "${line}p" "$src" | sed 's/^\s*//')
  if go test -overlay "$tmp/overlay.json" -run 'TestP5_03_CheatingWitnesses' ./internal/proof > "$tmp/log" 2>&1; then
    echo "SURVIVED  $text"; survived=1
  elif grep -q 'a false statement satisfied the circuit' "$tmp/log"; then
    echo "caught    $text"; grep -oP '(?<=CheatingWitnessesAreUnsatisfiable/)\S+' "$tmp/log" | sort -u | sed 's/^/            by /'
  else
    echo "BROKEN    $text"; tail -5 "$tmp/log"; survived=1
  fi
done
exit $survived
