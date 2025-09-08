#!/usr/bin/env bash
# Try each case and stop if the verifier gives the wrong exit code.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${LEDGER:?set LEDGER to the reference program (make demo does)}"
bin=work/bin

scenario() { # name, ledger fixture arguments, holdings, customer, expected exit code
  local name=$1 fixture=$2 holdings=$3 customer=$4 want=$5 dir=work/demo/$1 code=0
  rm -rf "$dir"
  echo; echo "== $name"
  # shellcheck disable=SC2086
  "$LEDGER" --fixture $fixture --out "$dir"
  cp -r "$dir/holdings/$holdings" "$dir/evidence"
  $bin/prove --input "$dir/private" --roster "$dir/roster.csv" --out "$dir/public" 2>&1
  $bin/prove receipt --input "$dir/private" --bundle "$dir/public" --customer "$customer" --out "$dir/receipts/$customer.json"
  $bin/verify challenge --bundle "$dir/public" --holdings "$dir/evidence"
  $bin/testwallet --holdings "$dir/evidence"
  env -i $bin/verify --bundle "$dir/public" --trust fixtures/trust --holdings "$dir/evidence" \
    --receipt "$dir/receipts/$customer.json" --out "reports/$name.json" || code=$?
  if [ "$code" != "$want" ]; then echo "expected exit code $want, got $code" >&2; exit 1; fi
  "$LEDGER" --check "$dir/private" --roster "$dir/roster.csv" --holdings "$dir/evidence" --claim "$dir/public/claim.json" > "$dir/ledger.json"
  echo "independent ledger     agrees with the claim, difference $(sed -n 's/.*"difference_units": "\(.*\)".*/\1/p' "$dir/ledger.json")"
}

if [ "${1:-}" = large ]; then
  scenario synth-1000 "synth --accounts 1000" exact synth-0000500 0
  cat work/demo/synth-1000/public/run.json
  exit
fi
scenario exact three exact cust-a2 0
scenario deficit three deficit cust-a2 3
scenario dropped dropped exact cust-a2 3
echo
echo "The dropped record leaves 625, which the reserves cover. Only the roster line reveals it."
echo "Open any of them with: make review SCENARIO=dropped"
