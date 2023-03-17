# Input and output schema, version 1

This file is the only thing the Go code and the Rust reference share.

All files are UTF-8. CSV values are unquoted and contain no commas. Money is a base-10 string of
units with no sign, fraction, exponent or leading zero. Unknown versions, unknown JSON fields and
wrong CSV headers are refused.

## Private input (operator)

`context.json`

| Field | Rule |
|---|---|
| `version` | `1` |
| `network`, `asset`, `units`, `snapshot_id` | 1 to 31 characters from `a-z 0-9 . _ : / -` |
| `block_hash` | `0x` and 64 lowercase hex digits |
| `cutoff` | UTC, exactly `YYYY-MM-DDTHH:MM:SSZ` |
| `decimals` | 0 to 36 |
| `population_count` | equals the number of rows |

`rows.csv` with header `customer_ref,snapshot_id,asset,amount_units,blinding`

| Column | Rule |
|---|---|
| `customer_ref` | 1 to 16 characters from `a-z 0-9 _ -`, unique, no meaning to outsiders |
| `snapshot_id`, `asset` | equal to `context.json` |
| `amount_units` | 0 to 2^64 - 1 |
| `blinding` | 31 random bytes as 62 lowercase hex digits, not zero |

`roster.csv` with header `customer_ref`, supplied by someone other than the operator. No duplicates.
Totals stay below 2^84.

## Wallet evidence (verifier)

| File | Supplied by | Content |
|---|---|---|
| `approved.csv` | verifier | `address` |
| `balances.csv` | balance provider | `network,address,block_hash,asset,units` |
| `challenges.json` | verifier, `verify challenge` | id, address, snapshot context, issue and expiry time |
| `responses.json` | wallet holder | challenge id, address, `signed_at`, EIP-191 signature |

## Public bundle

`claim.json` (context, `count`, `root`, `liability_units`, `verifier_id`), `proof.bin`,
`reconciliation.json` (status and counts only), `run.json` (versions and timings).

## Commitment

All values are BN254 scalars. `H(tag; x1, x2, ...)` is gnark's Merkle-Damgard Poseidon2 (width 2,
6 full and 50 partial rounds) whose initial state is SHA-256(tag) reduced into the field.

```text
context = H("reserve-proof/v1/context"; version, network, block_hash first 16 bytes, last 16 bytes,
            cutoff in unix seconds, asset, decimals, units, snapshot_id)
leaf    = H("reserve-proof/v1/leaf"; context, ref, amount, blinding)
node    = H("reserve-proof/v1/node"; left hash, left sum, right hash, right sum)
```

Text is its big-endian byte value. `ref` is left-aligned in 16 bytes, so integer order equals byte
order. Rows are sorted by `ref`. Unused leaves have `ref = amount = blinding = 0`.
