# Reserve coverage proof for one asset at one cutoff

An operator proves in zero knowledge that a published liability total is the exact sum of a
committed list of customer balances. A verifier checks that proof with its own key, checks signed
wallet evidence, and reports coverage in exact units. All data here is synthetic and every wallet is
a disposable local one.

## Run

```text
make test        Go and Rust tests, and a byte comparison of the frozen fixtures
make demo        the three acceptance scenarios, each ending in a clean verifier process
make review SCENARIO=dropped    http://127.0.0.1:8085/
make mutants     removes each circuit constraint in turn and checks that a test notices
make bench       1,000 synthetic accounts, appended to results/bench.csv
```

`verify` exits 0 only when every line passes, 3 when something fails or is unknown, 1 on a usage error.

## Data flow

```text
 operator (private)                    public bundle              verifier
 rows.csv, context.json --> prove --> claim.json, proof.bin --> verify <-- fixtures/trust, pinned by hash
 roster.csv (outsider) ------^  \---> reconciliation.json ----->  |   <-- approved.csv, balances.csv
                                 \--> run.json                    |   <-- challenges.json, responses.json
 receipt (one customer) ------------------------------------------^
                                                  decision: statement | inclusion | roster | wallets | coverage
```

`internal/snapshot` validates, sorts and commits rows. `internal/proof` holds the circuit and keys.
`internal/reserve` checks wallets and decides. `reference/` is the independent accounting program in
Rust, standard library only. `schema/README.md` defines every file and the commitment, and is all
that the two languages share.

## What the proof states

For the public context, count, root and total: the root commits to exactly `count` rows under that
context, references are strictly increasing 128-bit values and so distinct, every amount is a 64-bit
integer, and the amounts add up to the total. Unused leaves are all zero and come last. The context
is hashed into every leaf. The verifier id is not inside the proof. It only selects one of the keys
whose hashes are compiled into the verifier.

## What it does not state

- **Setup.** The keys come from a local, single-party test setup with no ceremony. Whoever ran it
  could have kept the secret and forged any claim. Real use needs a multi-party ceremony.
- **Completeness.** A dropped customer leaves a valid proof. Only the roster comparison can show it,
  and in the public bundle that comparison is the operator's own report. An auditor who holds the
  private rows can repeat it with `verify --audit-input DIR --audit-roster FILE`.
- **One reference per person.** The proof makes references distinct, not people. An operator could
  give two customers with equal balances the same reference and the same receipt. References must be
  assigned, or checked, by someone other than the operator.
- **One root for everyone.** Customers must all see the same claim. Nothing here publishes it.
- **Wallets.** A signature shows that a key signed, not sole control or absence of debt. Balances
  come from a frozen test provider file and are not proven against a chain.
- **Hash.** Poseidon2 at width 2 is young and its round numbers leave little margin.

## Privacy

| Who sees it | What |
|---|---|
| Public | context, count, total, root, proof, roster counts, wallet addresses in reasons, timings |
| One customer | own row and blinding, own position, and the sums beside their path |
| Operator only | rows, roster, blinding, witnesses |

**A receipt discloses other people's money.** The first sibling sum is one neighbour's exact balance
and the others are subtotals. It is written with mode 0600 and refused inside the public directory.
Use a private membership proof where that is not acceptable. A test scans the public files for every
reference, amount, blinding value and sibling. Fixture blinding is predictable on purpose. Real rows
need 31 bytes from a cryptographic generator, or balances can be guessed from the hashes.

**Evidence expiry.** Challenges live one hour by default and at most 24 hours. Once one expires, the
same files give `unknown`. The page checks again on every load. Signature time is the signer's own
statement, shown apart from the snapshot time.

## Decisions

- **Groth16 on BN254, gnark v0.16.5.** One fixed circuit, small proofs and quick checks. PlonK would
  avoid a setup per circuit but still needs a trusted reference string and usually proves more slowly. That was not measured.
  v0.17.0 was two days old, so this stays on the previous release.
- **Capacities 8 and 1,024**, chosen by population size. The verifier id fixes the capacity.
- **Plain bit decomposition** for ranges, so the proof needs no extra commitment.
- **Uniqueness in the circuit** costs about 260 constraints per row and stops one leaf counting twice.

Deviations from the spec: Rust replaces Python by order of the owner. Wallet evidence is signed fresh
in each run, because frozen signatures would expire. `units` is part of the bound context. The bundle
also states where the roster result came from. Coverage is still calculated when the roster is
incomplete, as the demo requires, with the warning beside it.

## Acceptance

| Task | Tests | Result |
|---|---|---|
| P5-01 | `TestP5_01_*`, Rust `p5_01_*`, fixture comparison in `make test` | pass |
| P5-02 | `TestP5_02_InputOrderLeavesFrozenRootUnchanged`, `TestP5_02_ReceiptsAndAnotherSnapshotFails` | pass |
| P5-03 | `TestP5_03_ValidClaimPassesInACleanProcess`, `..._CheatingWitnessesAreUnsatisfiable`, `..._EveryPublicFieldIsBound`, `..._ProverCannotSupplyTheKey` | pass |
| P5-04 | `TestP5_04_ValidEvidenceAddsUpOnce`, `TestP5_04_BadEvidenceIsUnknownNeverANumber` | pass |
| P5-05 | `TestP5_05_IncludedCustomerStillSeesADeficit`, `..._MissingEvidenceIsUnknown`, `..._DemoScenarios`, `..._ScreenAnswersOnlyToLoopback` | pass |
| P5-06 | `TestP5_06_PublicFilesHoldNoPrivateValues`, `make bench` | pass at 1,000 accounts, larger sizes open |

## Measurements

One run of `make bench` on 1,000 synthetic accounts, machine otherwise idle: WSL2, Core i7-1370P, 15 GB, Go
1.26.8, `GOMAXPROCS=20`. `results/bench.csv` also holds an earlier run with `GOMAXPROCS=6` on a busy machine, which
took two to four times as long for the proving stages.

| Stage | Time | Peak memory |
|---|---|---|
| Tree | 0.08 s | 11 MiB |
| Compile circuit (1,865,645 constraints) | 10.7 s | 1,779 MiB |
| Setup (once per circuit) | 190 s | 2,693 MiB |
| Prove, with the prover's own check | 15.3 s | 2,595 MiB |
| Verify | 1.7 ms | 1,398 MiB, held by the prover in the same process |

The proof is 164 bytes. Largest complete run: 1,000 accounts. Set `GOMAXPROCS=1`, `2` or `4` to compare
worker counts. That comparison has not been run. There is no queue, so there is no queue delay.

The commands themselves also ran on the 1,000 accounts with the pinned key (`make e2e-1000`): 67.8 s to
compile and load the key, 46.8 s to prove, all five lines passing in a separate verifier process. The
701 MB proving key is not in the repository. A fresh clone needs `make setup-1000` first, which changes
the pin.

## Limits

- 10,000 accounts and more were not run. A single circuit stops at 1,024 rows, and splitting the
  population into batches is the P5-07 extension.
- The commitment has no second implementation. The native tree and the circuit are separate code but
  both come from the gnark project. The Rust program checks accounting only, not hashes.
- Text fields hold 31 characters, too short for a full CAIP-19 token identifier.
- `make setup` replaces the keys. Commit `fixtures/trust` and `internal/proof/pins.txt` together.

## License

The original Go code, Rust reference implementation and documentation are licensed
under [Apache 2.0](LICENSE). Dependencies retain their own licenses.
