SHELL := bash
.SHELLFLAGS := -euo pipefail -c
.DELETE_ON_ERROR:
export CARGO_TARGET_DIR ?= $(CURDIR)/reference/target
LEDGER := $(CARGO_TARGET_DIR)/release/ledger
BIN := work/bin
# Aim for 3 GB on the 1,000-account run. Set GOMAXPROCS to try more or fewer workers.
LARGE := GOMEMLIMIT=2800MiB

.PHONY: test test-go test-ledger mutants demo review bench setup setup-1000 e2e-1000 clean

test:
	$(MAKE) -j2 test-go test-ledger

# Go's test cache can't see the binaries we build inside the tests. Run them every time.
test-go:
	go vet ./...
	go test -count=1 ./...

# The Rust ledger should recreate every fixture byte for byte.
test-ledger: $(LEDGER)
	cd reference && cargo test --locked --quiet
	rm -rf work/regen && mkdir -p work/regen
	for f in three dropped; do $(LEDGER) --fixture $$f --out work/regen/$$f; diff -r fixtures/$$f work/regen/$$f; done

$(LEDGER): $(wildcard reference/src/*.rs) reference/Cargo.toml reference/Cargo.lock
	cd reference && cargo build --release --locked --quiet

# Drop one rule at a time. If the tests still pass, we missed something. Takes about 3 minutes.
mutants:
	scripts/mutants.sh

demo: $(LEDGER)
	mkdir -p $(BIN) && go build -o $(BIN)/ ./cmd/prove ./cmd/verify ./cmd/testwallet
	LEDGER=$(LEDGER) scripts/demo.sh

# make review SCENARIO=exact|deficit|dropped, after make demo
SCENARIO ?= dropped
review:
	go run ./cmd/review --bundle work/demo/$(SCENARIO)/public --holdings work/demo/$(SCENARIO)/evidence --receipt work/demo/$(SCENARIO)/receipts/cust-a2.json

bench: $(LEDGER)
	$(LEDGER) --fixture synth --accounts 1000 --out work/synth-1000
	$(LARGE) go run ./cmd/bench --input work/synth-1000/private --out results/bench.csv

# When the keys change, commit fixtures/trust and internal/proof/pins.txt together.
setup:
	go run ./cmd/prove setup --capacity 8
setup-1000:
	$(LARGE) go run ./cmd/prove setup --capacity 1024

# Run the CLI on 1,000 accounts. Run setup-1000 once to get the proving key.
e2e-1000: $(LEDGER)
	mkdir -p $(BIN) && go build -o $(BIN)/ ./cmd/prove ./cmd/verify ./cmd/testwallet
	LEDGER=$(LEDGER) $(LARGE) scripts/demo.sh large

clean:
	rm -rf work
