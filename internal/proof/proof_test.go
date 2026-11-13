package proof

import (
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/poseidon2"
	"github.com/consensys/gnark-crypto/hash"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"

	"reserveproof/internal/snapshot"
)

const (
	trustDir = "../../fixtures/trust"
	keysDir  = "../../fixtures/keys"
	capacity = SmallCapacity
)

// cell holds a test row as raw field elements, even when the row is invalid.
type cell struct{ active, ref, amount, blinding fr.Element }

type statement struct {
	ctx          [snapshot.ContextSize]fr.Element
	cells        []cell
	count, total fr.Element
	root         *fr.Element // nil uses the root computed from these rows
}

func el(v int64) fr.Element {
	var e fr.Element
	e.SetInt64(v) // negative values wrap around the modulus
	return e
}

func pow2(n uint) fr.Element {
	var e fr.Element
	e.SetBigInt(new(big.Int).Lsh(big.NewInt(1), n))
	return e
}

func plus(a, b fr.Element) fr.Element { return *new(fr.Element).Add(&a, &b) }

func testContext(id string) [snapshot.ContextSize]fr.Element {
	c := snapshot.Context{Version: 1, Network: "n", BlockHash: "0x" + strings.Repeat("ab", 32), Cutoff: "2026-01-31T00:00:00Z",
		Asset: "a", Decimals: 2, Units: "u", SnapshotID: id}
	e, err := c.Elements()
	if err != nil {
		panic(err)
	}
	return e
}

// honest is 125 + 375 + 500 = 1000 with references 10, 20 and 30.
func honest() *statement {
	s := &statement{ctx: testContext("s1"), cells: make([]cell, capacity), count: el(3), total: el(1000)}
	for i, amount := range []int64{125, 375, 500} {
		s.cells[i] = cell{el(1), el(int64(10 * (i + 1))), el(amount), el(int64(1000 + i))}
	}
	return s
}

func (s *statement) nativeRoot() fr.Element {
	leaves := make([]snapshot.Leaf, len(s.cells))
	for i, c := range s.cells {
		leaves[i] = snapshot.Leaf{Ref: c.ref, Amount: c.amount, Blinding: c.blinding}
	}
	tree, err := snapshot.BuildTree(s.ctx, leaves)
	if err != nil {
		panic(err)
	}
	return tree.Root().Hash
}

func (s *statement) solve(t *testing.T, ccs constraint.ConstraintSystem) error {
	t.Helper()
	root := s.root
	if root == nil {
		r := s.nativeRoot()
		root = &r
	}
	c := NewCircuit(len(s.cells))
	for i, e := range s.ctx {
		c.Context[i] = e
	}
	c.Count, c.Root, c.Total = s.count, *root, s.total
	for i, x := range s.cells {
		c.Active[i], c.Refs[i], c.Amounts[i], c.Blindings[i] = x.active, x.ref, x.amount, x.blinding
	}
	w, err := frontend.NewWitness(c, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	return ccs.IsSolved(w)
}

func TestP5_03_CircuitAgreesWithNativeTree(t *testing.T) {
	ccs, err := Compile(capacity)
	if err != nil {
		t.Fatal(err)
	}
	for rows := 1; rows <= capacity; rows++ {
		s := &statement{ctx: testContext(fmt.Sprintf("s%d", rows)), cells: make([]cell, capacity), count: el(int64(rows))}
		for i := range rows {
			var amount, blinding fr.Element
			amount.SetUint64(^uint64(0) - uint64(i)) // start at the largest uint64 and count down
			blinding.MustSetRandom()
			s.cells[i] = cell{el(1), el(int64(i*i + 1)), amount, blinding}
			s.total.Add(&s.total, &amount)
		}
		if err := s.solve(t, ccs); err != nil {
			t.Errorf("%d honest rows refused: %v", rows, err)
		}
	}
}

// Rebuild the root for each bad input. Otherwise a stale root could make
// the test pass for the wrong reason.
func TestP5_03_CheatingWitnessesAreUnsatisfiable(t *testing.T) {
	ccs, err := Compile(capacity)
	if err != nil {
		t.Fatal(err)
	}
	if err := honest().solve(t, ccs); err != nil {
		t.Fatalf("honest witness refused: %v", err)
	}
	cheats := map[string]func(*statement){
		"negative amount wraps the field": func(s *statement) { s.cells[0].amount, s.total = el(-100), el(775) },
		"amount of 2^64":                  func(s *statement) { s.cells[0].amount, s.total = pow2(64), plus(pow2(64), el(875)) },
		"total one too small":             func(s *statement) { s.total = el(999) },
		"total omits a row":               func(s *statement) { s.total = el(625) },
		"hidden money in padding":         func(s *statement) { s.cells[3].amount, s.total = el(50), el(1050) },
		"negative money in padding":       func(s *statement) { s.cells[7].amount, s.total = el(-50), el(950) },
		"hidden person in padding":        func(s *statement) { s.cells[3].ref = el(40) },
		"blinding in padding":             func(s *statement) { s.cells[3].blinding = el(1) },
		"count too low":                   func(s *statement) { s.count = el(2) },
		"count too high":                  func(s *statement) { s.count = el(4) },
		"gap between rows": func(s *statement) {
			s.cells[1], s.cells[2], s.cells[3] = cell{}, s.cells[1], s.cells[2]
		},
		"padding before rows": func(s *statement) {
			s.cells[0], s.cells[1], s.cells[2], s.cells[3] = cell{}, s.cells[0], s.cells[1], s.cells[2]
		},
		"reused leaf":                    func(s *statement) { s.cells[2], s.total = s.cells[1], el(875) },
		"same person, two amounts":       func(s *statement) { s.cells[2].ref = s.cells[1].ref },
		"unsorted rows":                  func(s *statement) { s.cells[0], s.cells[1] = s.cells[1], s.cells[0] },
		"reference zero":                 func(s *statement) { s.cells[0].ref = el(0) },
		"reference over 128 bits":        func(s *statement) { s.cells[2].ref = plus(pow2(128), el(5)) },
		"negative flag lowers the count": func(s *statement) { s.cells[3].active, s.count = el(-1), el(2) },
		"empty population":               func(s *statement) { s.cells, s.count, s.total = make([]cell, capacity), el(0), el(0) },
		"root of another snapshot": func(s *statement) {
			root := (&statement{ctx: testContext("s2"), cells: s.cells}).nativeRoot()
			s.root = &root
		},
		"root of other rows": func(s *statement) {
			cells := slices.Clone(s.cells)
			cells[1].amount = el(1)
			root := (&statement{ctx: s.ctx, cells: cells}).nativeRoot()
			s.root = &root
		},
		"understated child sum inside the root": func(s *statement) {
			root := forgedTop(s, el(-100))
			s.root, s.total = &root, el(900)
		},
		"leaf hash used as a node": func(s *statement) { root := retagged(s); s.root = &root },
	}
	for name, cheat := range cheats {
		t.Run(name, func(t *testing.T) {
			s := honest()
			cheat(s)
			if s.solve(t, ccs) == nil {
				t.Error("a false statement satisfied the circuit")
			}
		})
	}
}

func chain(iv fr.Element, in ...fr.Element) fr.Element {
	h := hash.NewMerkleDamgardElement(poseidon2.NewCompressor(poseidon2.NewDefaultPermutation()), iv)
	h.WriteElements(in...)
	return h.SumDigest()
}

// levels builds the tree with a custom node tag without calling snapshot.BuildTree.
func levels(s *statement, nodeIV, shift fr.Element) fr.Element {
	ctx := chain(snapshot.ContextIV, s.ctx[:]...)
	var h, sum []fr.Element
	for _, c := range s.cells {
		h, sum = append(h, chain(snapshot.LeafIV, ctx, c.ref, c.amount, c.blinding)), append(sum, c.amount)
	}
	for len(h) > 1 {
		if len(h) == 2 {
			sum[0].Add(&sum[0], &shift)
		}
		for i := range len(h) / 2 {
			h[i] = chain(nodeIV, h[2*i], sum[2*i], h[2*i+1], sum[2*i+1])
			sum[i] = plus(sum[2*i], sum[2*i+1])
		}
		h, sum = h[:len(h)/2], sum[:len(sum)/2]
	}
	return h[0]
}

func forgedTop(s *statement, shift fr.Element) fr.Element { return levels(s, snapshot.NodeIV, shift) }
func retagged(s *statement) fr.Element                    { return levels(s, snapshot.LeafIV, fr.Element{}) }

func TestP5_03_TestTreeMatchesLibraryTree(t *testing.T) {
	if s := honest(); forgedTop(s, fr.Element{}) != s.nativeRoot() {
		t.Error("the forging helper does not reproduce the honest root, so its cheats prove nothing")
	}
}

func proveFixture(t *testing.T, name string) (*Prover, snapshot.Claim, []byte) {
	t.Helper()
	s, err := snapshot.Load(filepath.Join("../../fixtures", name, "private"))
	if err != nil {
		t.Fatal(err)
	}
	tree, err := s.Tree(capacity)
	if err != nil {
		t.Fatal(err)
	}
	p, err := LoadProver(capacity, keysDir, trustDir)
	if err != nil {
		t.Fatal(err)
	}
	claim, raw, err := p.Prove(s, tree.Root().Hash)
	if err != nil {
		t.Fatal(err)
	}
	return p, claim, raw
}

func TestP5_03_EveryPublicFieldIsBound(t *testing.T) {
	_, claim, raw := proveFixture(t, "three")
	v, err := LoadVerifier(trustDir, claim.VerifierID)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Verify(claim, raw); err != nil {
		t.Fatalf("honest proof refused: %v", err)
	}
	_, other, _ := proveFixture(t, "dropped")
	for name, change := range map[string]func(*snapshot.Claim){
		"network":        func(c *snapshot.Claim) { c.Network = "mainnet" },
		"block hash":     func(c *snapshot.Claim) { c.BlockHash = "0x6" + c.BlockHash[3:] },
		"block hash end": func(c *snapshot.Claim) { c.BlockHash = c.BlockHash[:65] + "e" },
		"cutoff":         func(c *snapshot.Claim) { c.Cutoff = "2026-01-31T00:00:01Z" },
		"asset":          func(c *snapshot.Claim) { c.Asset = "test-eur" },
		"decimals":       func(c *snapshot.Claim) { c.Decimals = 6 },
		"units":          func(c *snapshot.Claim) { c.Units = "dollar" },
		"snapshot":       func(c *snapshot.Claim) { c.SnapshotID = "snap-2026-02-28" },
		"count":          func(c *snapshot.Claim) { c.Count = 4 },
		"count over cap": func(c *snapshot.Claim) { c.Count = 9 },
		"root":           func(c *snapshot.Claim) { c.Root = other.Root },
		"total":          func(c *snapshot.Claim) { c.LiabilityUnits = "999" },
		"total + 2^64":   func(c *snapshot.Claim) { c.LiabilityUnits = "18446744073709552616" },
		"version":        func(c *snapshot.Claim) { c.Version = 2 },
		"verifier":       func(c *snapshot.Claim) { c.VerifierID = strings.Repeat("0", 64) },
	} {
		c := claim
		change(&c)
		if v.Verify(c, raw) == nil {
			t.Errorf("proof accepted with a different %s", name)
		}
	}
	for name, bad := range map[string][]byte{
		"empty": {}, "truncated": raw[:len(raw)-1], "trailing": append(slices.Clone(raw), 0),
		"flipped": append([]byte{raw[0] ^ 1}, raw[1:]...), "huge": make([]byte, 1<<20),
	} {
		if v.Verify(claim, bad) == nil {
			t.Errorf("%s proof accepted", name)
		}
	}
	// The first 128 bytes hold three Groth16 points. This circuit leaves the
	// commitment slot after them unused. For that slot, just check for a crash.
	for i := range raw {
		bad := slices.Clone(raw)
		bad[i] ^= 1
		if v.Verify(claim, bad) == nil && i < 128 {
			t.Errorf("proof accepted with byte %d changed", i)
		}
	}
}

func TestP5_03_ProverCannotSupplyTheKey(t *testing.T) {
	s, err := snapshot.Load("../../fixtures/three/private")
	if err != nil {
		t.Fatal(err)
	}
	tree, err := s.Tree(capacity)
	if err != nil {
		t.Fatal(err)
	}
	ccs, err := Compile(capacity)
	if err != nil {
		t.Fatal(err)
	}
	rogue, err := NewEphemeralProver(capacity, ccs)
	if err != nil {
		t.Fatal(err)
	}
	claim, raw, err := rogue.Prove(s, tree.Root().Hash)
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := PinnedID(capacity)
	if err != nil {
		t.Fatal(err)
	}
	trusted, err := LoadVerifier(trustDir, pinned)
	if err != nil {
		t.Fatal(err)
	}
	claim.VerifierID = pinned
	if trusted.Verify(claim, raw) == nil {
		t.Error("a proof made with the prover's own setup was accepted")
	}

	// Swapping in a different file should trip the hash check.
	dir := t.TempDir()
	f, err := os.Create(vkPath(dir, capacity))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rogue.ver.vk.WriteRawTo(f); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := LoadVerifier(dir, pinned); err == nil {
		t.Error("a replaced verification key was accepted")
	}
	if _, err := LoadVerifier(trustDir, "cap-8.vk"); err == nil {
		t.Error("an unpinned verifier id was accepted")
	}
}

func TestP5_03_ProverRefusesFalseClaims(t *testing.T) {
	p, _, _ := proveFixture(t, "three")
	s, err := snapshot.Load("../../fixtures/three/private")
	if err != nil {
		t.Fatal(err)
	}
	tree, err := s.Tree(capacity)
	if err != nil {
		t.Fatal(err)
	}
	s.Total = big.NewInt(999)
	if _, _, err := p.Prove(s, tree.Root().Hash); err == nil {
		t.Error("proved a wrong total")
	}
}

func TestP5_03_SetupWritesMatchingRecords(t *testing.T) {
	dir := t.TempDir()
	pin := filepath.Join(dir, "pins.txt")
	if err := os.WriteFile(pin, []byte("8 old\n1024 kept\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := Setup(capacity, dir, dir, pin)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(pin)
	if err != nil {
		t.Fatal(err)
	}
	if want := "1024 kept\n8 " + p.VerifierSHA + "\n"; string(got) != want {
		t.Errorf("pins are %q, want %q", got, want)
	}
	if v, err := loadPinned(dir, capacity, p.VerifierSHA); err != nil || v.Capacity != capacity {
		t.Errorf("new verification key does not load: %v", err)
	}
	if _, err := readProvingKey(pkPath(dir, capacity), p.ProvingSHA); err != nil {
		t.Errorf("new proving key does not load: %v", err)
	}
	if _, err := readProvingKey(pkPath(dir, capacity), p.VerifierSHA); err == nil {
		t.Error("a proving key with another hash was accepted")
	}
	var frozen Provenance
	if err := snapshot.ReadJSON(provenancePath(trustDir, capacity), &frozen); err != nil {
		t.Fatal(err)
	}
	if p.CircuitSHA != frozen.CircuitSHA {
		t.Error("the circuit no longer matches the frozen keys")
	}
}
