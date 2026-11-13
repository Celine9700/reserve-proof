package snapshot

import (
	"math/big"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const fixtures = "../../fixtures"

// These roots use a capacity of 8. A change here means the format changed.
const (
	threeRoot   = "0x22ee64984a7bf911917175a27f4d814019cb3bbd295d4ddc710ddf914c57d664"
	droppedRoot = "0x1e6de3032320067dbf916ecd6bd78077cdb81feb8c133073ff5ce09ff1f26982"
)

func good() (contextFile, [][]string) {
	head := contextFile{Context: Context{Version: 1, Network: "local-test-1", BlockHash: "0x" + strings.Repeat("ab", 32),
		Cutoff: "2026-01-31T00:00:00Z", Asset: "test-usd", Decimals: 2, Units: "cent", SnapshotID: "snap-1"}, PopulationCount: 3}
	b := strings.Repeat("0", 61)
	return head, [][]string{
		{"c", "snap-1", "test-usd", "500", b + "1"},
		{"a", "snap-1", "test-usd", "125", b + "2"},
		{"b", "snap-1", "test-usd", "375", b + "3"},
	}
}

func TestP5_01_FixtureMatchesIndependentLedger(t *testing.T) {
	for _, name := range []string{"three", "dropped"} {
		s, err := Load(filepath.Join(fixtures, name, "private"))
		if err != nil {
			t.Fatal(err)
		}
		rec, err := s.Reconcile(filepath.Join(fixtures, name, "roster.csv"))
		if err != nil {
			t.Fatal(err)
		}
		var want struct {
			PopulationCount int    `json:"population_count"`
			LiabilityUnits  string `json:"liability_units"`
			ReserveUnits    string `json:"reserve_units"`
			DifferenceUnits string `json:"difference_units"`
			RosterStatus    string `json:"roster_status"`
			Missing         int    `json:"missing_from_population"`
			Unexpected      int    `json:"not_on_roster"`
		}
		if err := ReadJSON(filepath.Join(fixtures, name, "expected-exact.json"), &want); err != nil {
			t.Fatal(err)
		}
		if len(s.Rows) != want.PopulationCount || s.Total.String() != want.LiabilityUnits ||
			rec.Status != want.RosterStatus || rec.Missing != want.Missing || rec.Unexpected != want.Unexpected {
			t.Errorf("%s: got %d rows, total %s, %+v, want %+v", name, len(s.Rows), s.Total, rec, want)
		}
	}
}

func TestP5_01_ThreeAmountsTotal1000AndBadInputFails(t *testing.T) {
	s, err := parse(good())
	if err != nil || s.Total.Cmp(big.NewInt(1000)) != 0 {
		t.Fatalf("total %v, err %v", s.Total, err)
	}
	cases := map[string]func(*contextFile, [][]string){
		"duplicate reference": func(_ *contextFile, r [][]string) { r[1][0] = "c" },
		"negative":            func(_ *contextFile, r [][]string) { r[0][3] = "-1" },
		"plus sign":           func(_ *contextFile, r [][]string) { r[0][3] = "+1" },
		"fraction":            func(_ *contextFile, r [][]string) { r[0][3] = "1.0" },
		"exponent":            func(_ *contextFile, r [][]string) { r[0][3] = "1e3" },
		"leading zero":        func(_ *contextFile, r [][]string) { r[0][3] = "0500" },
		"hex":                 func(_ *contextFile, r [][]string) { r[0][3] = "0x10" },
		"empty amount":        func(_ *contextFile, r [][]string) { r[0][3] = "" },
		"65 bits":             func(_ *contextFile, r [][]string) { r[0][3] = "18446744073709551616" },
		"other asset":         func(_ *contextFile, r [][]string) { r[0][2] = "test-eur" },
		"other snapshot":      func(_ *contextFile, r [][]string) { r[0][1] = "snap-2" },
		"long reference":      func(_ *contextFile, r [][]string) { r[0][0] = strings.Repeat("x", 17) },
		"zero blinding":       func(_ *contextFile, r [][]string) { r[0][4] = strings.Repeat("0", 62) },
		"unknown version":     func(h *contextFile, _ [][]string) { h.Version = 2 },
		"wrong count":         func(h *contextFile, _ [][]string) { h.PopulationCount = 4 },
		"local time cutoff":   func(h *contextFile, _ [][]string) { h.Cutoff = "2026-01-31T00:00:00+01:00" },
		"impossible date":     func(h *contextFile, _ [][]string) { h.Cutoff = "2026-02-30T00:00:00Z" },
		"no units":            func(h *contextFile, _ [][]string) { h.Units = "" },
	}
	for name, mutate := range cases {
		head, rows := good()
		mutate(&head, rows)
		if _, err := parse(head, rows); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	head, rows := good()
	rows[0][3] = "18446744073709551615"
	if _, err := parse(head, rows); err != nil {
		t.Errorf("largest amount refused: %v", err)
	}
}

func TestP5_02_InputOrderLeavesFrozenRootUnchanged(t *testing.T) {
	for name, want := range map[string]string{"three": threeRoot, "dropped": droppedRoot} {
		s, err := Load(filepath.Join(fixtures, name, "private"))
		if err != nil {
			t.Fatal(err)
		}
		tree, err := s.Tree(8)
		if err != nil {
			t.Fatal(err)
		}
		if got := FormatHash(tree.Root().Hash); got != want {
			t.Errorf("%s root = %s, want %s", name, got, want)
		}
	}
	head, rows := good()
	var first string
	for _, order := range [][]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
		s, err := parse(head, [][]string{rows[order[0]], rows[order[1]], rows[order[2]]})
		if err != nil {
			t.Fatal(err)
		}
		tree, err := s.Tree(8)
		if err != nil {
			t.Fatal(err)
		}
		root := FormatHash(tree.Root().Hash)
		if first == "" {
			first = root
		}
		if root != first {
			t.Errorf("order %v changed the root", order)
		}
	}
}

func claimFor(t *testing.T, s Snapshot) (Claim, Tree) {
	t.Helper()
	tree, err := s.Tree(8)
	if err != nil {
		t.Fatal(err)
	}
	return Claim{Context: s.Context, Count: len(s.Rows), Root: FormatHash(tree.Root().Hash), LiabilityUnits: s.Total.String()}, tree
}

func TestP5_02_ReceiptsAndAnotherSnapshotFails(t *testing.T) {
	head, rows := good()
	s, err := parse(head, rows)
	if err != nil {
		t.Fatal(err)
	}
	claim, tree := claimFor(t, s)
	var receipts []Receipt
	for _, ref := range []string{"a", "b", "c"} {
		r, err := s.Receipt(tree, ref)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyReceipt(claim, 8, r); err != nil {
			t.Errorf("%s: %v", ref, err)
		}
		receipts = append(receipts, r)
	}
	if _, err := s.Receipt(tree, "nobody"); err == nil {
		t.Error("receipt issued for an unknown customer")
	}

	// Changing the snapshot, block or cutoff must change the root, even for the same rows.
	for name, change := range map[string]func(*Context){
		"snapshot": func(c *Context) { c.SnapshotID = "snap-2" },
		"block":    func(c *Context) { c.BlockHash = "0x" + strings.Repeat("cd", 32) },
		"cutoff":   func(c *Context) { c.Cutoff = "2026-02-28T00:00:00Z" },
	} {
		h2, r2 := good()
		change(&h2.Context)
		for i := range r2 {
			r2[i][1] = h2.SnapshotID
		}
		other, err := parse(h2, r2)
		if err != nil {
			t.Fatal(err)
		}
		otherClaim, _ := claimFor(t, other)
		if otherClaim.Root == claim.Root {
			t.Errorf("%s does not affect the root", name)
		}
		r := receipts[0]
		r.SnapshotID = h2.SnapshotID // a new label shouldn't make an old receipt valid
		if VerifyReceipt(otherClaim, 8, r) == nil {
			t.Errorf("receipt accepted under another %s", name)
		}
	}

	for name, change := range map[string]func(*Receipt){
		"amount":      func(r *Receipt) { r.AmountUnits = "126" },
		"reference":   func(r *Receipt) { r.CustomerRef = "aa" },
		"index":       func(r *Receipt) { r.Index = 1 },
		"padding":     func(r *Receipt) { r.Index = 5 },
		"sibling sum": func(r *Receipt) { r.Siblings[0].SumUnits = "374" },
		"short path":  func(r *Receipt) { r.Siblings = r.Siblings[:2] },
		"negative":    func(r *Receipt) { r.Index = -1 },
	} {
		r := receipts[0]
		r.Siblings = slices.Clone(r.Siblings)
		change(&r)
		if VerifyReceipt(claim, 8, r) == nil {
			t.Errorf("receipt with changed %s accepted", name)
		}
	}
}

func TestP5_01_RosterProblems(t *testing.T) {
	s, err := parse(good())
	if err != nil {
		t.Fatal(err)
	}
	if rec, err := s.Reconcile(""); err != nil || rec.Status != "unavailable" {
		t.Errorf("no roster: %+v %v", rec, err)
	}
	if _, err := s.Reconcile("does-not-exist.csv"); err == nil {
		t.Error("a missing roster file must be an error, not a pass")
	}
}
