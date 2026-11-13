// Package reserveproof tests the CLI by running each command in its own process.
package reserveproof

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"reserveproof/internal/reserve"
	"reserveproof/internal/snapshot"
)

var bin string

func TestMain(m *testing.M) {
	code := func() int {
		dir, err := os.MkdirTemp("", "reserve-e2e")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer os.RemoveAll(dir)
		bin = dir
		build := exec.Command("go", "build", "-o", dir+string(filepath.Separator), "./cmd/prove", "./cmd/verify", "./cmd/testwallet")
		if out, err := build.CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "%v\n%s", err, out)
			return 1
		}
		return m.Run()
	}()
	os.Exit(code)
}

// run starts a command with an empty environment and returns its exit code.
func run(t *testing.T, name string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(filepath.Join(bin, name), args...)
	cmd.Env = []string{}
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return string(out), cmd.ProcessState.ExitCode()
}

func must(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, code := run(t, name, args...); code != 0 {
		t.Fatalf("%s %v: exit %d\n%s", name, args, code, out)
	}
}

func copyTree(t *testing.T, from, to string) {
	t.Helper()
	if err := os.CopyFS(to, os.DirFS(from)); err != nil {
		t.Fatal(err)
	}
}

type site struct{ dir, public, holdings, receipt string }

// publish builds a proof for the test data and gets new wallet signatures.
func publish(t *testing.T, fixture, holdings, customer string) site {
	t.Helper()
	dir := t.TempDir()
	copyTree(t, filepath.Join("fixtures", fixture), dir)
	s := site{dir, filepath.Join(dir, "public"), filepath.Join(dir, "holdings", holdings), filepath.Join(dir, "receipts", "one.json")}
	must(t, "prove", "--input", dir+"/private", "--roster", dir+"/roster.csv", "--out", s.public)
	must(t, "prove", "receipt", "--input", dir+"/private", "--bundle", s.public, "--customer", customer, "--out", s.receipt)
	must(t, "verify", "challenge", "--bundle", s.public, "--holdings", s.holdings)
	must(t, "testwallet", "--holdings", s.holdings)
	return s
}

func decide(t *testing.T, args ...string) (reserve.Decision, int) {
	t.Helper()
	report := filepath.Join(t.TempDir(), "decision.json")
	out, code := run(t, "verify", append(args, "--trust", "fixtures/trust", "--out", report)...)
	var d reserve.Decision
	if err := snapshot.ReadJSON(report, &d); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return d, code
}

func TestP5_03_ValidClaimPassesInACleanProcess(t *testing.T) {
	s := publish(t, "three", "exact", "cust-b5")
	// Give the verifier just the public bundle and wallet evidence.
	clean := t.TempDir()
	copyTree(t, s.public, clean+"/bundle")
	copyTree(t, s.holdings, clean+"/holdings")
	if err := os.RemoveAll(s.dir); err != nil {
		t.Fatal(err)
	}
	args := []string{"--bundle", clean + "/bundle", "--holdings", clean + "/holdings"}
	if d, code := decide(t, args...); code != 0 || d.StatementStatus != "valid" || d.CoverageStatus != "covered" {
		t.Fatalf("exit %d, %+v", code, d)
	}

	raw, err := os.ReadFile(clean + "/bundle/claim.json")
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string][2]string{
		"root":  {`"root": "0x2`, `"root": "0x1`},
		"count": {`"count": 3`, `"count": 2`},
		"asset": {`"test-usd"`, `"test-eur"`},
		"total": {`"1000"`, `"999"`},
	} {
		changed := bytes.Replace(raw, []byte(edit[0]), []byte(edit[1]), 1)
		if bytes.Equal(changed, raw) {
			t.Fatalf("edit for %s did not apply", name)
		}
		if err := os.WriteFile(clean+"/bundle/claim.json", changed, 0o600); err != nil {
			t.Fatal(err)
		}
		d, code := decide(t, args...)
		if code != 3 || d.StatementStatus != "invalid" || d.CoverageStatus != "unknown" || d.DifferenceUnits != "" {
			t.Errorf("wrong %s: exit %d, %+v", name, code, d)
		}
	}
}

func TestP5_05_DemoScenarios(t *testing.T) {
	type want struct {
		roster, reserves, coverage, difference string
		code                                   int
	}
	for name, c := range map[string]struct {
		fixture, holdings string
		want
	}{
		"exact":   {"three", "exact", want{"complete", "verified", "covered", "0", 0}},
		"deficit": {"three", "deficit", want{"complete", "verified", "deficit", "-1", 3}},
		"dropped": {"dropped", "exact", want{"incomplete", "verified", "covered", "375", 3}},
	} {
		t.Run(name, func(t *testing.T) {
			s := publish(t, c.fixture, c.holdings, "cust-a2")
			args := []string{"--bundle", s.public, "--holdings", s.holdings, "--receipt", s.receipt}
			d, code := decide(t, args...)
			got := want{d.RosterStatus, d.ReserveStatus, d.CoverageStatus, d.DifferenceUnits, code}
			if got != c.want || d.StatementStatus != "valid" || d.InclusionStatus != "included" {
				t.Errorf("got %+v and %+v", got, d)
			}
			// An auditor with the private rows should get the same roster result.
			d, _ = decide(t, append(args, "--audit-input", s.dir+"/private", "--audit-roster", s.dir+"/roster.csv")...)
			if d.RosterStatus != c.roster || d.RosterSource != "recomputed" {
				t.Errorf("audit: %s from %s", d.RosterStatus, d.RosterSource)
			}
		})
	}
}

func TestP5_05_MissingEvidenceIsUnknown(t *testing.T) {
	s := publish(t, "three", "exact", "cust-a2")
	if err := os.Remove(s.holdings + "/responses.json"); err != nil {
		t.Fatal(err)
	}
	d, code := decide(t, "--bundle", s.public, "--holdings", s.holdings, "--receipt", s.receipt)
	if code != 3 || d.InclusionStatus != "included" || d.ReserveStatus != "unknown" || d.CoverageStatus != "unknown" ||
		d.DifferenceUnits != "" || d.ReserveUnits != "" {
		t.Errorf("exit %d, %+v", code, d)
	}
}

func TestP5_05_RosterReportCannotContradictTheClaim(t *testing.T) {
	s := publish(t, "dropped", "exact", "cust-a2")
	path := s.public + "/reconciliation.json"
	var honest snapshot.Reconciliation
	if err := snapshot.ReadJSON(path, &honest); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*snapshot.Reconciliation){
		"complete with a missing customer": func(r *snapshot.Reconciliation) { r.Status = "complete" },
		"another root": func(r *snapshot.Reconciliation) {
			r.Status, r.Missing, r.RosterCount, r.Root = "complete", 0, 2, "0x00"
		},
		"another count": func(r *snapshot.Reconciliation) { r.Status, r.Missing, r.PopulationCount = "complete", 0, 3 },
	} {
		r := honest
		change(&r)
		if err := snapshot.WriteJSON(path, r, 0o600); err != nil {
			t.Fatal(err)
		}
		if d, code := decide(t, "--bundle", s.public, "--holdings", s.holdings); d.RosterStatus == "complete" || code != 3 {
			t.Errorf("%s: exit %d, roster %s", name, code, d.RosterStatus)
		}
	}
}

func TestP5_06_PublicFilesHoldNoPrivateValues(t *testing.T) {
	// It's easy to find 500 in a hash by accident. Try 19 digits.
	dir := t.TempDir()
	copyTree(t, "fixtures/three", dir)
	rows, err := os.ReadFile(dir + "/private/rows.csv")
	if err != nil {
		t.Fatal(err)
	}
	text := string(rows)
	for old, amount := range map[string]string{",500,": ",9123456789012345678,", ",125,": ",8234567890123456789,", ",375,": ",7345678901234567891,"} {
		text = strings.Replace(text, old, amount, 1)
	}
	if err := os.WriteFile(dir+"/private/rows.csv", []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	public := dir + "/public"
	must(t, "prove", "--input", dir+"/private", "--roster", dir+"/roster.csv", "--out", public)
	must(t, "verify", "challenge", "--bundle", public, "--holdings", dir+"/holdings/exact")
	must(t, "testwallet", "--holdings", dir+"/holdings/exact")
	must(t, "prove", "receipt", "--input", dir+"/private", "--bundle", public, "--customer", "cust-a2", "--out", dir+"/receipts/a.json")
	run(t, "verify", "--bundle", public, "--holdings", dir+"/holdings/exact", "--receipt", dir+"/receipts/a.json",
		"--out", public+"/decision.json")

	s, err := snapshot.Load(dir + "/private")
	if err != nil {
		t.Fatal(err)
	}
	tree, err := s.Tree(8)
	if err != nil {
		t.Fatal(err)
	}
	var secrets [][]byte
	add := func(v []byte) {
		secrets = append(secrets, v, []byte(hex.EncodeToString(v)))
	}
	for _, r := range s.Rows {
		add([]byte(r.CustomerRef))
		amount := new(big.Int).SetUint64(r.Amount)
		secrets = append(secrets, []byte(amount.String()))
		add(amount.Bytes())
		blinding, err := hex.DecodeString(r.Blinding)
		if err != nil {
			t.Fatal(err)
		}
		add(blinding)
		receipt, err := s.Receipt(tree, r.CustomerRef)
		if err != nil {
			t.Fatal(err)
		}
		for _, sib := range receipt.Siblings {
			secrets = append(secrets, []byte(sib.Hash[2:]))
			if sib.SumUnits != "0" {
				secrets = append(secrets, []byte(sib.SumUnits))
			}
		}
	}
	entries, err := os.ReadDir(public)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
		raw, err := os.ReadFile(filepath.Join(public, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range secrets {
			if bytes.Contains(raw, secret) {
				t.Errorf("%s contains the private value %q", e.Name(), secret)
			}
		}
	}
	if want := []string{"claim.json", "decision.json", "proof.bin", "reconciliation.json", "run.json"}; !slices.Equal(names, want) {
		t.Errorf("public files are %v, want %v", names, want)
	}
	receipt, err := os.ReadFile(dir + "/receipts/a.json")
	if err != nil || !json.Valid(receipt) || !bytes.Contains(receipt, []byte("8234567890123456789")) {
		t.Errorf("the scan would not have found a private value in a receipt: %v", err)
	}
}

func TestP5_06_PrivateOutputCannotLandInThePublicBundle(t *testing.T) {
	s := publish(t, "three", "exact", "cust-a2")
	for _, args := range [][]string{
		{"receipt", "--input", s.dir + "/private", "--bundle", s.public, "--customer", "cust-a2", "--out", s.public + "/r.json"},
		{"receipt", "--input", s.dir + "/private", "--bundle", s.public, "--customer", "cust-a2", "--out", s.public + "/deep/r.json"},
		{"--input", s.dir + "/private", "--out", s.dir + "/private/public"},
		{"--input", s.dir + "/private", "--out", s.dir},
	} {
		if out, code := run(t, "prove", args...); code != 1 || !strings.Contains(out, "must not contain each other") {
			t.Errorf("%v: exit %d, %s", args, code, out)
		}
	}
}

func TestP5_06_ReasonsDoNotNameCustomersOrPaths(t *testing.T) {
	s := publish(t, "three", "exact", "cust-a2")
	rows, err := os.ReadFile(s.dir + "/private/rows.csv")
	if err != nil {
		t.Fatal(err)
	}
	doubled := strings.Replace(string(rows), "cust-a2", "cust-b5", 1)
	if err := os.WriteFile(s.dir+"/private/rows.csv", []byte(doubled), 0o600); err != nil {
		t.Fatal(err)
	}
	d, code := decide(t, "--bundle", s.public, "--holdings", s.dir+"/nowhere", "--receipt", s.dir+"/cust-zz.json",
		"--audit-input", s.dir+"/private", "--audit-roster", s.dir+"/roster.csv")
	text := strings.Join(d.Reasons, "\n")
	if code != 3 || len(d.Reasons) != 3 || d.InclusionStatus != "failed" || d.RosterStatus != "unavailable" ||
		strings.Contains(text, "cust-") || strings.Contains(text, s.dir) {
		t.Errorf("exit %d, %+v", code, d)
	}
}
