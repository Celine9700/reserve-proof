// Command prove lets the operator publish a proof and give each customer
// a private receipt. It can also set up keys for local tests.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"reserveproof/internal/proof"
	"reserveproof/internal/snapshot"
)

// runManifest goes in the public bundle. Keep customer data out of it.
type runManifest struct {
	Capacity   int    `json:"capacity"`
	Go         string `json:"go"`
	Platform   string `json:"platform"`
	Procs      int    `json:"gomaxprocs"`
	TreeMS     int64  `json:"tree_ms"`
	LoadMS     int64  `json:"compile_and_load_key_ms"`
	ProveMS    int64  `json:"prove_and_self_verify_ms"`
	ProofBytes int    `json:"proof_bytes"`
}

func main() {
	args := os.Args[1:]
	var err error
	switch {
	case len(args) > 0 && args[0] == "setup":
		err = setup(args[1:])
	case len(args) > 0 && args[0] == "receipt":
		err = receipt(args[1:])
	default:
		err = prove(args)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "prove:", err)
		os.Exit(1)
	}
}

func setup(args []string) error {
	f := flag.NewFlagSet("setup", flag.ExitOnError)
	capacity := f.Int("capacity", proof.SmallCapacity, "circuit capacity (8 or 1024)")
	keys := f.String("keys", "fixtures/keys", "proving key directory")
	trust := f.String("trust", "fixtures/trust", "verification key directory")
	pin := f.String("pins", "internal/proof/pins.txt", "pin file compiled into the verifier")
	f.Parse(args)
	if *capacity != proof.SmallCapacity && *capacity != proof.LargeCapacity {
		return errors.New("capacity must be 8 or 1024")
	}
	p, err := proof.Setup(*capacity, *keys, *trust, *pin)
	if err != nil {
		return err
	}
	fmt.Printf("capacity %d, %d constraints, verifier %s\nRebuild to accept the new pin. %s\n", p.Capacity, p.Constraints, p.VerifierSHA, p.Ceremony)
	return nil
}

func prove(args []string) error {
	f := flag.NewFlagSet("prove", flag.ExitOnError)
	input := f.String("input", "work/private", "private directory with context.json and rows.csv")
	roster := f.String("roster", "", "independent roster (omit if there is none)")
	out := f.String("out", "work/public", "public bundle directory")
	keys := f.String("keys", "fixtures/keys", "proving key directory")
	trust := f.String("trust", "fixtures/trust", "verification key directory")
	f.Parse(args)
	if err := separate(*input, *out); err != nil {
		return err
	}
	s, err := snapshot.Load(*input)
	if err != nil {
		return err
	}
	rec, err := s.Reconcile(*roster)
	if err != nil {
		return err
	}
	capacity, err := proof.CapacityFor(len(s.Rows))
	if err != nil {
		return err
	}
	run := runManifest{Capacity: capacity, Go: runtime.Version(), Platform: runtime.GOOS + "/" + runtime.GOARCH, Procs: runtime.GOMAXPROCS(0)}
	start := time.Now()
	tree, err := s.Tree(capacity)
	if err != nil {
		return err
	}
	run.TreeMS = time.Since(start).Milliseconds()
	start = time.Now()
	p, err := proof.LoadProver(capacity, *keys, *trust)
	if err != nil {
		return err
	}
	run.LoadMS = time.Since(start).Milliseconds()
	start = time.Now()
	claim, raw, err := p.Prove(s, tree.Root().Hash)
	if err != nil {
		return err
	}
	run.ProveMS, run.ProofBytes = time.Since(start).Milliseconds(), len(raw)
	rec.Root = claim.Root
	if err := writeBundle(*out, claim, raw, rec, run); err != nil {
		return err
	}
	fmt.Printf("proved %d rows, roster %s, bundle in %s\n", claim.Count, rec.Status, *out)
	if rec.Status != "complete" {
		fmt.Fprintf(os.Stderr, "warning: roster reconciliation is %s; the proof does not show that the population is complete\n", rec.Status)
	}
	return nil
}

func writeBundle(dir string, claim snapshot.Claim, raw []byte, rec snapshot.Reconciliation, run runManifest) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "proof.bin"), raw, 0o644); err != nil {
		return err
	}
	for name, v := range map[string]any{"claim.json": claim, "reconciliation.json": rec, "run.json": run} {
		if err := snapshot.WriteJSON(filepath.Join(dir, name), v, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func receipt(args []string) error {
	f := flag.NewFlagSet("receipt", flag.ExitOnError)
	input := f.String("input", "work/private", "private directory")
	bundle := f.String("bundle", "work/public", "public bundle directory")
	customer := f.String("customer", "", "customer reference")
	out := f.String("out", "", "private file to write")
	f.Parse(args)
	if *out == "" {
		return errors.New("--out is required")
	}
	if err := separate(filepath.Dir(*out), *bundle); err != nil {
		return err
	}
	var claim snapshot.Claim
	if err := snapshot.ReadJSON(filepath.Join(*bundle, "claim.json"), &claim); err != nil {
		return err
	}
	s, err := snapshot.Load(*input)
	if err != nil {
		return err
	}
	capacity, err := proof.CapacityFor(len(s.Rows))
	if err != nil {
		return err
	}
	tree, err := s.Tree(capacity)
	if err != nil {
		return err
	}
	r, err := s.Receipt(tree, *customer)
	if err != nil {
		return err
	}
	if err := snapshot.VerifyReceipt(claim, capacity, r); err != nil {
		return fmt.Errorf("private input does not match the published claim: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o700); err != nil {
		return err
	}
	return snapshot.WriteJSON(*out, r, 0o600)
}

// separate rejects paths that put either folder inside the other.
func separate(private, public string) error {
	a, err := resolve(private)
	if err != nil {
		return err
	}
	b, err := resolve(public)
	if err != nil {
		return err
	}
	sep := string(filepath.Separator)
	if strings.HasPrefix(a+sep, b+sep) || strings.HasPrefix(b+sep, a+sep) {
		return errors.New("private and public directories must not contain each other")
	}
	return nil
}

// resolve follows symlinks even if the last few folders don't exist yet.
func resolve(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err == nil {
		return real, nil
	}
	if !errors.Is(err, os.ErrNotExist) || filepath.Dir(abs) == abs {
		return "", err
	}
	parent, err := resolve(filepath.Dir(abs))
	return filepath.Join(parent, filepath.Base(abs)), err
}
