// Command bench times one circuit from setup to verification.
// The test keys stay in memory. The pinned verifier stays untouched.
package main

import (
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/consensys/gnark/constraint"

	"reserveproof/internal/proof"
	"reserveproof/internal/snapshot"
)

func main() {
	input := flag.String("input", "work/synth-1000/private", "private snapshot directory")
	out := flag.String("out", "results/bench.csv", "CSV file to append to")
	flag.Parse()
	if err := run(*input, *out); err != nil {
		fmt.Fprintln(os.Stderr, "bench:", err)
		os.Exit(1)
	}
}

// recorder tracks time and peak memory use for each step.
type recorder struct{ names, values []string }

func (r *recorder) add(name string, value any) {
	r.names, r.values = append(r.names, name), append(r.values, fmt.Sprint(value))
	fmt.Printf("%-22s %v\n", name, value)
}

func (r *recorder) stage(name string, f func() error) error {
	runtime.GC()
	debug.FreeOSMemory()
	if err := os.WriteFile("/proc/self/clear_refs", []byte("5"), 0); err != nil { // start this step with a fresh memory peak (VmHWM)
		return err
	}
	start := time.Now()
	if err := f(); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	took := time.Since(start)
	peak, err := peakMiB()
	if err != nil {
		return err
	}
	r.add(name+"_ms", fmt.Sprintf("%.3f", float64(took.Microseconds())/1000))
	r.add(name+"_peak_mib", peak)
	return nil
}

func peakMiB() (int, error) {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0, err
	}
	for line := range strings.Lines(string(b)) {
		var kb int
		if n, _ := fmt.Sscanf(line, "VmHWM: %d kB", &kb); n == 1 {
			return kb / 1024, nil
		}
	}
	return 0, errors.New("no VmHWM in /proc/self/status")
}

func run(input, out string) error {
	s, err := snapshot.Load(input)
	if err != nil {
		return err
	}
	capacity, err := proof.CapacityFor(len(s.Rows))
	if err != nil {
		return err
	}
	r := &recorder{}
	r.add("utc", time.Now().UTC().Format(time.RFC3339))
	r.add("go", runtime.Version())
	r.add("cpus", runtime.NumCPU())
	r.add("gomaxprocs", runtime.GOMAXPROCS(0))
	r.add("accounts", len(s.Rows))
	r.add("capacity", capacity)

	var tree snapshot.Tree
	if err := r.stage("tree", func() (err error) { tree, err = s.Tree(capacity); return }); err != nil {
		return err
	}
	var ccs constraint.ConstraintSystem
	if err := r.stage("compile", func() (err error) { ccs, err = proof.Compile(capacity); return }); err != nil {
		return err
	}
	r.add("constraints", ccs.GetNbConstraints())
	var p *proof.Prover
	if err := r.stage("setup", func() (err error) { p, err = proof.NewEphemeralProver(capacity, ccs); return }); err != nil {
		return err
	}
	var claim snapshot.Claim
	var raw []byte
	if err := r.stage("prove_and_self_check", func() (err error) { claim, raw, err = p.Prove(s, tree.Root().Hash); return }); err != nil {
		return err
	}
	if err := r.stage("verify", func() error { return p.Verifier().Verify(claim, raw) }); err != nil {
		return err
	}
	r.add("proof_bytes", len(raw))
	return appendCSV(out, r)
}

func appendCSV(path string, r *recorder) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		return errors.Join(err, f.Close())
	}
	w := csv.NewWriter(f)
	if info.Size() == 0 {
		w.Write(r.names)
	}
	w.Write(r.values)
	w.Flush()
	return errors.Join(w.Error(), f.Close())
}
