// Command verify checks the public bundle using its own trusted key and
// wallet records. It can run without the customer database.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"reserveproof/internal/reserve"
	"reserveproof/internal/snapshot"
)

// Exit with 0 on success, 1 for a usage or I/O error, or 3 for a failed or missing check.
func main() {
	if len(os.Args) > 1 && os.Args[1] == "challenge" {
		if err := challenge(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "verify:", err)
			os.Exit(1)
		}
		return
	}
	var in reserve.Inputs
	flag.StringVar(&in.Bundle, "bundle", "work/public", "public bundle")
	flag.StringVar(&in.Trust, "trust", "fixtures/trust", "verifier's own key directory")
	flag.StringVar(&in.Holdings, "holdings", "work/holdings/exact", "wallet evidence directory")
	flag.StringVar(&in.Receipt, "receipt", "", "private receipt of one customer")
	flag.StringVar(&in.AuditInput, "audit-input", "", "private rows, to recompute the roster comparison")
	flag.StringVar(&in.AuditRoster, "audit-roster", "", "independent roster, used with --audit-input")
	out := flag.String("out", "", "write the decision as JSON")
	flag.Parse()

	d := reserve.Check(in, time.Now())
	fmt.Printf("statement proof        %s\n", d.StatementStatus)
	fmt.Printf("customer inclusion     %s\n", d.InclusionStatus)
	fmt.Printf("roster reconciliation  %s (%s)\n", d.RosterStatus, d.RosterSource)
	fmt.Printf("wallet evidence        %s\n", d.ReserveStatus)
	fmt.Printf("snapshot coverage      %s", d.CoverageStatus)
	if d.DifferenceUnits != "" {
		fmt.Printf(", reserves %s - liabilities %s = %s %s", d.ReserveUnits, d.LiabilityUnits, d.DifferenceUnits, d.Snapshot.Units)
	}
	fmt.Println()
	for _, r := range d.Reasons {
		fmt.Println("  reason:", r)
	}
	if *out != "" {
		err := os.MkdirAll(filepath.Dir(*out), 0o755)
		if err == nil {
			err = snapshot.WriteJSON(*out, d, 0o644)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "verify:", err)
			os.Exit(1)
		}
	}
	if !d.OK() {
		os.Exit(3)
	}
}

func challenge(args []string) error {
	f := flag.NewFlagSet("challenge", flag.ExitOnError)
	bundle := f.String("bundle", "work/public", "public bundle that names the snapshot")
	holdings := f.String("holdings", "work/holdings/exact", "directory with approved.csv")
	ttl := f.Duration("ttl", time.Hour, "challenge lifetime, at most 24h")
	f.Parse(args)
	var claim snapshot.Claim
	if err := snapshot.ReadJSON(filepath.Join(*bundle, "claim.json"), &claim); err != nil {
		return err
	}
	if err := claim.Validate(); err != nil {
		return err
	}
	list, err := reserve.Issue(claim.Context, *holdings, time.Now(), *ttl)
	if err != nil {
		return err
	}
	return snapshot.WriteJSON(filepath.Join(*holdings, "challenges.json"), list, 0o644)
}
