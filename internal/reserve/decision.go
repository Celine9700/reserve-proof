package reserve

import (
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"reserveproof/internal/proof"
	"reserveproof/internal/snapshot"
)

// Decision reports each check separately. A valid proof can still leave a customer out.
type Decision struct {
	StatementStatus string `json:"statement_status"` // valid, invalid
	RosterStatus    string `json:"roster_status"`    // complete, incomplete, unavailable
	RosterSource    string `json:"roster_source"`    // operator-reported, recomputed, none
	InclusionStatus string `json:"inclusion_status"` // included, failed, not_checked
	ReserveStatus   string `json:"reserve_status"`   // verified, unknown
	CoverageStatus  string `json:"coverage_status"`  // covered, deficit, unknown

	DifferenceUnits string   `json:"difference_units,omitempty"` // absent when coverage is unknown
	LiabilityUnits  string   `json:"liability_units,omitempty"`
	ReserveUnits    string   `json:"reserve_units,omitempty"`
	Reasons         []string `json:"reasons"`

	Snapshot          *snapshot.Context `json:"snapshot,omitempty"`
	Count             int               `json:"count,omitempty"`
	CheckedAt         time.Time         `json:"checked_at"`
	SignedAt          []time.Time       `json:"wallets_signed_at,omitempty"`
	EvidenceExpiresAt *time.Time        `json:"evidence_expires_at,omitempty"`
}

// OK requires all mandatory checks to pass, plus the receipt check if requested.
func (d Decision) OK() bool {
	return d.StatementStatus == "valid" && d.RosterStatus == "complete" && d.InclusionStatus != "failed" &&
		d.ReserveStatus == "verified" && d.CoverageStatus == "covered"
}

// Inputs lists the files to check. Receipt, AuditInput and AuditRoster
// are optional and stay with the person running the check.
type Inputs struct {
	Bundle, Trust, Holdings string
	Receipt                 string
	AuditInput, AuditRoster string
}

// Check reviews each piece of evidence and explains any gaps.
// A missing balance stays unknown. Zero would change the math.
func Check(in Inputs, now time.Time) Decision {
	d := Decision{StatementStatus: "invalid", RosterStatus: "unavailable", RosterSource: "none",
		InclusionStatus: "not_checked", ReserveStatus: "unknown", CoverageStatus: "unknown",
		Reasons: []string{}, CheckedAt: now.UTC().Truncate(time.Second)}
	claim, capacity, err := checkStatement(in.Bundle, in.Trust)
	if err != nil {
		d.addReason("statement: %v", err)
		if in.Receipt != "" {
			d.InclusionStatus = "failed"
			d.addReason("inclusion: there is no valid statement to check against")
		}
		return d
	}
	d.StatementStatus = "valid"
	d.Snapshot, d.Count, d.LiabilityUnits = &claim.Context, claim.Count, claim.LiabilityUnits
	d.checkRoster(in, claim, capacity)

	if in.Receipt != "" {
		var r snapshot.Receipt
		err := snapshot.ReadJSON(in.Receipt, &r)
		if err != nil {
			err = errors.New("the receipt file is missing or malformed") // the filename could identify the customer
		} else {
			err = snapshot.VerifyReceipt(claim, capacity, r)
		}
		if d.InclusionStatus = "included"; err != nil {
			d.InclusionStatus = "failed"
			d.addReason("inclusion: %v", err)
		}
	}

	ev := CheckWallets(claim.Context, in.Holdings, now)
	for _, r := range ev.Reasons {
		d.addReason("reserves: %s", r)
	}
	if ev.Total == nil {
		return d
	}
	d.ReserveStatus, d.ReserveUnits, d.SignedAt, d.EvidenceExpiresAt = "verified", ev.Total.String(), ev.SignedAt, &ev.ExpiresAt
	diff := new(big.Int).Sub(ev.Total, claim.Liabilities())
	d.DifferenceUnits = diff.String()
	d.CoverageStatus = "covered"
	if diff.Sign() < 0 {
		d.CoverageStatus = "deficit"
	}
	return d
}

func (d *Decision) addReason(format string, args ...any) {
	d.Reasons = append(d.Reasons, fmt.Sprintf(format, args...))
}

func checkStatement(bundle, trust string) (snapshot.Claim, int, error) {
	var claim snapshot.Claim
	if err := snapshot.ReadJSON(filepath.Join(bundle, "claim.json"), &claim); err != nil {
		return claim, 0, err
	}
	raw, err := readLimited(filepath.Join(bundle, "proof.bin"))
	if err != nil {
		return claim, 0, err
	}
	v, err := proof.LoadVerifier(trust, claim.VerifierID)
	if err != nil {
		return claim, 0, err
	}
	return claim, v.Capacity, v.Verify(claim, raw)
}

func readLimited(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%s is missing or unreadable", filepath.Base(path))
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 1<<20))
}

// checkRoster compares the auditor's private rows with the roster when available.
// Otherwise it labels the result as the operator's report.
func (d *Decision) checkRoster(in Inputs, claim snapshot.Claim, capacity int) {
	var rec snapshot.Reconciliation
	var err error
	if in.AuditInput != "" {
		d.RosterSource = "recomputed"
		rec, err = audit(in, claim, capacity)
	} else {
		d.RosterSource = "operator-reported"
		err = snapshot.ReadJSON(filepath.Join(in.Bundle, "reconciliation.json"), &rec)
	}
	if err != nil {
		d.addReason("roster: %v", err)
		return
	}
	consistent := rec.SnapshotID == claim.SnapshotID && rec.Root == claim.Root && rec.PopulationCount == claim.Count
	clean := rec.Missing == 0 && rec.Unexpected == 0 && rec.RosterCount == rec.PopulationCount
	switch {
	case !consistent:
		d.addReason("roster: the reconciliation report is for another commitment")
	case rec.Status == "complete" && clean:
		d.RosterStatus = "complete"
	case rec.Status == "incomplete" && !clean:
		d.RosterStatus = "incomplete"
		d.addReason("roster: %d approved customers are missing from the population and %d are not on the roster, so the liability total may be wrong",
			rec.Missing, rec.Unexpected)
	case rec.Status == "unavailable":
		d.addReason("roster: no independent roster was compared, so the liability total may be incomplete")
	default:
		d.addReason("roster: the reconciliation report contradicts itself")
	}
}

func audit(in Inputs, claim snapshot.Claim, capacity int) (snapshot.Reconciliation, error) {
	s, err := snapshot.Load(in.AuditInput)
	if err != nil {
		return snapshot.Reconciliation{}, err
	}
	tree, err := s.Tree(capacity)
	if err != nil {
		return snapshot.Reconciliation{}, err
	}
	rec, err := s.Reconcile(in.AuditRoster)
	rec.Root = snapshot.FormatHash(tree.Root().Hash)
	return rec, err
}
