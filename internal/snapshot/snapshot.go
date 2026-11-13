// Package snapshot checks and sorts customer balances for one asset at a
// given time, then builds a Merkle sum tree.
package snapshot

import (
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// Version is the only schema version this release accepts.
	Version = 1
	// TotalBits is enough for 2^20 rows. Even at 64 bits each, the sum stays below 2^84.
	TotalBits = 84

	maxFileBytes = 64 << 20
	cutoffLayout = "2006-01-02T15:04:05Z"
)

var (
	textPattern    = regexp.MustCompile(`^[a-z0-9._:/-]{1,31}$`)
	refPattern     = regexp.MustCompile(`^[a-z0-9_-]{1,16}$`)
	hashPattern    = regexp.MustCompile(`^0x[0-9a-f]{64}$`)
	blindPattern   = regexp.MustCompile(`^[0-9a-f]{62}$`)
	decimalPattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,25})$`)

	rowHeader    = []string{"customer_ref", "snapshot_id", "asset", "amount_units", "blinding"}
	rosterHeader = []string{"customer_ref"}
)

// Context identifies the snapshot. Each leaf hash includes all these fields.
type Context struct {
	Version    int    `json:"version"`
	Network    string `json:"network"`
	BlockHash  string `json:"block_hash"`
	Cutoff     string `json:"cutoff"`
	Asset      string `json:"asset"`
	Decimals   int    `json:"decimals"`
	Units      string `json:"units"`
	SnapshotID string `json:"snapshot_id"`
}

// Validate checks that each field has a single clear encoding.
func (c Context) Validate() error {
	if c.Version != Version {
		return fmt.Errorf("unknown schema version %d", c.Version)
	}
	for _, f := range [][2]string{{"network", c.Network}, {"asset", c.Asset}, {"units", c.Units}, {"snapshot_id", c.SnapshotID}} {
		if !textPattern.MatchString(f[1]) {
			return fmt.Errorf("%s must match %s", f[0], textPattern)
		}
	}
	if !hashPattern.MatchString(c.BlockHash) {
		return errors.New("block_hash must be 0x and 64 lowercase hex digits")
	}
	if c.Decimals < 0 || c.Decimals > 36 {
		return errors.New("decimals must be between 0 and 36")
	}
	_, err := c.cutoffUnix()
	return err
}

func (c Context) cutoffUnix() (uint64, error) {
	t, err := time.Parse(cutoffLayout, c.Cutoff)
	if err != nil || t.Format(cutoffLayout) != c.Cutoff || t.Unix() < 0 {
		return 0, errors.New("cutoff must be UTC, formatted " + cutoffLayout)
	}
	return uint64(t.Unix()), nil
}

// Row records what we owe one customer.
type Row struct {
	CustomerRef string
	Amount      uint64
	Blinding    string // 31 bytes of hex, never zero
}

// Snapshot holds checked rows sorted by unique customer reference.
type Snapshot struct {
	Context Context
	Rows    []Row
	Total   *big.Int
}

type contextFile struct {
	Context
	PopulationCount int `json:"population_count"`
}

// Load reads context.json and rows.csv from a private directory.
func Load(dir string) (Snapshot, error) {
	var head contextFile
	if err := ReadJSON(filepath.Join(dir, "context.json"), &head); err != nil {
		return Snapshot{}, err
	}
	records, err := ReadCSV(filepath.Join(dir, "rows.csv"), rowHeader)
	if err != nil {
		return Snapshot{}, err
	}
	return parse(head, records)
}

func parse(head contextFile, records [][]string) (Snapshot, error) {
	if err := head.Context.Validate(); err != nil {
		return Snapshot{}, err
	}
	if len(records) == 0 || len(records) > 1_000_000 {
		return Snapshot{}, errors.New("population must hold between 1 and 1000000 rows")
	}
	if head.PopulationCount != len(records) {
		return Snapshot{}, fmt.Errorf("population_count says %d, file has %d rows", head.PopulationCount, len(records))
	}
	rows := make([]Row, 0, len(records))
	seen := make(map[string]bool, len(records))
	total := new(big.Int)
	for i, r := range records {
		row, err := parseRow(head.Context, r)
		if err != nil {
			return Snapshot{}, fmt.Errorf("row %d: %w", i+1, err)
		}
		if seen[row.CustomerRef] {
			return Snapshot{}, fmt.Errorf("row %d repeats a customer_ref", i+1)
		}
		seen[row.CustomerRef] = true
		rows = append(rows, row)
		total.Add(total, new(big.Int).SetUint64(row.Amount))
	}
	slices.SortFunc(rows, func(a, b Row) int { return strings.Compare(a.CustomerRef, b.CustomerRef) })
	return Snapshot{Context: head.Context, Rows: rows, Total: total}, nil
}

func parseRow(c Context, r []string) (Row, error) {
	if !refPattern.MatchString(r[0]) {
		return Row{}, fmt.Errorf("customer_ref must match %s", refPattern)
	}
	if r[1] != c.SnapshotID {
		return Row{}, errors.New("row belongs to another snapshot")
	}
	if r[2] != c.Asset {
		return Row{}, errors.New("row belongs to another asset")
	}
	if !decimalPattern.MatchString(r[3]) {
		return Row{}, errors.New("amount_units must be a plain base-10 integer")
	}
	amount, err := strconv.ParseUint(r[3], 10, 64)
	if err != nil {
		return Row{}, errors.New("amount_units exceeds 64 bits")
	}
	if !blindPattern.MatchString(r[4]) || strings.Trim(r[4], "0") == "" {
		return Row{}, errors.New("blinding must be 62 lowercase hex digits and not zero")
	}
	return Row{CustomerRef: r[0], Amount: amount, Blinding: r[4]}, nil
}

// Reconciliation reports how the rows match a separate customer list.
// This check runs outside the proof and reports counts without customer IDs.
type Reconciliation struct {
	Status          string `json:"status"` // complete, incomplete or unavailable
	SnapshotID      string `json:"snapshot_id"`
	Root            string `json:"root"`
	RosterCount     int    `json:"roster_count"`
	PopulationCount int    `json:"population_count"`
	Missing         int    `json:"missing_from_population"`
	Unexpected      int    `json:"not_on_roster"`
}

// Reconcile compares customer IDs. An empty path means there's no roster to check.
func (s Snapshot) Reconcile(rosterPath string) (Reconciliation, error) {
	rec := Reconciliation{Status: "unavailable", SnapshotID: s.Context.SnapshotID, PopulationCount: len(s.Rows)}
	if rosterPath == "" {
		return rec, nil
	}
	records, err := ReadCSV(rosterPath, rosterHeader)
	if err != nil {
		return rec, err
	}
	roster := make(map[string]bool, len(records))
	for i, r := range records {
		if !refPattern.MatchString(r[0]) || roster[r[0]] {
			return rec, fmt.Errorf("roster row %d is malformed or duplicated", i+1)
		}
		roster[r[0]] = true
	}
	rec.RosterCount = len(roster)
	matched := 0
	for _, row := range s.Rows {
		if roster[row.CustomerRef] {
			matched++
		}
	}
	rec.Missing = len(roster) - matched
	rec.Unexpected = len(s.Rows) - matched
	rec.Status = "complete"
	if rec.Missing != 0 || rec.Unexpected != 0 {
		rec.Status = "incomplete"
	}
	return rec, nil
}

// ParseUnits accepts a canonical base-10 integer below 2^84.
func ParseUnits(s string) (*big.Int, error) {
	if !decimalPattern.MatchString(s) {
		return nil, errors.New("units must be a plain base-10 integer")
	}
	v, _ := new(big.Int).SetString(s, 10)
	if v.BitLen() > TotalBits {
		return nil, fmt.Errorf("units exceed %d bits", TotalBits)
	}
	return v, nil
}

// open strips the folder from errors that might end up in a public report.
func open(path string) (*os.File, error) {
	f, err := os.Open(path)
	var p *os.PathError
	if errors.As(err, &p) {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), p.Err)
	}
	return f, err
}

// ReadJSON decodes exactly one JSON value and rejects unknown fields.
func ReadJSON(path string, out any) error {
	f, err := open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	d := json.NewDecoder(io.LimitReader(f, maxFileBytes))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("%s: trailing data", filepath.Base(path))
	}
	return nil
}

// WriteJSON writes indented JSON with the given permissions.
func WriteJSON(path string, v any, perm os.FileMode) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), perm)
}

// ReadCSV checks the header and returns the rows below it.
func ReadCSV(path string, header []string) ([][]string, error) {
	f, err := open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := csv.NewReader(io.LimitReader(f, maxFileBytes))
	r.FieldsPerRecord = len(header)
	records, err := r.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	if len(records) == 0 || !slices.Equal(records[0], header) {
		return nil, fmt.Errorf("%s: header must be %s", filepath.Base(path), strings.Join(header, ","))
	}
	return records[1:], nil
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil {
		panic(err) // callers validate with a pattern first
	}
	return b
}
