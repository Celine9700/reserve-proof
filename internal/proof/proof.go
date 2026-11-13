package proof

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/logger"

	"reserveproof/internal/snapshot"
)

// The smaller circuit keeps tests and the demo quick.
const (
	SmallCapacity = 8
	LargeCapacity = 1024
)

const maxProofBytes = 1024

// We build pins.txt into the verifier. Each line gives a capacity and the key's SHA-256 hash.
//
//go:embed pins.txt
var pins string

func init() { logger.Disable() }

// CapacityFor picks the smallest circuit that fits all the rows.
func CapacityFor(rows int) (int, error) {
	for _, c := range []int{SmallCapacity, LargeCapacity} {
		if rows >= 1 && rows <= c {
			return c, nil
		}
	}
	return 0, fmt.Errorf("%d rows do not fit a single circuit of at most %d", rows, LargeCapacity)
}

// Compile builds the constraint system for one capacity.
func Compile(capacity int) (constraint.ConstraintSystem, error) {
	return frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, NewCircuit(capacity))
}

// Assign fills the circuit from a snapshot and its published root.
func Assign(s snapshot.Snapshot, capacity int, root fr.Element) (*Circuit, error) {
	ctx, err := s.Context.Elements()
	if err != nil {
		return nil, err
	}
	leaves, err := s.Leaves(capacity)
	if err != nil {
		return nil, err
	}
	c := NewCircuit(capacity)
	for i, e := range ctx {
		c.Context[i] = e
	}
	c.Count, c.Root, c.Total = len(s.Rows), root, s.Total
	for i, l := range leaves {
		c.Active[i] = 0
		if i < len(s.Rows) {
			c.Active[i] = 1
		}
		c.Refs[i], c.Amounts[i], c.Blindings[i] = l.Ref, l.Amount, l.Blinding
	}
	return c, nil
}

// Provenance records how a key pair was made.
type Provenance struct {
	Capacity    int    `json:"capacity"`
	Scheme      string `json:"scheme"`
	Constraints int    `json:"constraints"`
	Gnark       string `json:"gnark"`
	Created     string `json:"created"`
	Ceremony    string `json:"ceremony"`
	CircuitSHA  string `json:"circuit_sha256"`
	ProvingSHA  string `json:"proving_key_sha256"`
	VerifierSHA string `json:"verifying_key_sha256"`
}

func vkPath(trust string, capacity int) string {
	return filepath.Join(trust, fmt.Sprintf("cap-%d.vk", capacity))
}

func provenancePath(trust string, capacity int) string {
	return filepath.Join(trust, fmt.Sprintf("cap-%d.provenance.json", capacity))
}

func pkPath(keys string, capacity int) string {
	return filepath.Join(keys, fmt.Sprintf("cap-%d.pk", capacity))
}

// Setup lets one person generate both test keys locally.
// Rebuild the verifier with the new pin before using the keys.
func Setup(capacity int, keys, trust, pinFile string) (Provenance, error) {
	ccs, err := Compile(capacity)
	if err != nil {
		return Provenance{}, err
	}
	pk, vk, err := groth16.Setup(ccs)
	if err != nil {
		return Provenance{}, err
	}
	p := Provenance{
		Capacity: capacity, Scheme: "groth16-bn254", Constraints: ccs.GetNbConstraints(), Gnark: gnarkVersion(),
		Created:  time.Now().UTC().Format(time.RFC3339),
		Ceremony: "TEST ONLY: local, single party, no ceremony. Whoever ran it could have kept the toxic waste and forged proofs.",
	}
	if p.CircuitSHA, err = CircuitSHA(ccs); err != nil {
		return p, err
	}
	for _, dir := range []string{keys, trust} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return p, err
		}
	}
	if p.ProvingSHA, err = writeHashed(pkPath(keys, capacity), pk.WriteRawTo); err != nil {
		return p, err
	}
	if p.VerifierSHA, err = writeHashed(vkPath(trust, capacity), vk.WriteRawTo); err != nil {
		return p, err
	}
	if err := snapshot.WriteJSON(provenancePath(trust, capacity), p, 0o644); err != nil {
		return p, err
	}
	return p, updatePin(pinFile, capacity, p.VerifierSHA)
}

// CircuitSHA hashes the compiled rules so we can spot changes since setup.
func CircuitSHA(ccs constraint.ConstraintSystem) (string, error) {
	h := sha256.New()
	if _, err := ccs.WriteTo(h); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func gnarkVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, d := range info.Deps {
			if d.Path == "github.com/consensys/gnark" {
				return d.Version
			}
		}
	}
	return "unknown"
}

func writeHashed(path string, write func(io.Writer) (int64, error)) (string, error) {
	f, err := os.Create(path)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, err = write(io.MultiWriter(f, h))
	if err = errors.Join(err, f.Close()); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func updatePin(path string, capacity int, sum string) error {
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var out strings.Builder
	for line := range strings.Lines(string(old)) {
		if f := strings.Fields(line); len(f) == 2 && f[0] != strconv.Itoa(capacity) {
			fmt.Fprintln(&out, f[0], f[1])
		}
	}
	fmt.Fprintln(&out, capacity, sum)
	return os.WriteFile(path, []byte(out.String()), 0o644)
}

// Verifier is one pinned verification key.
type Verifier struct {
	ID       string
	Capacity int
	vk       groth16.VerifyingKey
}

// LoadVerifier only loads a key if its file hash matches an ID built into
// this verifier. Swapping the file or sending a new ID in the bundle
// can't add a trusted key.
func LoadVerifier(trust, id string) (*Verifier, error) {
	for line := range strings.Lines(pins) {
		f := strings.Fields(line)
		if len(f) != 2 || f[1] != id {
			continue
		}
		capacity, err := strconv.Atoi(f[0])
		if err != nil {
			return nil, err
		}
		return loadPinned(trust, capacity, id)
	}
	return nil, errors.New("verifier_id is not pinned in this release")
}

// PinnedID looks up the trusted key ID for this capacity.
func PinnedID(capacity int) (string, error) {
	for line := range strings.Lines(pins) {
		if f := strings.Fields(line); len(f) == 2 && f[0] == strconv.Itoa(capacity) {
			return f[1], nil
		}
	}
	return "", fmt.Errorf("no pinned verifier for capacity %d; run setup", capacity)
}

func loadPinned(trust string, capacity int, id string) (*Verifier, error) {
	raw, err := os.ReadFile(vkPath(trust, capacity))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != id {
		return nil, errors.New("verification key does not match its pinned hash")
	}
	vk := groth16.NewVerifyingKey(ecc.BN254)
	if _, err := vk.ReadFrom(bytes.NewReader(raw)); err != nil {
		return nil, fmt.Errorf("verification key: %w", err)
	}
	return &Verifier{ID: id, Capacity: capacity, vk: vk}, nil
}

// Verify checks that the proof matches this particular claim.
func (v *Verifier) Verify(c snapshot.Claim, proof []byte) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if c.VerifierID != v.ID {
		return errors.New("claim names another verifier")
	}
	if c.Count > v.Capacity {
		return errors.New("count exceeds circuit capacity")
	}
	if len(proof) > maxProofBytes {
		return errors.New("proof is too large")
	}
	p := groth16.NewProof(ecc.BN254)
	n, err := p.ReadFrom(bytes.NewReader(proof)) // checks curve and subgroup
	if err != nil {
		return fmt.Errorf("malformed proof: %w", err)
	}
	if n != int64(len(proof)) {
		return errors.New("trailing bytes after proof")
	}
	public, err := publicWitness(c)
	if err != nil {
		return err
	}
	if err := groth16.Verify(p, v.vk, public); err != nil {
		return errors.New("proof does not verify for this claim")
	}
	return nil
}

func publicWitness(c snapshot.Claim) (witness.Witness, error) {
	ctx, err := c.Context.Elements()
	if err != nil {
		return nil, err
	}
	root, err := snapshot.ParseHash(c.Root)
	if err != nil {
		return nil, err
	}
	a := NewCircuit(0)
	for i, e := range ctx {
		a.Context[i] = e
	}
	a.Count, a.Root, a.Total = c.Count, root, c.Liabilities()
	return frontend.NewWitness(a, ecc.BN254.ScalarField(), frontend.PublicOnly())
}

// Prover holds a compiled circuit and its proving key.
type Prover struct {
	ccs constraint.ConstraintSystem
	pk  groth16.ProvingKey
	ver *Verifier
}

// NewEphemeralProver creates temporary keys in memory for benchmarks only.
func NewEphemeralProver(capacity int, ccs constraint.ConstraintSystem) (*Prover, error) {
	pk, vk, err := groth16.Setup(ccs)
	if err != nil {
		return nil, err
	}
	return &Prover{ccs, pk, &Verifier{ID: "ephemeral", Capacity: capacity, vk: vk}}, nil
}

// LoadProver compiles the circuit and loads the key listed in the setup record.
func LoadProver(capacity int, keys, trust string) (*Prover, error) {
	id, err := PinnedID(capacity)
	if err != nil {
		return nil, err
	}
	ver, err := loadPinned(trust, capacity, id)
	if err != nil {
		return nil, err
	}
	var prov Provenance
	if err := snapshot.ReadJSON(provenancePath(trust, capacity), &prov); err != nil {
		return nil, err
	}
	ccs, err := Compile(capacity)
	if err != nil {
		return nil, err
	}
	sum, err := CircuitSHA(ccs)
	if err != nil {
		return nil, err
	}
	if sum != prov.CircuitSHA {
		return nil, errors.New("circuit changed since setup; run setup again")
	}
	pk, err := readProvingKey(pkPath(keys, capacity), prov.ProvingSHA)
	if err != nil {
		return nil, err
	}
	return &Prover{ccs, pk, ver}, nil
}

func readProvingKey(path, want string) (groth16.ProvingKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%w (run setup for this capacity)", err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	if hex.EncodeToString(h.Sum(nil)) != want {
		return nil, errors.New("proving key does not match its provenance record")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	pk := groth16.NewProvingKey(ecc.BN254)
	_, err = pk.UnsafeReadFrom(f) // the hash above already authenticated the points
	return pk, err
}

// Verifier returns the key the prover uses to check its own work.
func (p *Prover) Verifier() *Verifier { return p.ver }

// Prove builds the claim and checks the proof before handing both back.
func (p *Prover) Prove(s snapshot.Snapshot, root fr.Element) (snapshot.Claim, []byte, error) {
	claim := snapshot.Claim{Context: s.Context, Count: len(s.Rows), Root: snapshot.FormatHash(root),
		LiabilityUnits: s.Total.String(), VerifierID: p.ver.ID}
	a, err := Assign(s, p.ver.Capacity, root)
	if err != nil {
		return claim, nil, err
	}
	w, err := frontend.NewWitness(a, ecc.BN254.ScalarField())
	if err != nil {
		return claim, nil, err
	}
	proof, err := groth16.Prove(p.ccs, p.pk, w)
	if err != nil {
		return claim, nil, err
	}
	var buf bytes.Buffer
	if _, err := proof.WriteTo(&buf); err != nil {
		return claim, nil, err
	}
	return claim, buf.Bytes(), p.ver.Verify(claim, buf.Bytes())
}
