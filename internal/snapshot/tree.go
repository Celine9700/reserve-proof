package snapshot

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
	"math/bits"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/poseidon2"
	"github.com/consensys/gnark-crypto/hash"
)

// Start each kind of hash with its own tag so leaves, nodes and contexts
// stay distinct. Each tag is a SHA-256 digest reduced to a field element.
var (
	ContextIV = iv("reserve-proof/v1/context")
	LeafIV    = iv("reserve-proof/v1/leaf")
	NodeIV    = iv("reserve-proof/v1/node")

	compressor = poseidon2.NewCompressor(poseidon2.NewDefaultPermutation())
)

func iv(tag string) fr.Element {
	d := sha256.Sum256([]byte(tag))
	var e fr.Element
	e.SetBytes(d[:])
	return e
}

func digest(iv fr.Element, in ...fr.Element) fr.Element {
	h := hash.NewMerkleDamgardElement(compressor, iv)
	h.WriteElements(in...)
	return h.SumDigest()
}

// ContextSize counts the field elements needed to encode one Context.
const ContextSize = 9

// Elements encodes a valid context. Text is at most 31 bytes with no zero byte,
// so its big-endian integer value is unique and below the field modulus.
func (c Context) Elements() ([ContextSize]fr.Element, error) {
	var e [ContextSize]fr.Element
	if err := c.Validate(); err != nil {
		return e, err
	}
	cutoff, err := c.cutoffUnix()
	if err != nil {
		return e, err
	}
	block := mustHex(c.BlockHash)
	e[0].SetUint64(uint64(c.Version))
	e[1].SetBytes([]byte(c.Network))
	e[2].SetBytes(block[:16])
	e[3].SetBytes(block[16:])
	e[4].SetUint64(cutoff)
	e[5].SetBytes([]byte(c.Asset))
	e[6].SetUint64(uint64(c.Decimals))
	e[7].SetBytes([]byte(c.Units))
	e[8].SetBytes([]byte(c.SnapshotID))
	return e, nil
}

// Leaf holds the encoded private values of one row. The zero Leaf is padding.
type Leaf struct{ Ref, Amount, Blinding fr.Element }

// Leaf packs the reference into 16 bytes and pads on the right.
// That keeps each reference unique and preserves the original byte order when sorting.
func (r Row) Leaf() Leaf {
	var l Leaf
	var ref [16]byte
	copy(ref[:], r.CustomerRef)
	l.Ref.SetBytes(ref[:])
	l.Amount.SetUint64(r.Amount)
	l.Blinding.SetBytes(mustHex(r.Blinding))
	return l
}

// Node is a commitment with the sum of the amounts below it.
type Node struct{ Hash, Sum fr.Element }

// Tree stores every level, leaves first and the root last.
type Tree struct{ levels [][]Node }

// BuildTree pairs up nodes at each level, so the leaf count must be a power of two.
func BuildTree(ctx [ContextSize]fr.Element, leaves []Leaf) (Tree, error) {
	if len(leaves) < 2 || bits.OnesCount(uint(len(leaves))) != 1 {
		return Tree{}, errors.New("leaf count must be a power of two")
	}
	c := digest(ContextIV, ctx[:]...)
	level := make([]Node, len(leaves))
	for i, l := range leaves {
		level[i] = Node{Hash: digest(LeafIV, c, l.Ref, l.Amount, l.Blinding), Sum: l.Amount}
	}
	levels := [][]Node{level}
	for len(level) > 1 {
		next := make([]Node, len(level)/2)
		for i := range next {
			next[i] = join(level[2*i], level[2*i+1])
		}
		levels = append(levels, next)
		level = next
	}
	return Tree{levels}, nil
}

func join(l, r Node) Node {
	n := Node{Hash: digest(NodeIV, l.Hash, l.Sum, r.Hash, r.Sum)}
	n.Sum.Add(&l.Sum, &r.Sum)
	return n
}

// Root returns the single node at the top of the tree.
func (t Tree) Root() Node { return t.levels[len(t.levels)-1][0] }

// Leaves encodes the rows followed by zero padding up to capacity.
func (s Snapshot) Leaves(capacity int) ([]Leaf, error) {
	if len(s.Rows) > capacity {
		return nil, fmt.Errorf("%d rows exceed circuit capacity %d", len(s.Rows), capacity)
	}
	leaves := make([]Leaf, capacity)
	for i, r := range s.Rows {
		leaves[i] = r.Leaf()
	}
	return leaves, nil
}

// Tree commits the snapshot at the given capacity.
func (s Snapshot) Tree(capacity int) (Tree, error) {
	ctx, err := s.Context.Elements()
	if err != nil {
		return Tree{}, err
	}
	leaves, err := s.Leaves(capacity)
	if err != nil {
		return Tree{}, err
	}
	return BuildTree(ctx, leaves)
}

// Claim holds the public values. The proof covers every field except
// VerifierID, which picks a key already pinned in the verifier.
type Claim struct {
	Context
	Count          int    `json:"count"`
	Root           string `json:"root"`
	LiabilityUnits string `json:"liability_units"`
	VerifierID     string `json:"verifier_id"`
}

// Validate checks the format. A well-formed claim can still be false.
func (c Claim) Validate() error {
	if err := c.Context.Validate(); err != nil {
		return err
	}
	if c.Count < 1 {
		return errors.New("count must be positive")
	}
	if _, err := ParseUnits(c.LiabilityUnits); err != nil {
		return fmt.Errorf("liability_units: %w", err)
	}
	_, err := ParseHash(c.Root)
	return err
}

// Sibling is one step of an inclusion path.
type Sibling struct {
	Hash     string `json:"hash"`
	SumUnits string `json:"sum_units"`
}

// Receipt lets a customer check their own row. Keep it private. The first
// sibling can reveal a neighbor's exact balance, and the rest show subtotals.
type Receipt struct {
	Version     int       `json:"version"`
	SnapshotID  string    `json:"snapshot_id"`
	CustomerRef string    `json:"customer_ref"`
	AmountUnits string    `json:"amount_units"`
	Blinding    string    `json:"blinding"`
	Index       int       `json:"index"`
	Siblings    []Sibling `json:"siblings"`
}

// Receipt finds the path from one customer's row to the root.
func (s Snapshot) Receipt(t Tree, customer string) (Receipt, error) {
	for i, r := range s.Rows {
		if r.CustomerRef != customer {
			continue
		}
		out := Receipt{Version: Version, SnapshotID: s.Context.SnapshotID, CustomerRef: customer,
			AmountUnits: fmt.Sprint(r.Amount), Blinding: r.Blinding, Index: i}
		for level, at := 0, i; level < len(t.levels)-1; level, at = level+1, at/2 {
			n := t.levels[level][at^1]
			out.Siblings = append(out.Siblings, Sibling{Hash: FormatHash(n.Hash), SumUnits: n.Sum.String()})
		}
		return out, nil
	}
	return Receipt{}, errors.New("customer is not in the population")
}

// VerifyReceipt checks one row against the published root and total.
// It can't tell you whether someone else's row is missing.
func VerifyReceipt(c Claim, capacity int, r Receipt) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if r.Version != Version || r.SnapshotID != c.SnapshotID {
		return errors.New("receipt is for another snapshot or version")
	}
	if len(r.Siblings) != bits.TrailingZeros(uint(capacity)) || r.Index < 0 || r.Index >= c.Count || c.Count > capacity {
		return errors.New("receipt path does not fit this tree")
	}
	row, err := parseRow(c.Context, []string{r.CustomerRef, r.SnapshotID, c.Asset, r.AmountUnits, r.Blinding})
	if err != nil {
		return err
	}
	ctx, err := c.Context.Elements()
	if err != nil {
		return err
	}
	l := row.Leaf()
	node := Node{Hash: digest(LeafIV, digest(ContextIV, ctx[:]...), l.Ref, l.Amount, l.Blinding), Sum: l.Amount}
	for i, s := range r.Siblings {
		var sib Node
		if sib.Hash, err = ParseHash(s.Hash); err != nil {
			return err
		}
		sum, err := ParseUnits(s.SumUnits)
		if err != nil {
			return err
		}
		sib.Sum.SetBigInt(sum)
		if r.Index>>i&1 == 0 {
			node = join(node, sib)
		} else {
			node = join(sib, node)
		}
	}
	root, _ := ParseHash(c.Root)
	total, _ := ParseUnits(c.LiabilityUnits)
	var want fr.Element
	want.SetBigInt(total)
	if !node.Hash.Equal(&root) || !node.Sum.Equal(&want) {
		return errors.New("receipt does not lead to the published root and total")
	}
	return nil
}

// ParseHash accepts just one spelling for each field element.
func ParseHash(s string) (fr.Element, error) {
	var e fr.Element
	if !hashPattern.MatchString(s) {
		return e, errors.New("hash must be 0x and 64 lowercase hex digits")
	}
	if err := e.SetBytesCanonical(mustHex(s)); err != nil {
		return e, errors.New("hash is not a canonical field element")
	}
	return e, nil
}

// FormatHash is the inverse of ParseHash.
func FormatHash(e fr.Element) string {
	b := e.Bytes()
	return fmt.Sprintf("0x%x", b)
}

// Liabilities turns the claim's total into an integer.
func (c Claim) Liabilities() *big.Int {
	v, err := ParseUnits(c.LiabilityUnits)
	if err != nil {
		panic(err) // Validate runs first
	}
	return v
}
