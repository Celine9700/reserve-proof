// Package proof defines the reserve circuit and builds Groth16 proofs locally.
// The verifier accepts only keys pinned at build time.
package proof

import (
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/hash"
	"github.com/consensys/gnark/std/math/bits"
	"github.com/consensys/gnark/std/permutation/poseidon2"

	"reserveproof/internal/snapshot"
)

// Circuit checks that Root covers exactly Count rows for this Context.
// References must strictly increase, and the 64-bit amounts must add up to Total.
type Circuit struct {
	Context [snapshot.ContextSize]frontend.Variable `gnark:",public"`
	Count   frontend.Variable                       `gnark:",public"`
	Root    frontend.Variable                       `gnark:",public"`
	Total   frontend.Variable                       `gnark:",public"`

	Active    []frontend.Variable
	Refs      []frontend.Variable
	Amounts   []frontend.Variable
	Blindings []frontend.Variable
}

// NewCircuit reserves space for a fixed number of rows. Use a power of two.
func NewCircuit(capacity int) *Circuit {
	v := func() []frontend.Variable { return make([]frontend.Variable, capacity) }
	return &Circuit{Active: v(), Refs: v(), Amounts: v(), Blindings: v()}
}

// Define sets the rules for rows, padding and the tree root.
func (c *Circuit) Define(api frontend.API) error {
	perm, err := poseidon2.NewPoseidon2(api)
	if err != nil {
		return err
	}
	digest := func(iv frontend.Variable, in ...frontend.Variable) frontend.Variable {
		h := hash.NewMerkleDamgardHasher(api, perm, iv)
		h.Write(in...)
		return h.Sum()
	}
	type node struct{ hash, sum frontend.Variable }

	ctx := digest(snapshot.ContextIV, c.Context[:]...)
	level := make([]node, len(c.Active))
	count, prevRef, prevActive := frontend.Variable(0), frontend.Variable(0), frontend.Variable(1)
	for i, active := range c.Active {
		ref, amount, blinding := c.Refs[i], c.Amounts[i], c.Blindings[i]

		// Once padding starts, every remaining row must be padding.
		api.AssertIsBoolean(active)
		padding := api.Sub(1, active)
		api.AssertIsEqual(api.Mul(active, api.Sub(1, prevActive)), 0)

		// A padding row must have zero in every field, including the balance.
		api.AssertIsEqual(api.Mul(padding, ref), 0)
		api.AssertIsEqual(api.Mul(padding, amount), 0)
		api.AssertIsEqual(api.Mul(padding, blinding), 0)

		// Even a full tree of 64-bit amounts sums to less than the field
		// modulus, so the total can't wrap around.
		bits.ToBinary(api, amount, bits.WithNbDigits(64))

		// Active references must fit in 128 bits. Start above zero and increase each time.
		bits.ToBinary(api, ref, bits.WithNbDigits(128))
		gap := api.Mul(active, api.Sub(ref, prevRef, 1))
		bits.ToBinary(api, gap, bits.WithNbDigits(128))

		level[i] = node{digest(snapshot.LeafIV, ctx, ref, amount, blinding), amount}
		count = api.Add(count, active)
		prevRef, prevActive = ref, active
	}
	api.AssertIsEqual(c.Active[0], 1)
	api.AssertIsEqual(count, c.Count)

	for len(level) > 1 {
		next := make([]node, len(level)/2)
		for i := range next {
			l, r := level[2*i], level[2*i+1]
			next[i] = node{digest(snapshot.NodeIV, l.hash, l.sum, r.hash, r.sum), api.Add(l.sum, r.sum)}
		}
		level = next
	}
	api.AssertIsEqual(level[0].hash, c.Root)
	api.AssertIsEqual(level[0].sum, c.Total)
	return nil
}
