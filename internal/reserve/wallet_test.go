package reserve

import (
	"crypto/ecdsa"
	"encoding/hex"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/crypto"

	"reserveproof/internal/snapshot"
)

var (
	testCtx = snapshot.Context{Version: 1, Network: "local-test-1", BlockHash: "0x" + strings.Repeat("ab", 32),
		Cutoff: "2026-01-31T00:00:00Z", Asset: "test-usd", Decimals: 2, Units: "cent", SnapshotID: "snap-1"}
	start = time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
)

// desk starts with 600 units in one wallet and 400 in the other. Tests can edit any file.
type desk struct {
	keys       []*ecdsa.PrivateKey
	approved   []string
	balances   [][]string
	challenges []Challenge
	responses  []Response
}

func newDesk(t *testing.T) *desk {
	t.Helper()
	d := &desk{}
	dir := t.TempDir()
	for _, units := range []string{"600", "400"} {
		key, err := crypto.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		a := crypto.PubkeyToAddress(key.PublicKey).Hex()
		d.keys, d.approved = append(d.keys, key), append(d.approved, a)
		d.balances = append(d.balances, []string{testCtx.Network, a, testCtx.BlockHash, testCtx.Asset, units})
	}
	d.write(t, dir)
	var err error
	if d.challenges, err = Issue(testCtx, dir, start, time.Hour); err != nil {
		t.Fatal(err)
	}
	for i := range d.challenges {
		d.responses = append(d.responses, d.sign(t, i, i, start.Add(time.Minute)))
	}
	return d
}

// sign uses wallet w to answer challenge c.
func (d *desk) sign(t *testing.T, c, w int, at time.Time) Response {
	t.Helper()
	sig, err := crypto.Sign(d.challenges[c].Digest(at), d.keys[w])
	if err != nil {
		t.Fatal(err)
	}
	return Response{ChallengeID: d.challenges[c].ID, Address: d.approved[w], SignedAt: at, Signature: "0x" + hex.EncodeToString(sig)}
}

func (d *desk) write(t *testing.T, dir string) {
	t.Helper()
	approved := "address\n" + strings.Join(d.approved, "\n") + "\n"
	balances := strings.Join(balanceHeader, ",") + "\n"
	for _, b := range d.balances {
		balances += strings.Join(b, ",") + "\n"
	}
	for name, text := range map[string]string{"approved.csv": approved, "balances.csv": balances} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, v := range map[string]any{"challenges.json": d.challenges, "responses.json": d.responses} {
		if err := snapshot.WriteJSON(filepath.Join(dir, name), v, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestP5_04_ValidEvidenceAddsUpOnce(t *testing.T) {
	d, dir := newDesk(t), t.TempDir()
	d.write(t, dir)
	ev := CheckWallets(testCtx, dir, start.Add(2*time.Minute))
	if ev.Total == nil || ev.Total.String() != "1000" {
		t.Fatalf("total %v, reasons %v", ev.Total, ev.Reasons)
	}
	if !ev.SignedAt[0].Equal(start.Add(time.Minute)) || !ev.ExpiresAt.Equal(start.Add(time.Hour)) {
		t.Errorf("signature time %v, expiry %v", ev.SignedAt, ev.ExpiresAt)
	}
}

func TestP5_04_BadEvidenceIsUnknownNeverANumber(t *testing.T) {
	now := start.Add(2 * time.Minute)
	resign := func(change func(*Challenge)) func(*testing.T, *desk) {
		return func(t *testing.T, d *desk) {
			change(&d.challenges[0])
			d.responses[0] = d.sign(t, 0, 0, start.Add(time.Minute))
		}
	}
	cases := map[string]func(*testing.T, *desk){
		"address approved twice":         func(_ *testing.T, d *desk) { d.approved = append(d.approved, d.approved[0]) },
		"address approved in other case": func(_ *testing.T, d *desk) { d.approved = append(d.approved, strings.ToLower(d.approved[0])) },
		"balance listed twice":           func(_ *testing.T, d *desk) { d.balances = append(d.balances, d.balances[0]) },
		"balance listed twice, other case": func(_ *testing.T, d *desk) {
			b := append([]string{}, d.balances[0]...)
			b[1] = strings.ToLower(b[1])
			d.balances = append(d.balances, b)
		},
		"response repeated":           func(_ *testing.T, d *desk) { d.responses = append(d.responses, d.responses[0]) },
		"balance at another block":    func(_ *testing.T, d *desk) { d.balances[0][2] = "0x" + strings.Repeat("cd", 32) },
		"balance of another asset":    func(_ *testing.T, d *desk) { d.balances[0][3] = "test-eur" },
		"balance on another network":  func(_ *testing.T, d *desk) { d.balances[0][0] = "local-test-2" },
		"negative balance":            func(_ *testing.T, d *desk) { d.balances[0][4] = "-600" },
		"oversized balance":           func(_ *testing.T, d *desk) { d.balances[0][4] = "19342813113834066795298816" },
		"missing balance":             func(_ *testing.T, d *desk) { d.balances = d.balances[:1] },
		"unapproved balance":          func(_ *testing.T, d *desk) { d.approved = d.approved[:1]; d.responses = d.responses[:1] },
		"missing response":            func(_ *testing.T, d *desk) { d.responses = d.responses[:1] },
		"no approved wallets":         func(_ *testing.T, d *desk) { d.approved = nil },
		"unknown challenge":           func(_ *testing.T, d *desk) { d.challenges = d.challenges[1:] },
		"challenge for another block": resign(func(c *Challenge) { c.BlockHash = "0x" + strings.Repeat("cd", 32) }),
		"challenge for another asset": resign(func(c *Challenge) { c.Asset = "test-eur" }),
		"challenge for other cutoff":  resign(func(c *Challenge) { c.Cutoff = "2025-12-31T00:00:00Z" }),
		"challenge for other network": resign(func(c *Challenge) { c.Network = "local-test-2" }),
		"challenge for old snapshot":  resign(func(c *Challenge) { c.SnapshotID = "snap-0" }),
		"expired challenge":           resign(func(c *Challenge) { c.ExpiresAt = now }),
		"challenge over the maximum":  resign(func(c *Challenge) { c.ExpiresAt = c.IssuedAt.Add(MaxTTL + time.Second) }),
		"challenge from the future":   resign(func(c *Challenge) { c.IssuedAt = now.Add(time.Minute) }),
		"signed before issue":         func(t *testing.T, d *desk) { d.responses[0] = d.sign(t, 0, 0, start.Add(-time.Second)) },
		"signed after now":            func(t *testing.T, d *desk) { d.responses[0] = d.sign(t, 0, 0, now.Add(time.Second)) },
		"altered signing time":        func(_ *testing.T, d *desk) { d.responses[0].SignedAt = start.Add(90 * time.Second) },
		"signed by the other wallet": func(t *testing.T, d *desk) {
			d.responses[0] = d.sign(t, 0, 1, start.Add(time.Minute))
			d.responses[0].Address = d.approved[0]
		},
		"one wallet answers both": func(t *testing.T, d *desk) { d.responses[1] = d.sign(t, 1, 0, start.Add(time.Minute)) },
		"high-s signature":        func(t *testing.T, d *desk) { d.responses[0].Signature = flipS(t, d.responses[0].Signature) },
		"short signature":         func(_ *testing.T, d *desk) { d.responses[0].Signature = "0x00" },
		"zero signature":          func(_ *testing.T, d *desk) { d.responses[0].Signature = "0x" + strings.Repeat("0", 130) },
	}
	for name, disturb := range cases {
		t.Run(name, func(t *testing.T) {
			d, dir := newDesk(t), t.TempDir()
			disturb(t, d)
			d.write(t, dir)
			if ev := CheckWallets(testCtx, dir, now); ev.Total != nil || len(ev.Reasons) == 0 {
				t.Errorf("total %v, reasons %q", ev.Total, ev.Reasons)
			}
		})
	}
	for _, name := range []string{"approved.csv", "balances.csv", "challenges.json", "responses.json"} {
		d, dir := newDesk(t), t.TempDir()
		d.write(t, dir)
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
		if ev := CheckWallets(testCtx, dir, now); ev.Total != nil || len(ev.Reasons) == 0 {
			t.Errorf("without %s: total %v, reasons %q", name, ev.Total, ev.Reasons)
		}
	}
}

// flipS returns the other valid ECDSA signature (r, n-s) for the same message.
func flipS(t *testing.T, sig string) string {
	t.Helper()
	b, err := hex.DecodeString(sig[2:])
	if err != nil {
		t.Fatal(err)
	}
	s := new(big.Int).SetBytes(b[32:64])
	s.Sub(crypto.S256().Params().N, s)
	s.FillBytes(b[32:64])
	b[64] ^= 1
	return "0x" + hex.EncodeToString(b)
}

func TestP5_04_IssueLimitsLifetime(t *testing.T) {
	d, dir := newDesk(t), t.TempDir()
	d.write(t, dir)
	for _, ttl := range []time.Duration{0, -time.Hour, MaxTTL + 1} {
		if _, err := Issue(testCtx, dir, start, ttl); err == nil {
			t.Errorf("ttl %s accepted", ttl)
		}
	}
	a, err := Issue(testCtx, dir, start, MaxTTL)
	if err != nil {
		t.Fatal(err)
	}
	if a[0].ID == a[1].ID || a[0].ID == d.challenges[0].ID {
		t.Error("challenge ids repeat")
	}
}
