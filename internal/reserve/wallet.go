// Package reserve checks whether the wallets cover what customers are owed.
// If there's too little evidence to tell, the answer is "unknown".
package reserve

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/crypto"

	"reserveproof/internal/snapshot"
)

// MaxTTL limits each challenge to one day.
const MaxTTL = 24 * time.Hour

var (
	addressPattern   = regexp.MustCompile(`^0x[0-9a-fA-F]{40}$`)
	idPattern        = regexp.MustCompile(`^[0-9a-f]{64}$`)
	signaturePattern = regexp.MustCompile(`^0x[0-9a-f]{130}$`)

	approvedHeader = []string{"address"}
	balanceHeader  = []string{"network", "address", "block_hash", "asset", "units"}
)

// Challenge is the request the verifier sends to a wallet and keeps on file.
type Challenge struct {
	ID         string    `json:"challenge_id"`
	Address    string    `json:"address"`
	Network    string    `json:"network"`
	BlockHash  string    `json:"block_hash"`
	Asset      string    `json:"asset"`
	Cutoff     string    `json:"cutoff"`
	SnapshotID string    `json:"snapshot_id"`
	IssuedAt   time.Time `json:"issued_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// Response is the wallet holder's signed reply.
type Response struct {
	ChallengeID string    `json:"challenge_id"`
	Address     string    `json:"address"`
	SignedAt    time.Time `json:"signed_at"` // time reported by the signer
	Signature   string    `json:"signature"`
}

// Digest is the EIP-191 personal message hash the wallet signs.
func (c Challenge) Digest(signedAt time.Time) []byte {
	msg := strings.Join([]string{
		"reserve-proof wallet challenge v1",
		"challenge: " + c.ID,
		"address: " + strings.ToLower(c.Address),
		"network: " + c.Network,
		"block: " + c.BlockHash,
		"asset: " + c.Asset,
		"cutoff: " + c.Cutoff,
		"snapshot: " + c.SnapshotID,
		"issued: " + c.IssuedAt.UTC().Format(time.RFC3339),
		"expires: " + c.ExpiresAt.UTC().Format(time.RFC3339),
		"signed: " + signedAt.UTC().Format(time.RFC3339),
	}, "\n")
	return crypto.Keccak256(fmt.Appendf(nil, "\x19Ethereum Signed Message:\n%d%s", len(msg), msg))
}

// Issue creates one fresh challenge per approved address.
func Issue(c snapshot.Context, holdings string, now time.Time, ttl time.Duration) ([]Challenge, error) {
	if ttl <= 0 || ttl > MaxTTL {
		return nil, fmt.Errorf("ttl must be positive and at most %s", MaxTTL)
	}
	approved, err := readApproved(holdings)
	if err != nil {
		return nil, err
	}
	now = now.UTC().Truncate(time.Second)
	out := make([]Challenge, 0, len(approved))
	for _, a := range approved {
		var id [32]byte
		if _, err := rand.Read(id[:]); err != nil {
			return nil, err
		}
		out = append(out, Challenge{ID: hex.EncodeToString(id[:]), Address: a, Network: c.Network, BlockHash: c.BlockHash,
			Asset: c.Asset, Cutoff: c.Cutoff, SnapshotID: c.SnapshotID, IssuedAt: now, ExpiresAt: now.Add(ttl)})
	}
	return out, nil
}

// Evidence covers all approved wallets. Total stays nil until every wallet passes.
type Evidence struct {
	Total     *big.Int
	SignedAt  []time.Time
	ExpiresAt time.Time
	Reasons   []string
}

// CheckWallets needs one balance and one valid signature on a live challenge
// for each approved address. Missing, duplicate or conflicting records leave Total nil.
func CheckWallets(c snapshot.Context, holdings string, now time.Time) Evidence {
	var ev Evidence
	fail := func(format string, args ...any) { ev.Reasons = append(ev.Reasons, fmt.Sprintf(format, args...)) }

	approved, err := readApproved(holdings)
	if err != nil {
		fail("approved wallets: %v", err)
		return ev
	}
	balances, err := readBalances(c, holdings)
	if err != nil {
		fail("balances: %v", err)
		return ev
	}
	var challenges []Challenge
	if err := snapshot.ReadJSON(filepath.Join(holdings, "challenges.json"), &challenges); err != nil {
		fail("challenges: %v", err)
		return ev
	}
	var responses []Response
	if err := snapshot.ReadJSON(filepath.Join(holdings, "responses.json"), &responses); err != nil {
		fail("responses: %v", err)
		return ev
	}
	byID := make(map[string]Challenge, len(challenges))
	for _, ch := range challenges {
		if _, dup := byID[ch.ID]; dup || !idPattern.MatchString(ch.ID) {
			fail("challenge id is malformed or repeated")
			return ev
		}
		byID[ch.ID] = ch
	}

	signed := make(map[string]bool, len(approved))
	for _, r := range responses {
		address := strings.ToLower(r.Address)
		ch, known := byID[r.ChallengeID]
		switch {
		case !known:
			fail("%s: response to an unknown or already used challenge", address)
			continue
		case signed[address]:
			fail("%s: address answered more than once", address)
			continue
		}
		delete(byID, r.ChallengeID) // each challenge counts once
		if err := checkResponse(c, ch, r, now); err != nil {
			fail("%s: %v", address, err)
			continue
		}
		signed[address] = true
		ev.SignedAt = append(ev.SignedAt, r.SignedAt.UTC())
		if ev.ExpiresAt.IsZero() || ch.ExpiresAt.Before(ev.ExpiresAt) {
			ev.ExpiresAt = ch.ExpiresAt.UTC()
		}
	}

	total := new(big.Int)
	for _, a := range approved {
		units, ok := balances[a]
		if !ok {
			fail("%s: no balance record", a)
			continue
		}
		delete(balances, a)
		if !signed[a] {
			fail("%s: no valid wallet signature", a)
			continue
		}
		total.Add(total, units)
	}
	if len(balances) != 0 {
		fail("balance records exist for %d addresses that are not approved", len(balances))
	}
	if len(ev.Reasons) == 0 {
		ev.Total = total
	}
	return ev
}

func checkResponse(c snapshot.Context, ch Challenge, r Response, now time.Time) error {
	switch {
	case !strings.EqualFold(ch.Address, r.Address):
		return errors.New("challenge was issued to another address")
	case ch.Network != c.Network || ch.BlockHash != c.BlockHash || ch.Asset != c.Asset ||
		ch.Cutoff != c.Cutoff || ch.SnapshotID != c.SnapshotID:
		return errors.New("challenge is for another network, block, asset, cutoff or snapshot")
	case !ch.ExpiresAt.After(ch.IssuedAt) || ch.ExpiresAt.Sub(ch.IssuedAt) > MaxTTL:
		return errors.New("challenge lifetime breaks the expiry policy")
	case now.Before(ch.IssuedAt):
		return errors.New("challenge is not valid yet")
	case !now.Before(ch.ExpiresAt):
		return errors.New("challenge has expired")
	case r.SignedAt.Before(ch.IssuedAt) || r.SignedAt.After(now):
		return errors.New("signature time is outside the challenge window")
	case !signaturePattern.MatchString(r.Signature):
		return errors.New("signature is malformed")
	}
	sig, err := hex.DecodeString(r.Signature[2:])
	if err != nil {
		return errors.New("signature is malformed")
	}
	if sig[64] >= 27 {
		sig[64] -= 27
	}
	if !crypto.ValidateSignatureValues(sig[64], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:64]), true) {
		return errors.New("signature values are out of range")
	}
	key, err := crypto.SigToPub(ch.Digest(r.SignedAt), sig)
	if err != nil || !strings.EqualFold(crypto.PubkeyToAddress(*key).Hex(), r.Address) {
		return errors.New("signature does not match the address")
	}
	return nil
}

func readApproved(dir string) ([]string, error) {
	records, err := snapshot.ReadCSV(filepath.Join(dir, "approved.csv"), approvedHeader)
	if err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return nil, errors.New("no approved wallets")
	}
	seen := make(map[string]bool, len(records))
	out := make([]string, 0, len(records))
	for i, r := range records {
		a := strings.ToLower(r[0])
		if !addressPattern.MatchString(r[0]) || seen[a] {
			return nil, fmt.Errorf("row %d is malformed or repeats an address", i+1)
		}
		seen[a] = true
		out = append(out, a)
	}
	return out, nil
}

func readBalances(c snapshot.Context, dir string) (map[string]*big.Int, error) {
	records, err := snapshot.ReadCSV(filepath.Join(dir, "balances.csv"), balanceHeader)
	if err != nil {
		return nil, err
	}
	out := make(map[string]*big.Int, len(records))
	for i, r := range records {
		a := strings.ToLower(r[1])
		if !addressPattern.MatchString(r[1]) || out[a] != nil {
			return nil, fmt.Errorf("row %d is malformed or repeats an address", i+1)
		}
		if r[0] != c.Network || r[2] != c.BlockHash || r[3] != c.Asset {
			return nil, fmt.Errorf("row %d is for another network, block or asset", i+1)
		}
		units, err := snapshot.ParseUnits(r[4])
		if err != nil {
			return nil, fmt.Errorf("row %d: %w", i+1, err)
		}
		out[a] = units
	}
	return out, nil
}
