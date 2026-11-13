// Command testwallet signs challenges with keys anyone can recreate.
// Never send money to these addresses.
package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/crypto"

	"reserveproof/internal/reserve"
	"reserveproof/internal/snapshot"
)

func main() {
	holdings := flag.String("holdings", "work/holdings/exact", "directory with challenges.json")
	list := flag.Bool("addresses", false, "print the test addresses and exit")
	flag.Parse()
	if err := run(*holdings, *list); err != nil {
		fmt.Fprintln(os.Stderr, "testwallet:", err)
		os.Exit(1)
	}
}

func run(holdings string, list bool) error {
	var challenges []reserve.Challenge
	if !list {
		if err := snapshot.ReadJSON(filepath.Join(holdings, "challenges.json"), &challenges); err != nil {
			return err
		}
	}
	responses := []reserve.Response{}
	for i := 1; i <= 2; i++ {
		key, err := crypto.ToECDSA(crypto.Keccak256(fmt.Appendf(nil, "reserve-proof public test wallet %d", i)))
		if err != nil {
			return err
		}
		address := crypto.PubkeyToAddress(key.PublicKey).Hex()
		if list {
			fmt.Println(strings.ToLower(address))
		}
		for _, c := range challenges {
			if !strings.EqualFold(c.Address, address) {
				continue
			}
			now := time.Now().UTC().Truncate(time.Second)
			sig, err := crypto.Sign(c.Digest(now), key)
			if err != nil {
				return err
			}
			responses = append(responses, reserve.Response{ChallengeID: c.ID, Address: strings.ToLower(address),
				SignedAt: now, Signature: "0x" + hex.EncodeToString(sig)})
		}
	}
	if list {
		return nil
	}
	return snapshot.WriteJSON(filepath.Join(holdings, "responses.json"), responses, 0o644)
}
