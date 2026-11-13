package main

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/crypto"

	"reserveproof/internal/proof"
	"reserveproof/internal/reserve"
	"reserveproof/internal/snapshot"
)

// publish builds the proof in this process. The wallets haven't signed yet.
func publish(t *testing.T, fixture string) reserve.Inputs {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS("../../fixtures/"+fixture)); err != nil {
		t.Fatal(err)
	}
	s, err := snapshot.Load(dir + "/private")
	if err != nil {
		t.Fatal(err)
	}
	tree, err := s.Tree(proof.SmallCapacity)
	if err != nil {
		t.Fatal(err)
	}
	p, err := proof.LoadProver(proof.SmallCapacity, "../../fixtures/keys", "../../fixtures/trust")
	if err != nil {
		t.Fatal(err)
	}
	claim, raw, err := p.Prove(s, tree.Root().Hash)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := s.Reconcile(dir + "/roster.csv")
	if err != nil {
		t.Fatal(err)
	}
	rec.Root = claim.Root
	receipt, err := s.Receipt(tree, "cust-a2")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/proof.bin", raw, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]any{"claim.json": claim, "reconciliation.json": rec, "receipt.json": receipt} {
		if err := snapshot.WriteJSON(filepath.Join(dir, name), v, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return reserve.Inputs{Bundle: dir, Trust: "../../fixtures/trust", Holdings: dir + "/holdings/deficit", Receipt: dir + "/receipt.json"}
}

func get(t *testing.T, in reserve.Inputs, host string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Host = host
	w := httptest.NewRecorder()
	handler(in, time.Now).ServeHTTP(w, r)
	return w
}

// line returns the status shown in one section of the page.
func line(t *testing.T, body, id string) string {
	t.Helper()
	_, rest, ok := strings.Cut(body, `id="`+id+`"`)
	if !ok {
		t.Fatalf("no %s line", id)
	}
	_, rest, _ = strings.Cut(rest, `<span class="status `)
	_, rest, _ = strings.Cut(rest, ">")
	status, _, _ := strings.Cut(rest, "<")
	return status
}

func TestP5_05_ScreenKeepsFindingsApart(t *testing.T) {
	in := publish(t, "three")
	body := get(t, in, "127.0.0.1:8085").Body.String()
	for id, want := range map[string]string{"statement": "valid", "inclusion": "included", "roster": "complete", "evidence": "unknown", "coverage": "unknown"} {
		if got := line(t, body, id); got != want {
			t.Errorf("%s shows %q, want %q", id, got, want)
		}
	}
	if !strings.Contains(body, "No figure is given") {
		t.Error("the page does not say that coverage has no figure")
	}
	if strings.Contains(body, "cust-") {
		t.Error("the page shows a customer reference")
	}
}

func TestP5_05_ScreenAnswersOnlyToLoopback(t *testing.T) {
	l, err := listen(0)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if ip := l.Addr().(*net.TCPAddr).IP; !ip.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Errorf("listening on %s", ip)
	}
	for _, host := range []string{"evil.example", "evil.example:8085", "127.0.0.1.evil.example", "10.0.0.5:8085"} {
		if w := get(t, reserve.Inputs{}, host); w.Code != http.StatusMisdirectedRequest {
			t.Errorf("host %s got %d", host, w.Code)
		}
	}
	w := get(t, reserve.Inputs{Bundle: "nowhere"}, "localhost:8085")
	if w.Code != http.StatusOK || line(t, w.Body.String(), "statement") != "invalid" || line(t, w.Body.String(), "coverage") != "unknown" {
		t.Errorf("an empty bundle gave %d", w.Code)
	}
}

// answer uses the test wallets to sign new challenges.
func answer(t *testing.T, in reserve.Inputs) {
	t.Helper()
	var claim snapshot.Claim
	if err := snapshot.ReadJSON(in.Bundle+"/claim.json", &claim); err != nil {
		t.Fatal(err)
	}
	list, err := reserve.Issue(claim.Context, in.Holdings, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var out []reserve.Response
	for i, c := range list {
		key, err := crypto.ToECDSA(crypto.Keccak256(fmt.Appendf(nil, "reserve-proof public test wallet %d", i+1)))
		if err != nil {
			t.Fatal(err)
		}
		sig, err := crypto.Sign(c.Digest(c.IssuedAt), key)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, reserve.Response{ChallengeID: c.ID, Address: c.Address, SignedAt: c.IssuedAt, Signature: fmt.Sprintf("0x%x", sig)})
	}
	for name, v := range map[string]any{"challenges.json": list, "responses.json": out} {
		if err := snapshot.WriteJSON(filepath.Join(in.Holdings, name), v, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestP5_05_IncludedCustomerStillSeesADeficit(t *testing.T) {
	in := publish(t, "three")
	answer(t, in)
	body := get(t, in, "127.0.0.1").Body.String()
	if line(t, body, "inclusion") != "included" || line(t, body, "coverage") != "deficit" || !strings.Contains(body, "is -1 cent.") {
		t.Errorf("inclusion %s, coverage %s", line(t, body, "inclusion"), line(t, body, "coverage"))
	}
}

func TestP5_05_DroppedCustomerShowsCoverageAndFailedRoster(t *testing.T) {
	in := publish(t, "dropped")
	in.Holdings = in.Bundle + "/holdings/exact"
	answer(t, in)
	body := get(t, in, "127.0.0.1").Body.String()
	if line(t, body, "coverage") != "covered" || line(t, body, "roster") != "incomplete" ||
		!strings.Contains(body, "The liabilities figure is not confirmed as complete.") {
		t.Errorf("coverage %s, roster %s", line(t, body, "coverage"), line(t, body, "roster"))
	}
}
