// Command review serves the results on localhost.
package main

import (
	"bytes"
	_ "embed"
	"flag"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"reserveproof/internal/reserve"
	"reserveproof/internal/snapshot"
)

//go:embed page.html
var pageSource string

var page = template.Must(template.New("page").Funcs(template.FuncMap{
	"tone": func(status string) string {
		switch status {
		case "valid", "included", "complete", "verified", "covered":
			return "ok"
		case "invalid", "failed", "incomplete", "deficit":
			return "bad"
		}
		return "wait"
	},
	"words": func(s string) string { return strings.ReplaceAll(s, "_", " ") },
	"utc":   func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05 UTC") },
}).Parse(pageSource))

func main() {
	var in reserve.Inputs
	flag.StringVar(&in.Bundle, "bundle", "work/public", "public bundle")
	flag.StringVar(&in.Trust, "trust", "fixtures/trust", "verifier's own key directory")
	flag.StringVar(&in.Holdings, "holdings", "work/holdings/exact", "wallet evidence directory")
	flag.StringVar(&in.Receipt, "receipt", "", "private receipt of one customer")
	port := flag.Int("port", 8085, "port on 127.0.0.1 (0 picks one)")
	flag.Parse()

	l, err := listen(*port)
	if err != nil {
		fmt.Fprintln(os.Stderr, "review:", err)
		os.Exit(1)
	}
	fmt.Printf("review screen on http://%s/\n", l.Addr())
	srv := &http.Server{Handler: handler(in, time.Now), ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 30 * time.Second}
	fmt.Fprintln(os.Stderr, "review:", srv.Serve(l))
	os.Exit(1)
}

// listen stays on localhost because the page can show a customer's balance.
func listen(port int) (net.Listener, error) {
	return net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
}

func handler(in reserve.Inputs, now func() time.Time) http.Handler {
	mux := http.NewServeMux()
	// A challenge can expire while the tab is open. Check again on each request.
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		data := struct {
			D reserve.Decision
			R snapshot.Receipt
		}{D: reserve.Check(in, now())}
		if data.D.InclusionStatus == "included" {
			if err := snapshot.ReadJSON(in.Receipt, &data.R); err != nil {
				http.Error(w, "receipt became unreadable", http.StatusInternalServerError)
				return
			}
		}
		var buf bytes.Buffer
		if err := page.Execute(&buf, data); err != nil {
			fmt.Fprintln(os.Stderr, "review:", err)
			http.Error(w, "page failed to render", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(buf.Bytes())
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Reject other hostnames even if they point to this machine.
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		if host != "127.0.0.1" && host != "localhost" {
			http.Error(w, "this screen answers only to 127.0.0.1", http.StatusMisdirectedRequest)
			return
		}
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	})
}
