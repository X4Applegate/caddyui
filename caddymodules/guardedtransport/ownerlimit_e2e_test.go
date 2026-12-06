// SPDX-License-Identifier: Apache-2.0

package guardedtransport

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
)

// nonLoopbackIPv4 returns an address of this host the guard allows.
func nonLoopbackIPv4(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Skip(err)
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if v4 := n.IP.To4(); v4 != nil && !v4.IsLoopback() && !v4.IsLinkLocalUnicast() {
				return v4.String()
			}
		}
	}
	t.Skip("no non-loopback IPv4 address")
	return ""
}

// TestE2EOwnerInflightLimit runs a real Caddy: two sites of one account
// (same owner_key, max_inflight 3) and one of another account. While three
// requests hang at the upstream, every further request of that account, on
// either site, gets 503 at once; the other account is unaffected; once the
// hanging requests finish the account is served again.
func TestE2EOwnerInflightLimit(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a Caddy instance")
	}
	ip := nonLoopbackIPv4(t)
	hold := make(chan struct{})
	var arrived sync.WaitGroup
	arrived.Add(3)
	backend := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hold" {
			arrived.Done()
			<-hold
		}
		_, _ = io.WriteString(w, "ok")
	})}
	bln, err := net.Listen("tcp", ip+":0")
	if err != nil {
		t.Skip(err)
	}
	go backend.Serve(bln)
	defer backend.Close()

	pA, pB, pC := freePort(t), freePort(t), freePort(t)
	srv := func(port int, owner string) map[string]any {
		return map[string]any{
			"listen":          []any{fmt.Sprintf("127.0.0.1:%d", port)},
			"automatic_https": map[string]any{"disable": true},
			"routes": []any{map[string]any{"handle": []any{map[string]any{
				"handler":   "reverse_proxy",
				"transport": map[string]any{"protocol": "caddyui_guarded", "owner_key": owner, "max_inflight": 3},
				"upstreams": []any{map[string]any{"dial": bln.Addr().String()}},
			}}}},
		}
	}
	cfg := map[string]any{
		"admin": map[string]any{"disabled": true},
		"apps": map[string]any{"http": map[string]any{"servers": map[string]any{
			"a": srv(pA, "e2e-user:1"), "b": srv(pB, "e2e-user:1"), "c": srv(pC, "e2e-user:2"),
		}}},
	}
	raw, _ := json.Marshal(cfg)
	if err := caddy.Load(raw, true); err != nil {
		t.Fatalf("caddy load: %v", err)
	}
	defer caddy.Stop() //nolint:errcheck

	cl := &http.Client{Timeout: 10 * time.Second}
	get := func(port int, path string) (int, string) {
		resp, err := cl.Get(fmt.Sprintf("http://127.0.0.1:%d%s", port, path))
		if err != nil {
			t.Errorf("GET :%d%s: %v", port, path, err)
			return 0, ""
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, resp.Header.Get("Retry-After")
	}

	var held sync.WaitGroup
	for _, p := range []int{pA, pA, pB} {
		held.Add(1)
		go func(p int) { defer held.Done(); _, _ = get(p, "/hold") }(p)
	}
	arrived.Wait()

	// 200 more requests of the full account, both sites: all 503, fast.
	start := time.Now()
	var wg sync.WaitGroup
	var mu sync.Mutex
	codes := map[int]int{}
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			p := pA
			if i%2 == 1 {
				p = pB
			}
			code, ra := get(p, "/")
			if code == 503 && ra != "1" {
				code = -503
			}
			mu.Lock()
			codes[code]++
			mu.Unlock()
		}(i)
	}
	wg.Wait()
	if codes[503] != 200 {
		t.Fatalf("over-limit answers: %v, want 200×503 with Retry-After", codes)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("over-limit answers took %v: they queued", d)
	}
	if code, _ := get(pC, "/"); code != 200 {
		t.Fatalf("other account: %d, want 200", code)
	}

	close(hold)
	held.Wait()
	if code, _ := get(pB, "/"); code != 200 {
		t.Fatalf("after release: %d, want 200", code)
	}
	if n := ownerCounter("e2e-user:1").Load(); n != 0 {
		t.Fatalf("counter after all done: %d", n)
	}
}
