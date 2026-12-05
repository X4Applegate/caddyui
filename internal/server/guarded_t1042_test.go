// SPDX-License-Identifier: Apache-2.0

package server

// T-1042: fixes from the review of T-1033 (a3ece33) on the combined branch.

import (
	"database/sql"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/caddy"
	appdb "github.com/X4Applegate/caddyui/internal/db"
	"github.com/X4Applegate/caddyui/internal/models"
)

// fakeSocketCaddy is a fake Caddy admin API on a unix socket: stock (the
// module probe is answered "module not registered") or guarded.
type fakeSocketCaddy struct {
	path    string
	present bool
	mu      sync.Mutex
	loads   []string
	probes  int
}

func newFakeSocketCaddy(t *testing.T, dir, name string, present bool) *fakeSocketCaddy {
	t.Helper()
	f := &fakeSocketCaddy{path: filepath.Join(dir, name), present: present}
	ln, err := net.Listen("unix", f.path)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		switch {
		case r.URL.Path == "/adapt":
			f.mu.Lock()
			f.probes++
			present := f.present
			f.mu.Unlock()
			if strings.Contains(string(b), "caddyui_guarded") && !present {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"error":"getting module named 'http.reverse_proxy.transport.caddyui_guarded': module not registered: http.reverse_proxy.transport.caddyui_guarded"}`)
				return
			}
			_, _ = io.WriteString(w, `{"result":{}}`)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/config"):
			_, _ = io.WriteString(w, `{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[]}}}}}`)
		case r.URL.Path == "/load":
			f.mu.Lock()
			present := f.present
			f.mu.Unlock()
			if strings.Contains(string(b), `"caddyui_guarded"`) && !present {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, stockCaddyUnknownTransport)
				return
			}
			f.mu.Lock()
			f.loads = append(f.loads, string(b))
			f.mu.Unlock()
			_, _ = io.WriteString(w, "{}")
		default:
			_, _ = io.WriteString(w, "{}")
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	key := "unix://" + f.path
	t.Cleanup(func() {
		guardedProbeMu.Lock()
		delete(guardedProbeCache, key)
		delete(guardedProbeOdd, key)
		delete(guardedProbeCache, "http://unix") // the key before T-1042
		delete(guardedProbeOdd, "http://unix")
		guardedProbeMu.Unlock()
	})
	return f
}

func (f *fakeSocketCaddy) setPresent(v bool) {
	f.mu.Lock()
	f.present = v
	f.mu.Unlock()
}

func (f *fakeSocketCaddy) lastLoad() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.loads) == 0 {
		return ""
	}
	return f.loads[len(f.loads)-1]
}

// socketServer is a CaddyUI server row on a fake socket Caddy, with one
// tenant proxy host, in a fresh database.
func socketServer(t *testing.T, fc *fakeSocketCaddy) (*Server, int64) {
	t.Helper()
	conn, err := appdb.Open(filepath.Join(t.TempDir(), "caddyui.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	sid, err := models.CreateCaddyServer(conn, &models.CaddyServer{Name: "Sock", AdminURL: "unix://" + fc.path, Type: models.CaddyServerTypeManaged})
	if err != nil {
		t.Fatal(err)
	}
	tenantID, err := models.CreateUser(conn, "tenant@example.test", "x", "Tenant", models.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	p := models.ProxyHost{Domains: "tenant.example.test", ForwardScheme: "http", ForwardHost: "app.example.com", ForwardPort: 8080,
		Enabled: true, SSLEnabled: true, OwnerID: sql.NullInt64{Int64: tenantID, Valid: true}}
	if _, err := models.CreateProxyHost(conn, sid, tenantID, &p); err != nil {
		t.Fatal(err)
	}
	s := newRenderingTestServer(t, conn)
	s.Caddy = caddy.New("unix://"+fc.path, "", "")
	t.Cleanup(s.stopGuardedRetries)
	return s, sid
}

func shortSockDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "cu1042")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// Item 1: the "absent" pin after Caddy refused a guarded load is kept under
// the socket's key, so the retry on the plain transport sees it. Pinned
// under http://unix, the retry emitted the guarded transport again and the
// sync failed.
func TestGuardedLoadErrorPinKeyedBySocket(t *testing.T) {
	fc := newFakeSocketCaddy(t, shortSockDir(t), "g.sock", true)
	s, sid := socketServer(t, fc)
	if err := s.syncCaddy(sid, false); err != nil {
		t.Fatal(err)
	}
	if fc.loadsWith(`"protocol":"caddyui_guarded"`) == 0 {
		t.Fatal("precondition: guarded transport not emitted")
	}
	fc.setPresent(false) // the host went back to a stock Caddy image
	if err := s.syncCaddy(sid, false); err != nil {
		t.Fatalf("sync after the module went away: %v", err)
	}
	last := fc.lastLoad()
	if !strings.Contains(last, "tenant.example.test") || strings.Contains(last, "caddyui_guarded") {
		t.Errorf("last load did not fall back to the plain transport: %.200s", last)
	}
	if p, k := guardedTransportCached(caddy.EndpointKey("unix://" + fc.path)); !k || p {
		t.Errorf("socket cached present=%v known=%v, want absent", p, k)
	}
}

// Item 1: the scrub of a stock Caddy's config looks the answer up under the
// socket's key: an administrator's route naming caddyui_guarded is put back
// on plain http instead of failing the load.
func TestGuardedScrubKeyedBySocket(t *testing.T) {
	fc := newFakeSocketCaddy(t, shortSockDir(t), "s.sock", false)
	s, sid := socketServer(t, fc)
	rr := models.RawRoute{Label: "adm", Enabled: true,
		JSONData: `{"match":[{"host":["raw.example.test"]}],"handle":[{"handler":"reverse_proxy","transport":{"protocol":"caddyui_guarded"},"upstreams":[{"dial":"10.9.9.9:80"}]}]}`}
	if _, err := models.CreateRawRoute(s.DB, sid, 0, &rr); err != nil {
		t.Fatal(err)
	}
	if err := s.syncCaddy(sid, false); err != nil {
		t.Fatalf("sync of a stock socket Caddy: %v", err)
	}
	last := fc.lastLoad()
	if !strings.Contains(last, "10.9.9.9:80") || strings.Contains(last, "caddyui_guarded") {
		t.Errorf("admin route not scrubbed: %.200s", last)
	}
}

func (f *fakeSocketCaddy) loadsWith(s string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, b := range f.loads {
		if strings.Contains(b, s) {
			n++
		}
	}
	return n
}

// Item 1 (MEDIUM, security): two Caddys on two unix sockets, one stock, one
// with the module. Every unix client has AdminURL http://unix, so keying the
// probe cache by AdminURL let the stock Caddy's "absent" decide for the
// guarded one: its tenant routes went out on plain http (and the stored
// config was scrubbed). Keyed by the endpoint, each answer stays its own,
// and the Caddy servers page shows the stock note on the stock socket only.
func TestGuardedProbeKeyedByUnixSocket(t *testing.T) {
	// A short directory: a unix socket path has a ~108 byte limit.
	dir, err := os.MkdirTemp("", "cu1042")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	stock := newFakeSocketCaddy(t, dir, "stock.sock", false)
	guarded := newFakeSocketCaddy(t, dir, "guarded.sock", true)

	conn, err := appdb.Open(filepath.Join(t.TempDir(), "caddyui.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	// The stock server's URL is stored with a trailing slash (below): the
	// page lookups normalize it the way caddy.New does.
	stockID, err := models.CreateCaddyServer(conn, &models.CaddyServer{Name: "Stock", AdminURL: "unix://" + stock.path + "/", Type: models.CaddyServerTypeManaged})
	if err != nil {
		t.Fatal(err)
	}
	guardedID, err := models.CreateCaddyServer(conn, &models.CaddyServer{Name: "Guarded", AdminURL: "unix://" + guarded.path, Type: models.CaddyServerTypeManaged})
	if err != nil {
		t.Fatal(err)
	}
	// CreateCaddyServer trims the slash; a row an older build stored, or
	// one written another way, may still carry it.
	if _, err := conn.Exec(`UPDATE caddy_servers SET admin_url = ? WHERE id = ?`, "unix://"+stock.path+"/", stockID); err != nil {
		t.Fatal(err)
	}
	tenantID, err := models.CreateUser(conn, "tenant@example.test", "x", "Tenant", models.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	s := newRenderingTestServer(t, conn)
	s.Caddy = caddy.New("unix://"+stock.path, "", "")
	t.Cleanup(s.stopGuardedRetries)
	for _, sid := range []int64{stockID, guardedID} {
		p := models.ProxyHost{Domains: "tenant.example.test", ForwardScheme: "http", ForwardHost: "app.example.com", ForwardPort: 8080,
			Enabled: true, SSLEnabled: true, OwnerID: sql.NullInt64{Int64: tenantID, Valid: true}}
		if _, err := models.CreateProxyHost(conn, sid, tenantID, &p); err != nil {
			t.Fatal(err)
		}
	}

	// The stock Caddy answers first: "absent" is cached for its socket.
	if err := s.syncCaddy(stockID, false); err != nil {
		t.Fatalf("stock sync: %v", err)
	}
	if p, k := guardedTransportCached(caddy.EndpointKey("unix://" + stock.path)); !k || p {
		t.Errorf("stock socket cached present=%v known=%v, want absent", p, k)
	}
	if err := s.syncCaddy(guardedID, false); err != nil {
		t.Fatalf("guarded sync: %v", err)
	}
	if guarded.loadsWith("tenant.example.test") == 0 {
		t.Fatal("no load of the tenant route reached the guarded Caddy")
	}
	if guarded.loadsWith(`"protocol":"caddyui_guarded"`) == 0 {
		t.Error("the guarded Caddy's tenant route went out on plain http: another socket's stock answer was used for it")
	}
	if p, k := guardedTransportCached(caddy.EndpointKey("unix://" + guarded.path)); !k || !p {
		t.Errorf("guarded socket cached present=%v known=%v, want present", p, k)
	}

	servers, _ := models.ListCaddyServers(conn)
	notes := rebindingNotes(servers)
	if !strings.Contains(notes[stockID], "DNS rebinding not guarded") {
		t.Errorf("no stock-Caddy note for the stock socket server: %v", notes)
	}
	if _, ok := notes[guardedID]; ok {
		t.Errorf("stock-Caddy note shown for the guarded socket server: %v", notes)
	}
	states := s.guardedStates(servers)
	if states[stockID] != "unavailable" || states[guardedID] != "on" {
		t.Errorf("guardedStates = %v, want stock unavailable, guarded on", states)
	}
}

func TestEndpointKeyUnixAndTrailingSlash(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"unix:///run/a.sock", "unix:///run/a.sock"},
		{"unix:///run/a.sock/", "unix:///run/a.sock"},
		{"http://127.0.0.1:2019/", "http://127.0.0.1:2019"},
		{"http://127.0.0.1:2019", "http://127.0.0.1:2019"},
	} {
		if got := caddy.New(tc.in, "", "").EndpointKey(); got != tc.want {
			t.Errorf("New(%q).EndpointKey() = %q, want %q", tc.in, got, tc.want)
		}
		if got := caddy.EndpointKey(tc.in); got != tc.want {
			t.Errorf("EndpointKey(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if a, b := caddy.New("unix:///run/a.sock", "", "").EndpointKey(), caddy.New("unix:///run/b.sock", "", "").EndpointKey(); a == b {
		t.Errorf("two sockets share one key %q", a)
	}
}

// Item 2 (reviewer test): unrecognised answers must never turn a Caddy known
// to HAVE the module into "absent" (that would put non-admin routes on plain
// http).
func TestRvOddAnswersKeepKnownPresent(t *testing.T) {
	cl := caddy.New("http://rv-odd-present.invalid", "", "")
	orig := guardedTransportProbe
	t.Cleanup(func() {
		guardedTransportProbe = orig
		guardedProbeMu.Lock()
		delete(guardedProbeCache, cl.EndpointKey())
		delete(guardedProbeOdd, cl.EndpointKey())
		guardedProbeMu.Unlock()
	})
	guardedTransportProbe = func(*caddy.Client) (bool, bool, bool) { return true, true, true }
	if p, k := guardedTransportAvailable(cl); !p || !k {
		t.Fatal("precondition: present")
	}
	guardedProbeMu.Lock()
	c := guardedProbeCache[cl.EndpointKey()]
	c.at = time.Now().Add(-2 * guardedProbeTTL)
	guardedProbeCache[cl.EndpointKey()] = c
	guardedProbeMu.Unlock()
	guardedTransportProbe = func(*caddy.Client) (bool, bool, bool) { return false, false, true }
	for i := 0; i < 2*guardedProbeOddLimit; i++ {
		if p, k := guardedTransportAvailable(cl); !p || !k {
			t.Fatalf("odd answer %d downgraded a known-present Caddy: present=%v known=%v", i+1, p, k)
		}
	}
}

// Item 3: the count is of unrecognised answers "without a recognised answer
// in between", not "in a row": a probe Caddy does not answer at all sits
// between them without resetting the count.
func TestGuardedProbeOddCountSurvivesUnreachable(t *testing.T) {
	cl := caddy.New("http://rv-odd-unreachable.invalid", "", "")
	orig := guardedTransportProbe
	t.Cleanup(func() {
		guardedTransportProbe = orig
		guardedProbeMu.Lock()
		delete(guardedProbeCache, cl.EndpointKey())
		delete(guardedProbeOdd, cl.EndpointKey())
		guardedProbeMu.Unlock()
	})
	odd := func(*caddy.Client) (bool, bool, bool) { return false, false, true }
	down := func(*caddy.Client) (bool, bool, bool) { return false, false, false }
	for i := 1; i < guardedProbeOddLimit; i++ {
		guardedTransportProbe = odd
		if _, k := guardedTransportAvailable(cl); k {
			t.Fatalf("odd answer %d already decided", i)
		}
		guardedTransportProbe = down
		if _, k := guardedTransportAvailable(cl); k {
			t.Fatal("an unreachable Caddy decided")
		}
	}
	guardedTransportProbe = odd
	if p, k := guardedTransportAvailable(cl); !k || p {
		t.Errorf("after %d odd answers with unanswered probes between: present=%v known=%v, want absent", guardedProbeOddLimit, p, k)
	}
}

// Item 2 (reviewer test): a retry sync that fails outright (Caddy still
// down) queues the next retry.
func TestRvFailedRetryRearms(t *testing.T) {
	withRetryDelays(t, 20*time.Millisecond, 300*time.Millisecond, 300*time.Millisecond)
	f := newGuardedFixture(t, true)
	orig := guardedTransportProbe
	var down atomic.Bool
	var calls atomic.Int32
	down.Store(true)
	guardedTransportProbe = func(cl *caddy.Client) (bool, bool, bool) {
		calls.Add(1)
		if down.Load() {
			return false, false, false
		}
		return orig(cl)
	}
	t.Cleanup(func() { guardedTransportProbe = orig })
	p := f.host(f.tenantID, "tenant.example.test", nil)
	if _, err := models.CreateProxyHost(f.conn, f.sid, f.tenantID, &p); err != nil {
		t.Fatal(err)
	}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.failLoad = true
	f.mu.Unlock()
	waitFor(t, "retry 1", func() bool { return calls.Load() >= 2 })
	time.Sleep(50 * time.Millisecond)
	f.mu.Lock()
	f.failLoad = false
	f.mu.Unlock()
	down.Store(false)
	waitFor(t, "retry 2 to deploy the route", func() bool {
		return f.s.syncWarningFor(f.sid) == nil && pushedMention(f, "tenant.example.test") > 0
	})
}

// Item 2: an ordinary failed sync, with no hold-back before it, starts no
// retry loop (the `err != nil && st == nil` early return).
func TestFailedSyncWithoutHoldBackQueuesNoRetry(t *testing.T) {
	withRetryDelays(t, 10*time.Millisecond)
	f := newGuardedFixture(t, true)
	p := f.host(f.tenantID, "tenant.example.test", nil)
	if _, err := models.CreateProxyHost(f.conn, f.sid, f.tenantID, &p); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.failLoad = true
	f.mu.Unlock()
	if err := f.s.syncCaddy(f.sid, false); err == nil {
		t.Fatal("precondition: the sync should fail")
	}
	f.s.guardedRetry.mu.Lock()
	n := len(f.s.guardedRetry.by)
	f.s.guardedRetry.mu.Unlock()
	if n != 0 {
		t.Errorf("a failed sync with no hold-back queued a retry (%d entries)", n)
	}
}

// lockedLog captures the standard logger's output for one test.
type lockedLog struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *lockedLog) count(s string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Count(l.buf.String(), s)
}

func captureLog(t *testing.T) *lockedLog {
	l := &lockedLog{}
	prev := log.Writer()
	log.SetOutput(l)
	t.Cleanup(func() { log.SetOutput(prev) })
	return l
}

var heldBack = []guardSkip{{OwnerID: 2, What: "proxy host tenant.example.test", Why: caddy.GuardSkipProbeUnknown}}

// Item 5: once the automatic retries are used up, "still held back" is
// logged once per round, not on every later sync that holds routes back.
// A sync that deploys them ends the round; the next round logs again.
func TestGuardedRetryExhaustedLoggedOncePerRound(t *testing.T) {
	withRetryDelays(t) // no retries: the first hold-back already exhausts them
	f := newGuardedFixture(t, true)
	l := captureLog(t)
	for i := 0; i < 3; i++ {
		f.s.noteGuardedSyncResult(f.sid, nil, heldBack)
	}
	if n := l.count("still held back"); n != 1 {
		t.Errorf("logged %d times in one round, want 1", n)
	}
	f.s.noteGuardedSyncResult(f.sid, nil, nil) // deployed: round over
	f.s.noteGuardedSyncResult(f.sid, nil, heldBack)
	f.s.noteGuardedSyncResult(f.sid, nil, heldBack)
	if n := l.count("still held back"); n != 2 {
		t.Errorf("logged %d times over two rounds, want 2", n)
	}
}

// Item 5: the retry's "n of total" is the number of retries armed with, not
// whatever guardedRetryDelays holds when the timer fires.
func TestGuardedRetryTotalCapturedWhenArmed(t *testing.T) {
	withRetryDelays(t, 30*time.Millisecond)
	f := newGuardedFixture(t, true)
	l := captureLog(t)
	f.s.noteGuardedSyncResult(f.sid, nil, heldBack)
	f.s.guardedRetry.mu.Lock()
	guardedRetryDelays = []time.Duration{time.Hour, time.Hour, time.Hour, time.Hour, time.Hour}
	f.s.guardedRetry.mu.Unlock()
	waitFor(t, "the retry", func() bool { return l.count("automatic retry 1 of") > 0 })
	if l.count("automatic retry 1 of 1 ") == 0 {
		t.Errorf("retry line does not say 1 of 1:\n%s", l.buf.String())
	}
}

// Item 5: a retry whose server can no longer be read says so in the log
// instead of stopping silently.
func TestGuardedRetryLogsServerLookupError(t *testing.T) {
	withRetryDelays(t, 10*time.Millisecond)
	f := newGuardedFixture(t, true)
	l := captureLog(t)
	const gone = 987654
	f.s.noteGuardedSyncResult(gone, nil, heldBack)
	waitFor(t, "the retry to give up", func() bool {
		f.s.guardedRetry.mu.Lock()
		defer f.s.guardedRetry.mu.Unlock()
		return len(f.s.guardedRetry.by) == 0
	})
	if l.count("server 987654: automatic retry 1 not run") == 0 {
		t.Errorf("no log line for the failed server lookup:\n%s", l.buf.String())
	}
}

// Item 4: StopGuardedRetries (called on shutdown) cancels a queued retry and
// queues no more.
func TestStopGuardedRetriesCancelsQueued(t *testing.T) {
	withRetryDelays(t, 50*time.Millisecond)
	f := newGuardedFixture(t, true)
	l := captureLog(t)
	f.s.noteGuardedSyncResult(f.sid, nil, heldBack)
	f.s.StopGuardedRetries()
	f.s.noteGuardedSyncResult(f.sid, nil, heldBack)
	time.Sleep(200 * time.Millisecond)
	if n := l.count("automatic retry"); n != 0 {
		t.Errorf("a retry sync ran after StopGuardedRetries (%d log lines)", n)
	}
	f.s.guardedRetry.mu.Lock()
	n := len(f.s.guardedRetry.by)
	f.s.guardedRetry.mu.Unlock()
	if n != 0 {
		t.Errorf("retry state left after StopGuardedRetries: %d", n)
	}
}
