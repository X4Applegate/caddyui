// SPDX-License-Identifier: Apache-2.0

package caddy

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// droppingAdmin is a Caddy admin API that closes connections without an
// answer, as Caddy does while it replaces its admin server.
type droppingAdmin struct {
	mu            sync.Mutex
	srv           *httptest.Server
	live          string
	version       int
	writes, reads int
	// Called with the number of this write or read, from 1.
	dropBefore func(write int) bool // drop it, not applied
	dropAfter  func(write int) bool // apply it, then drop
	dropRead   func(read int) bool
	onDrop     func()
}

func (f *droppingAdmin) set(cfg string) { f.live = cfg; f.version++ }
func (f *droppingAdmin) tag() string    { return fmt.Sprintf(`"/config/ %d"`, f.version) }

func (f *droppingAdmin) drop(w http.ResponseWriter) {
	conn, _, err := w.(http.Hijacker).Hijack()
	if err != nil {
		panic(err)
	}
	if f.onDrop != nil {
		f.onDrop()
	}
	conn.Close()
}

func newDroppingAdmin(t *testing.T) (*droppingAdmin, *Client) {
	never := func(int) bool { return false }
	f := &droppingAdmin{live: `{"apps":{"n":1}}`, version: 1, dropBefore: never, dropAfter: never, dropRead: never}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Method == http.MethodGet {
			f.reads++
			if f.dropRead(f.reads) {
				f.drop(w)
				return
			}
			w.Header().Set("ETag", f.tag())
			_, _ = w.Write([]byte(f.live))
			return
		}
		f.writes++
		body, _ := io.ReadAll(r.Body)
		if f.dropBefore(f.writes) {
			f.drop(w)
			return
		}
		if m := r.Header.Get("If-Match"); m != "" && m != f.tag() {
			w.WriteHeader(http.StatusPreconditionFailed)
			return
		}
		var cfg map[string]any
		_ = json.Unmarshal(body, &cfg)
		if cfg["reject"] != nil {
			http.Error(w, `{"error":"loading new config: rejected"}`, http.StatusBadRequest)
			return
		}
		f.set(string(body))
		if f.dropAfter(f.writes) {
			f.drop(w)
		}
	}))
	t.Cleanup(f.srv.Close)
	// No keep-alive, or Go itself repeats some dropped reads.
	return f, &Client{AdminURL: f.srv.URL, HTTP: &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}}
}

func first(n int) bool { return n == 1 }
func all(int) bool     { return true }

var droppedWant = map[string]any{"apps": map[string]any{"n": 2}}

const droppedWantJSON = `{"apps":{"n":2}}`

func TestDroppedConfigWrite(t *testing.T) {
	const old = `{"apps":{"n":1}}`
	for _, tc := range []struct {
		name       string
		setup      func(f *droppingAdmin)
		cfg        map[string]any
		wantLive   string
		wantWrites int
		check      func(tagged bool, err error) bool
	}{
		{name: "never arrived: sent once more", setup: func(f *droppingAdmin) { f.dropBefore = first },
			wantLive: droppedWantJSON, wantWrites: 2},
		{name: "arrived, answer lost: confirmed by an answered write", setup: func(f *droppingAdmin) { f.dropAfter = first },
			wantLive: droppedWantJSON, wantWrites: 2},
		{name: "shown on /config/ but never answered, as after a panic: an error", setup: func(f *droppingAdmin) { f.dropAfter = all },
			wantLive: droppedWantJSON, wantWrites: 2, check: func(_ bool, err error) bool { return droppedConnection(err) }},
		{name: "always dropped: gives up after one more", setup: func(f *droppingAdmin) { f.dropBefore = all },
			wantLive: old, wantWrites: 2, check: func(_ bool, err error) bool { return droppedConnection(err) }},
		{name: "Caddy went away: not sent again", setup: func(f *droppingAdmin) {
			f.dropBefore = first
			f.onDrop = func() { f.srv.Listener.Close() }
		}, wantLive: old, wantWrites: 1, check: func(_ bool, err error) bool { return droppedConnection(err) }},
		{name: "config cannot be read back: not sent again", setup: func(f *droppingAdmin) { f.dropBefore = first; f.dropRead = all },
			wantLive: old, wantWrites: 1, check: func(_ bool, err error) bool { return droppedConnection(err) }},
		{name: "refused when sent again", setup: func(f *droppingAdmin) { f.dropBefore = first },
			cfg: map[string]any{"reject": true}, wantLive: old, wantWrites: 2,
			check: func(tagged bool, err error) bool { return err != nil && (tagged || IsLoadRefusal(err)) }},
	} {
		for _, tagged := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/tagged=%t", tc.name, tagged), func(t *testing.T) {
				f, c := newDroppingAdmin(t)
				tc.setup(f)
				cfg := tc.cfg
				if cfg == nil {
					cfg = droppedWant
				}
				var err error
				if tagged {
					err = c.ReplaceConfigIfMatch(cfg, f.tag())
				} else {
					err = c.LoadConfig(cfg)
				}
				if tc.check == nil && err != nil || tc.check != nil && !tc.check(tagged, err) {
					t.Errorf("error = %v", err)
				}
				f.mu.Lock()
				defer f.mu.Unlock()
				if f.live != tc.wantLive || f.writes != tc.wantWrites {
					t.Errorf("live = %s after %d writes, want %s after %d", f.live, f.writes, tc.wantLive, tc.wantWrites)
				}
			})
		}
	}
}

// Another writer changed Caddy while the connection was down: its change stays.
func TestDroppedConfigWriteKeepsAnOutsideChange(t *testing.T) {
	const other = `{"apps":{"n":3}}`
	f, c := newDroppingAdmin(t)
	f.dropBefore = first
	f.onDrop = func() { f.set(other) }
	if err := c.ReplaceConfigIfMatch(droppedWant, f.tag()); !errors.Is(err, ErrConfigChanged) {
		t.Errorf("error = %v, want ErrConfigChanged", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.live != other || f.writes != 1 {
		t.Errorf("live = %s after %d writes", f.live, f.writes)
	}
}

func TestAnsweredConfigWriteIsNeverRepeated(t *testing.T) {
	f, c := newDroppingAdmin(t)
	if err := c.LoadConfig(map[string]any{"reject": true}); !IsLoadRefusal(err) {
		t.Errorf("error = %v, want a refusal", err)
	}
	if err := c.ReplaceConfigIfMatch(droppedWant, `"/config/ 99"`); !errors.Is(err, ErrConfigChanged) {
		t.Errorf("error = %v, want ErrConfigChanged", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.writes != 2 || f.reads != 0 {
		t.Errorf("writes = %d, reads = %d, want 2 and 0", f.writes, f.reads)
	}
}

func TestDroppedReadIsRepeated(t *testing.T) {
	for _, tc := range []struct{ drops, wantReads int }{{0, 1}, {1, 2}, {2, 3}, {9, droppedReadTries}} {
		f, c := newDroppingAdmin(t)
		f.dropRead = func(n int) bool { return n <= tc.drops }
		cfg, _, tag, err := c.FetchConfigVersion()
		f.mu.Lock()
		if ok := tc.drops < droppedReadTries; ok != (err == nil) || ok != (tag != "" && cfg["apps"] != nil) || f.reads != tc.wantReads {
			t.Errorf("%d drops: cfg %v, tag %q, err %v, reads %d", tc.drops, cfg, tag, err, f.reads)
		}
		f.reads = 0
		f.mu.Unlock()
		_, err = c.FetchPath("/config/apps")
		f.mu.Lock()
		if (err == nil) != (tc.drops < droppedReadTries) || f.reads != tc.wantReads {
			t.Errorf("FetchPath, %d drops: err %v, reads %d", tc.drops, err, f.reads)
		}
		f.mu.Unlock()
	}
}

// The restore is the write that must not get lost.
func TestProbeLoadRestoresAfterADroppedConnection(t *testing.T) {
	f, c := newDroppingAdmin(t)
	f.dropBefore = func(n int) bool { return n == 2 }
	if err := c.ProbeLoad(func(cfg map[string]any) { cfg["probe"] = true }); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.live != `{"apps":{"n":1}}` || f.writes != 3 {
		t.Errorf("live = %s after %d writes", f.live, f.writes)
	}
}
