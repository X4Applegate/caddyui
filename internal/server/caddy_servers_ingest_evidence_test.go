// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/analytics"
	appdb "github.com/X4Applegate/caddyui/internal/db"
	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1205: the default compose layout reaches Caddy at an IP on CaddyUI's own
// Docker network (http://10.231.19.2:2019) with target "caddyui:9019". That
// works, yet every host showed "can't reach its log target". The warning must
// disappear once logs arrive from the node, and stay for a silent remote node.
func TestIngestTargetWarningUsesEvidence(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
	conn, err := appdb.Open(filepath.Join(t.TempDir(), "caddyui.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	ing := &analytics.Ingest{DB: conn, Addr: ln.Addr().String()}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := ing.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer ing.Stop()
	s := &Server{}

	local := models.CaddyServer{ID: 1, Name: "Primary", AdminURL: "http://127.0.0.1:2019", Type: "managed"}
	remote := models.CaddyServer{ID: 2, Name: "Richard Prod", AdminURL: "http://10.8.0.3:2019", Type: "managed"}

	// No listener: configuration guess stands.
	if w := s.ingestTargetWarning(local, "caddyui:9019"); w == "" {
		t.Fatal("without an ingest listener the configuration warning must stand")
	}
	s.analyticsIngest = ing
	if w := s.ingestTargetWarning(local, "caddyui:9019"); w == "" {
		t.Fatal("before any logs arrive the warning must still show")
	}

	c, err := net.Dial("tcp", ing.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("{}\n")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for s.ingestTargetWarning(local, "caddyui:9019") != "" {
		if time.Now().After(deadline) {
			t.Fatal("node delivering logs is still warned about (false positive, T-1205)")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if w := s.ingestTargetWarning(remote, "caddyui:9019"); !strings.Contains(w, "10.8.0.3") {
		t.Errorf("silent remote node handed a Docker name must still be warned, got %q", w)
	}
	// Lines from 127.0.0.1 must not vouch for a node at another address.
	other := models.CaddyServer{ID: 3, Name: "Anthem", AdminURL: "http://10.8.0.18:2019", Type: "managed"}
	if w := s.ingestTargetWarning(other, "caddyui:9019"); w == "" {
		t.Error("traffic from one address must not hide another node's warning")
	}
	if w := s.ingestTargetWarning(remote, "10.8.0.1:9019"); w != "" {
		t.Errorf("reachable target must not warn, got %q", w)
	}
}
