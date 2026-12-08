// SPDX-License-Identifier: Apache-2.0

package analytics

import (
	"net"
	"sync"
	"time"
)

// T-1205: the fleet page warned "this node can't reach its log target" for
// every node reached at an IP address while the target was a bare Docker name
// — including the default layout, where the Caddy container sits on CaddyUI's
// own Docker network and the name resolves fine. The warning was a guess from
// the configuration alone. heardFrom records what actually arrived, so the
// guess is only shown for nodes CaddyUI has not heard from.

// heardMaxEntries caps each map so a flood of connections from many source
// addresses cannot grow memory without bound. When full, entries older than
// the window are dropped; if still full the new key is not recorded.
const heardMaxEntries = 4096

type heardFrom struct {
	mu       sync.Mutex
	byIP     map[string]time.Time
	byServer map[int64]time.Time
	// open counts live connections per source address. A connected node
	// with no traffic sends no lines, yet its target plainly works.
	open map[string]int
}

// connOpened reports whether the connection was counted; only then may the
// caller call connClosed, so an uncounted connection cannot decrement another.
func (h *heardFrom) connOpened(ip net.IP) bool {
	if ip == nil {
		return false
	}
	key := canonicalIP(ip)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.open == nil {
		h.open = map[string]int{}
	}
	if _, ok := h.open[key]; !ok && len(h.open) >= heardMaxEntries {
		return false
	}
	h.open[key]++
	return true
}

func (h *heardFrom) connClosed(ip net.IP) {
	if ip == nil {
		return
	}
	key := canonicalIP(ip)
	h.mu.Lock()
	defer h.mu.Unlock()
	if n, ok := h.open[key]; ok {
		if n <= 1 {
			delete(h.open, key)
		} else {
			h.open[key] = n - 1
		}
	}
}

func (h *heardFrom) noteIP(ip net.IP, now time.Time) {
	if ip == nil {
		return
	}
	key := canonicalIP(ip)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.byIP == nil {
		h.byIP = map[string]time.Time{}
	}
	if _, ok := h.byIP[key]; !ok && len(h.byIP) >= heardMaxEntries {
		pruneTimes(h.byIP, now)
		if len(h.byIP) >= heardMaxEntries {
			return
		}
	}
	h.byIP[key] = now
}

func (h *heardFrom) noteServer(id int64, now time.Time) {
	if id <= 0 {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.byServer == nil {
		h.byServer = map[int64]time.Time{}
	}
	if _, ok := h.byServer[id]; !ok && len(h.byServer) >= heardMaxEntries {
		pruneTimes(h.byServer, now)
		if len(h.byServer) >= heardMaxEntries {
			return
		}
	}
	h.byServer[id] = now
}

func pruneTimes[K comparable](m map[K]time.Time, now time.Time) {
	for k, t := range m {
		if now.Sub(t) > HeardWindow {
			delete(m, k)
		}
	}
}

func canonicalIP(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}

// Evidence is unauthenticated, like the ingest port itself: anyone able to
// send to it can hide this hint for a node. The worst case is a missing UI
// warning, and such a sender can already inject access events.

// HeardWindow is how recently a node must have sent something for the fleet
// page to treat its log target as working.
const HeardWindow = 15 * time.Minute

// HeardFrom reports whether CaddyUI has an open ingest connection from ip, or
// received log data within HeardWindow either from a connection whose source
// address is ip, or from a line
// attributed to fleet server serverID. ip may be empty or a hostname (then it
// is ignored); serverID <= 0 is ignored.
func (i *Ingest) HeardFrom(ip string, serverID int64) bool {
	now := time.Now()
	i.heard.mu.Lock()
	defer i.heard.mu.Unlock()
	if parsed := net.ParseIP(ip); parsed != nil {
		key := canonicalIP(parsed)
		if i.heard.open[key] > 0 {
			return true
		}
		if t, ok := i.heard.byIP[key]; ok && now.Sub(t) <= HeardWindow {
			return true
		}
	}
	if serverID > 0 {
		if t, ok := i.heard.byServer[serverID]; ok && now.Sub(t) <= HeardWindow {
			return true
		}
	}
	return false
}

func remoteIP(addr net.Addr) net.IP {
	if a, ok := addr.(*net.TCPAddr); ok {
		return a.IP
	}
	if host, _, err := net.SplitHostPort(addr.String()); err == nil {
		return net.ParseIP(host)
	}
	return nil
}
