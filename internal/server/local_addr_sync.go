package server

import (
	"fmt"
	"log"
	"strconv"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1018: Caddy resolves a host name in a transport's local_address when it
// loads the config, and a name that does not resolve makes it refuse the
// whole server config. The save check only proves the name resolved once,
// so at sync each such name is looked up again (once per sync) and a host
// whose name does not resolve is deployed without the setting: its upstream
// connections use the default source address until the name resolves. One
// Activity Log entry is written when that state changes.

// localAddrLookup is replaceable in tests.
var localAddrLookup = caddy.ResolveLocalAddrHost

// localAddrSync is one sync's (or preview's) lookups.
type localAddrSync struct {
	s     *Server
	notes bool
	memo  map[string]bool
}

func (s *Server) newLocalAddrSync(notes bool) *localAddrSync {
	return &localAddrSync{s: s, notes: notes, memo: map[string]bool{}}
}

// apply clears p.UpstreamLocalAddr when its host name does not resolve.
func (l *localAddrSync) apply(p *models.ProxyHost) {
	host := caddy.LocalAddrHostName(p.UpstreamLocalAddr)
	dropped := false
	if host != "" {
		ok, seen := l.memo[host]
		if !seen {
			ok = localAddrLookup(host) == nil
			l.memo[host] = ok
		}
		if !ok {
			log.Printf("caddy sync: proxy id=%d (%s): Upstream Local Address host name does not resolve, so the setting was left out", p.ID, p.Domains)
			p.UpstreamLocalAddr = ""
			dropped = true
		}
	}
	if l.notes {
		l.s.noteLocalAddrState(p, dropped)
	}
}

// noteLocalAddrState writes an Activity Log entry when a proxy host's
// local-address state changes. State is kept in memory, so after a restart
// a host that is still affected is noted once more.
func (s *Server) noteLocalAddrState(p *models.ProxyHost, dropped bool) {
	if s == nil || s.DB == nil || p.ID == 0 {
		return
	}
	s.localAddrMu.Lock()
	if s.localAddrDropped == nil {
		s.localAddrDropped = map[int64]bool{}
	}
	prev := s.localAddrDropped[p.ID]
	if dropped {
		s.localAddrDropped[p.ID] = true
	} else {
		delete(s.localAddrDropped, p.ID)
	}
	s.localAddrMu.Unlock()
	if prev == dropped {
		return
	}
	target := "proxy:" + strconv.FormatInt(p.ID, 10)
	sid := models.FleetResourceServerID(s.DB, models.FleetResourceProxy, p.ID)
	if dropped {
		_ = models.LogActivity(s.DB, sid, "system", "local_address_skipped", target,
			fmt.Sprintf("proxy host %s: deployed without its Upstream Local Address, the host name does not resolve", p.Domains), false)
		return
	}
	_ = models.LogActivity(s.DB, sid, "system", "local_address_restored", target,
		fmt.Sprintf("proxy host %s: Upstream Local Address resolves again and is deployed", p.Domains), true)
}
