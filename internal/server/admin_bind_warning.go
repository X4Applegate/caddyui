// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"sync"
	"time"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

// Admin endpoint bound to every interface (T-1004 review round 3).
//
// The non-admin route rules deny the Caddy admin endpoints by the names and
// addresses CaddyUI knows. A Caddy whose admin endpoint listens on a
// wildcard address (the shipped compose's CADDY_ADMIN=0.0.0.0:2019) answers
// on every address of its host and checks no Host header, including
// addresses CaddyUI cannot see (a second Docker network, a node's LAN or
// public address). When such a server exists and at least one non-admin
// account does too, the servers page warns administrators and links to the
// hardening notes in SECURITY.md.

// adminBindRefresh is how long a server's probe result is kept.
const adminBindRefresh = 5 * time.Minute

// adminBindDocsURL is where the hardening is described.
const adminBindDocsURL = "https://github.com/X4Applegate/caddyui/blob/main/SECURITY.md#hardening-the-caddy-admin-endpoint"

type adminBindState struct {
	hostCheckOff bool
	listen       string
	at           time.Time
}

// adminBindWarnings returns, per managed server whose admin endpoint checks
// no Host header, the warning for the servers page — none while no
// non-admin account exists. Servers not probed within adminBindRefresh are
// probed now, in parallel, for at most a few seconds.
func (s *Server) adminBindWarnings(servers []models.CaddyServer) map[int64]string {
	out := map[int64]string{}
	if s == nil || s.DB == nil || !s.hasNonAdminAccount() {
		return out
	}
	var wg sync.WaitGroup
	for _, srv := range servers {
		if srv.Type != models.CaddyServerTypeManaged || srv.AdminURL == "" {
			continue
		}
		s.adminBindMu.Lock()
		st, ok := s.adminBind[srv.ID]
		s.adminBindMu.Unlock()
		if ok && time.Since(st.at) < adminBindRefresh {
			continue
		}
		wg.Add(1)
		go func(id int64, adminURL, user, pass string) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			off, listen, known := caddy.New(adminURL, user, pass).AdminBindProbe(ctx)
			s.adminBindMu.Lock()
			if s.adminBind == nil {
				s.adminBind = map[int64]adminBindState{}
			}
			s.adminBind[id] = adminBindState{hostCheckOff: off && known && !specificAdminListen(listen), listen: listen, at: time.Now()}
			s.adminBindMu.Unlock()
		}(srv.ID, srv.AdminURL, srv.AdminUsername, srv.AdminPassword)
	}
	wg.Wait()
	s.adminBindMu.Lock()
	defer s.adminBindMu.Unlock()
	for _, srv := range servers {
		if st, ok := s.adminBind[srv.ID]; ok && st.hostCheckOff {
			out[srv.ID] = "This server's Caddy admin API listens on every network interface and does not check the Host header, and non-admin accounts exist: bind it to a unix socket or one private address."
		}
	}
	return out
}

// specificAdminListen reports whether a configured admin listen address
// names one interface (Caddy then checks the Host header itself; an answer
// to the probe came from something in front of it).
func specificAdminListen(listen string) bool {
	if listen == "" {
		return false
	}
	h := listen
	if i := lastColon(h); i >= 0 {
		h = h[:i]
	}
	switch h {
	case "", "0.0.0.0", "[::]", "::", "tcp/0.0.0.0", "tcp/", "tcp/[::]":
		return false
	}
	return true
}

func lastColon(s string) int {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == ':' {
			return i
		}
		if s[i] == ']' {
			return -1
		}
	}
	return -1
}

// hasNonAdminAccount reports whether any account is not an administrator.
func (s *Server) hasNonAdminAccount() bool {
	users, err := models.ListUsers(s.DB)
	if err != nil {
		return false
	}
	for i := range users {
		if !isAdminUser(&users[i]) {
			return true
		}
	}
	return false
}
