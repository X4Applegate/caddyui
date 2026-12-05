package server

// T-1032: one existing non-admin row that Caddy refuses at /load (saved
// under an older build, or rejected by a newer Caddy) used to fail the sync
// of the whole server, so no other route on it was updated. When Caddy
// refuses a sync's config, CaddyUI now looks for the non-admin rows behind
// the refusal, leaves them out, lists them in the "not deployed" banner
// with a fixed reason and deploys the rest.
//
// Caddy has no validate-only load over the admin API (it ignores
// validate_only, T-0965), so each check is a real /load. The first check
// loads the config with every non-admin row left out: if Caddy refuses that
// too, the refusal is not a tenant's and the sync fails as before, with the
// live config unchanged. Otherwise the non-admin rows are added back group
// by group (a bisection), and a group Caddy refuses is split until the
// single rows it refuses are found. While the checks run, the non-admin
// rows not yet added back are briefly absent from the live config. The
// number of checks is capped; rows still untested then are left out for
// this sync with their own reason, and the next sync tries them again.
// Administrators' rows are never left out: a refusal that needs them is the
// administrator's to fix and still fails the sync.

import (
	"errors"
	"fmt"
	"log"
	"slices"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

// maxIsolationLoads caps the /load checks of one isolation pass, after the
// first (every non-admin row left out). Two per halving finds one refused
// row among about 250; more refused rows use more.
const maxIsolationLoads = 16

// syncLoadRefusedError is a sync whose /load Caddy answered with a refusal
// of the config itself (400), not a guarded-transport refusal and not a
// transport or auth failure.
type syncLoadRefusedError struct{ err error }

func (e *syncLoadRefusedError) Error() string { return e.err.Error() }
func (e *syncLoadRefusedError) Unwrap() error { return e.err }

// syncIsolation carries one sync's isolation state through syncCaddyInner.
// A nil *syncIsolation is a plain sync.
type syncIsolation struct {
	// trial: stop right after Caddy accepts the /load (no snapshot, subtree
	// writes, post-apply checks or tenant follow-up).
	trial bool
	// exclude: "proxy:ID", "redirect:ID", "raw:ID" rows left out.
	exclude map[string]bool
	// candidates: the enabled non-admin rows the first run would deploy,
	// recorded once.
	candidates []isolationRow
	recorded   bool
	// The live config as the first run fetched it, before any trial
	// replaced it, for the snapshot and the post-apply rollback.
	pre     map[string]any
	preJSON string
	havePre bool
}

type isolationRow struct {
	key string // "proxy:ID", ...
	ref tenantRowRef
}

func (iso *syncIsolation) isTrial() bool { return iso != nil && iso.trial }

// before returns the live config to snapshot and roll back to: the one the
// first run of this sync fetched.
func (iso *syncIsolation) before(current map[string]any, currentJSON string) (map[string]any, string) {
	if iso == nil {
		return current, currentJSON
	}
	if !iso.havePre {
		iso.pre, iso.preJSON, iso.havePre = current, currentJSON, true
	}
	return iso.pre, iso.preJSON
}

// applySyncIsolation records the candidates (first run) and drops the
// excluded rows.
func (s *Server) applySyncIsolation(iso *syncIsolation, proxies []models.ProxyHost, redirs []models.RedirectionHost, raws []models.RawRoute) ([]models.ProxyHost, []models.RedirectionHost, []models.RawRoute) {
	if iso == nil || s == nil || s.DB == nil {
		return proxies, redirs, raws
	}
	if !iso.recorded {
		iso.recorded = true
		o := s.newOwnerTenancy()
		for _, p := range proxies {
			if p.Enabled && o.tenant(p.OwnerID) {
				iso.candidates = append(iso.candidates, isolationRow{fmt.Sprintf("proxy:%d", p.ID), tenantRowRef{models.FleetResourceProxy, p.ID, "proxy host " + p.Domains, p.OwnerID}})
			}
		}
		for _, rd := range redirs {
			if rd.Enabled && o.tenant(rd.OwnerID) {
				iso.candidates = append(iso.candidates, isolationRow{fmt.Sprintf("redirect:%d", rd.ID), tenantRowRef{models.FleetResourceRedirect, rd.ID, "redirection " + rd.Domains, rd.OwnerID}})
			}
		}
		for _, rr := range raws {
			if rr.Enabled && o.tenant(rr.OwnerID) {
				iso.candidates = append(iso.candidates, isolationRow{fmt.Sprintf("raw:%d", rr.ID), tenantRowRef{models.FleetResourceRawRoute, rr.ID, "advanced route " + rr.Label, rr.OwnerID}})
			}
		}
	}
	if len(iso.exclude) == 0 {
		return proxies, redirs, raws
	}
	kp := proxies[:0:0]
	for _, p := range proxies {
		if !iso.exclude[fmt.Sprintf("proxy:%d", p.ID)] {
			kp = append(kp, p)
		}
	}
	kr := redirs[:0:0]
	for _, rd := range redirs {
		if !iso.exclude[fmt.Sprintf("redirect:%d", rd.ID)] {
			kr = append(kr, rd)
		}
	}
	kw := raws[:0:0]
	for _, rr := range raws {
		if !iso.exclude[fmt.Sprintf("raw:%d", rr.ID)] {
			kw = append(kw, rr)
		}
	}
	return kp, kr, kw
}

// isolateRefusedRoutes runs after a sync whose /load Caddy refused. ok is
// false when isolation does not apply (no non-admin rows, a hold, or Caddy
// refuses the config even without them): the caller keeps its error. When
// ok, err is the result of the final sync with the refused rows left out
// and skips lists them for the banner.
func (s *Server) isolateRefusedRoutes(serverID int64, forceTLS, allowEmpty bool, first *syncIsolation) (skips []guardSkip, err error, ok bool) {
	if first == nil || len(first.candidates) == 0 || s.syncHoldFor(serverID) != nil {
		return nil, nil, false
	}
	cands := first.candidates
	run := func(exclude map[string]bool, trial bool) error {
		iso := &syncIsolation{trial: trial, exclude: exclude, recorded: true,
			pre: first.pre, preJSON: first.preJSON, havePre: first.havePre}
		s.lastGuardPlan.Store(nil)
		return s.syncCaddyInner(serverID, forceTLS, allowEmpty, iso)
	}
	excludeAllBut := func(keep []isolationRow) map[string]bool {
		ex := make(map[string]bool, len(cands))
		for _, c := range cands {
			ex[c.key] = true
		}
		for _, k := range keep {
			delete(ex, k.key)
		}
		return ex
	}

	// Check 1: everything but the non-admin rows.
	if terr := run(excludeAllBut(nil), true); terr != nil {
		log.Printf("caddy sync: server %d: config refused even without its %d non-admin row(s); not isolating", serverID, len(cands))
		return nil, nil, false
	}
	log.Printf("caddy sync: server %d: config refused; checking its %d non-admin row(s) to find the refused ones", serverID, len(cands))

	var accepted, refused, unchecked []isolationRow
	pending := [][]isolationRow{cands}
	loads := 0
	for len(pending) > 0 {
		g := pending[0]
		pending = pending[1:]
		if loads >= maxIsolationLoads {
			unchecked = append(unchecked, g...)
			continue
		}
		loads++
		terr := run(excludeAllBut(append(slices.Clone(accepted), g...)), true)
		var r *syncLoadRefusedError
		switch {
		case terr == nil:
			accepted = append(accepted, g...)
		case errors.As(terr, &r) && len(g) == 1:
			refused = append(refused, g[0])
		case errors.As(terr, &r):
			mid := len(g) / 2
			pending = append([][]isolationRow{g[:mid], g[mid:]}, pending...)
		default:
			// Caddy stopped answering: stop checking, try the rest next sync.
			unchecked = append(unchecked, g...)
			for _, p := range pending {
				unchecked = append(unchecked, p...)
			}
			pending = nil
		}
	}

	if len(refused) == 0 && len(unchecked) == 0 {
		// Every row passed on its own and together: nothing to leave out
		// (the refusal was not reproducible). Sync normally.
		return nil, s.restoreAfterIsolation(serverID, first, run(nil, false)), true
	}
	exclude := excludeAllBut(accepted)
	err = s.restoreAfterIsolation(serverID, first, run(exclude, false))
	for _, k := range refused {
		skips = append(skips, guardSkip{OwnerID: k.ref.owner.Int64, What: k.ref.what, Why: caddy.GuardSkipCaddyRefused})
		log.Printf("caddy sync: server %d: %s left out: Caddy refused it", serverID, k.key)
		_ = models.LogActivity(s.DB, serverID, "system", "sync_route_refused", k.key, caddy.GuardSkipCaddyRefused, false)
	}
	for _, k := range unchecked {
		skips = append(skips, guardSkip{OwnerID: k.ref.owner.Int64, What: k.ref.what, Why: caddy.GuardSkipNotChecked})
	}
	if len(unchecked) > 0 {
		log.Printf("caddy sync: server %d: %d non-admin row(s) left out untested after %d checks", serverID, len(unchecked), loads)
	}
	return skips, err, true
}

// restoreAfterIsolation: once a trial was accepted, Caddy runs that trial,
// not the config it had before the sync. When the final run then fails
// before its own post-apply rollback (code review r1), the original config
// is loaded back so a refused sync still leaves the live config unchanged.
func (s *Server) restoreAfterIsolation(serverID int64, first *syncIsolation, err error) error {
	if err == nil || s.syncHoldFor(serverID) != nil || !first.havePre || first.pre == nil {
		return err
	}
	if rerr := s.caddyClient().LoadConfig(first.pre); rerr != nil {
		log.Printf("caddy sync: server %d: restoring the config from before the isolation checks failed: %v", serverID, rerr)
		_ = models.LogActivity(s.DB, serverID, "system", "sync_isolation_restore_failed", "", rerr.Error(), false)
		return fmt.Errorf("%w; restoring the previous config also failed: %v", err, rerr)
	}
	log.Printf("caddy sync: server %d: final sync failed after the isolation checks; previous config restored", serverID)
	return err
}
