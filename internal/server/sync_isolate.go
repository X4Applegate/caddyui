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
//
// T-1044: the rows are checked oldest first (updated_at), and a row is only
// blamed when Caddy refuses it on its own against the admin base; a row
// Caddy refuses only together with older ones is a conflict, and the newer
// row is the one left out. When the users table cannot be read, no row is
// a candidate (an administrator's row must never be left out). A remembered
// refusal expires after refusedMemoTTL, so a row Caddy now accepts is
// deployed again without an edit.

import (
	"cmp"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/maphash"
	"log"
	"slices"
	"strconv"
	"time"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

// maxIsolationLoads caps the /load checks of one isolation pass, after the
// first (every non-admin row left out). Two per halving finds one refused
// row among about 250; more refused rows use more.
const maxIsolationLoads = 16

// isolationInterval rate-limits isolation passes per server (security
// review A H1 / B 2): each pass briefly takes non-admin routes out of the
// live config, so a tenant must not be able to trigger one on every save.
// A row found refused is remembered by its content and left out up front
// on later syncs, without any check, until it is edited.
var isolationInterval = 10 * time.Minute

// refusedMemoTTL is how long a row found refused is left out up front
// without a check (T-1044 item 4). After that the next sync tries it again:
// Caddy may accept it now (an upgrade, a fixed conflict).
var refusedMemoTTL = 3 * time.Hour

// refusedMemoEntry is one remembered refused row: its content hash, when it
// was found refused.
type refusedMemoEntry struct {
	hash string
	at   time.Time
}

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
	// pinned (T-1079 review M2): an isolation check or final run. It
	// deploys a non-admin row only when it is a candidate whose content is
	// still what the first run recorded, so a row enabled, added or edited
	// while the checks run (a path that writes without the sync lock) is
	// left out of this sync, not blamed on another row; the save's own
	// sync deploys it. tenancy is the first run's view of who is an
	// administrator.
	pinned  bool
	tenancy *ownerTenancy
	// remembered: rows left out up front because an earlier pass found
	// Caddy refuses them and they are unchanged since.
	remembered []isolationRow
	serverID   int64
	// The live config as the first run fetched it, before any trial
	// replaced it, for the snapshot and the post-apply rollback.
	pre     map[string]any
	preJSON string
	havePre bool
	// Last known config of this server when using If-Match, including
	// accepted isolation trials. nil means a legacy unversioned endpoint.
	expected map[string]any
	// guard is the sync's tenant guard, made by the first run and reused by
	// every isolation trial and the final run (T-1044 item 3).
	guard *tenantGuard
	// notLoaded: Caddy did not load this run's config, so the run deployed
	// nothing and schedules no tenant follow-up sync (T-1084).
	notLoaded bool
}

type isolationRow struct {
	key     string // "proxy:ID", ...
	hash    string // the row's content; an edit makes it a new candidate
	ref     tenantRowRef
	updated time.Time // the row's updated_at: candidates are checked oldest first
}

// guardFor returns the tenant guard for this run of the sync: the first
// run's, so isolation trials do not repeat its DNS checks and Upstream Local
// Address lookups (T-1044 item 3). A nil iso (a plain sync) gets a new one.
//
// T-1084: a run that reuses the guard starts with an empty list of names
// deployed unverified, so the list the final run hands to
// scheduleTenantFollowUp holds only the names of the rows that run
// deploys, not those of trial-only rows or of rows left out. The lookups
// themselves stay shared.
func (iso *syncIsolation) guardFor(s *Server) *tenantGuard {
	if iso == nil {
		return s.newTenantGuard(true)
	}
	if iso.guard == nil {
		iso.guard = s.newTenantGuard(true)
	} else {
		iso.guard.mu.Lock()
		iso.guard.unverified = nil
		iso.guard.mu.Unlock()
	}
	return iso.guard
}

// loadFailed reports whether Caddy did not load this run's config.
func (iso *syncIsolation) loadFailed() bool { return iso != nil && iso.notLoaded }

func rowHash(v any) string {
	b, _ := json.Marshal(v)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// memoSkips lists the rows this sync left out because an earlier pass found
// Caddy refuses them, for the banner.
func (iso *syncIsolation) memoSkips() []guardSkip {
	if iso == nil {
		return nil
	}
	var out []guardSkip
	for _, r := range iso.remembered {
		out = append(out, guardSkip{OwnerID: r.ref.owner.Int64, What: r.ref.what, Why: caddy.GuardSkipCaddyRefused})
	}
	return out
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
		// T-1044 item 2: without the users table, tenant() answers "tenant"
		// for any owner it cannot look up, an administrator included, and an
		// administrator's row must never be left out. No candidates: a
		// refusal fails the sync as before. The memo is left as it is.
		if !o.usersKnown() {
			log.Printf("caddy sync: server %d: the users table could not be read; no row is checked if Caddy refuses this sync", iso.serverID)
			return s.applySyncExclusions(iso, proxies, redirs, raws)
		}
		iso.tenancy = o
		add := func(r isolationRow) { iso.candidates = append(iso.candidates, r) }
		for _, p := range proxies {
			if p.Enabled && o.tenant(p.OwnerID) {
				add(isolationRow{fmt.Sprintf("proxy:%d", p.ID), rowHash(p), tenantRowRef{models.FleetResourceProxy, p.ID, "proxy host " + p.Domains, p.OwnerID}, p.UpdatedAt})
			}
		}
		for _, rd := range redirs {
			if rd.Enabled && o.tenant(rd.OwnerID) {
				add(isolationRow{fmt.Sprintf("redirect:%d", rd.ID), rowHash(rd), tenantRowRef{models.FleetResourceRedirect, rd.ID, "redirection " + rd.Domains, rd.OwnerID}, rd.UpdatedAt})
			}
		}
		for _, rr := range raws {
			if rr.Enabled && o.tenant(rr.OwnerID) {
				add(isolationRow{fmt.Sprintf("raw:%d", rr.ID), rowHash(rr), tenantRowRef{models.FleetResourceRawRoute, rr.ID, "advanced route " + rr.Label, rr.OwnerID}, rr.UpdatedAt})
			}
		}
		// T-1044 item 1: oldest first. The bisection adds rows back in this
		// order, so a row refused only together with rows accepted before it
		// is the newer one.
		slices.SortStableFunc(iso.candidates, func(a, b isolationRow) int {
			if c := a.updated.Compare(b.updated); c != 0 {
				return c
			}
			return cmp.Compare(a.ref.id, b.ref.id)
		})
		s.applyRefusedMemo(iso)
	}
	return s.applySyncExclusions(iso, proxies, redirs, raws)
}

// applySyncExclusions drops the rows iso excludes, and in a pinned run the
// non-admin rows that changed since the first run (T-1079 review M2).
func (s *Server) applySyncExclusions(iso *syncIsolation, proxies []models.ProxyHost, redirs []models.RedirectionHost, raws []models.RawRoute) ([]models.ProxyHost, []models.RedirectionHost, []models.RawRoute) {
	if len(iso.exclude) == 0 && !iso.pinned {
		return proxies, redirs, raws
	}
	var recorded map[string]string
	if iso.pinned {
		recorded = make(map[string]string, len(iso.candidates))
		for _, c := range iso.candidates {
			recorded[c.key] = c.hash
		}
	}
	keep := func(key string, enabled bool, owner sql.NullInt64, row any) bool {
		if iso.exclude[key] {
			return false
		}
		if !iso.pinned || !enabled || iso.tenancy == nil || !iso.tenancy.tenant(owner) {
			return true
		}
		if h, ok := recorded[key]; ok && h == rowHash(row) {
			return true
		}
		log.Printf("caddy sync: server %d: %s changed while the refused config was checked; left out of this sync (the next sync deploys it)", iso.serverID, key)
		return false
	}
	kp := proxies[:0:0]
	for _, p := range proxies {
		if keep(fmt.Sprintf("proxy:%d", p.ID), p.Enabled, p.OwnerID, p) {
			kp = append(kp, p)
		}
	}
	kr := redirs[:0:0]
	for _, rd := range redirs {
		if keep(fmt.Sprintf("redirect:%d", rd.ID), rd.Enabled, rd.OwnerID, rd) {
			kr = append(kr, rd)
		}
	}
	kw := raws[:0:0]
	for _, rr := range raws {
		if keep(fmt.Sprintf("raw:%d", rr.ID), rr.Enabled, rr.OwnerID, rr) {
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
//
// T-1079: it first tries a pass over only the rows that changed since the
// last config Caddy accepted for this server (new, edited or re-enabled
// rows, and rows built differently, review M1). The rows Caddy accepted
// then, unchanged, stay in every check. While the checks run, the changed
// rows are out of the live config: a new row was not in it, but an edited
// row's previous version, which was deployed, is out from the first check
// on, and the final run deploys its new version only if Caddy accepts it
// (review). Because no unchanged row ever
// leaves the live config, this pass is not rate-limited: a tenant who
// saves a new row Caddy refuses, through any path, no longer fails the
// server's syncs until the next full pass may run. Only when that pass
// does not apply (no accepted rows known, nothing changed, or Caddy
// refuses the accepted rows too) does the full pass run, at most once per
// isolationInterval as before.
func (s *Server) isolateRefusedRoutes(serverID int64, forceTLS, allowEmpty bool, first *syncIsolation) (skips []guardSkip, err error, ok bool) {
	if first == nil || len(first.candidates) == 0 || s.syncHoldFor(serverID) != nil {
		return nil, nil, false
	}
	if base, changed := s.splitByLastAccepted(serverID, first); len(base) > 0 && len(changed) > 0 {
		log.Printf("caddy sync: server %d: config refused; checking its %d non-admin row(s) changed since the last accepted config", serverID, len(changed))
		if skips, err, ok := s.isolatePass(serverID, forceTLS, allowEmpty, first, changed, base); ok {
			return skips, err, true
		}
	}
	s.isoMu.Lock()
	if last, ok := s.lastIsolate[serverID]; ok && time.Since(last) < isolationInterval {
		s.isoMu.Unlock()
		log.Printf("caddy sync: server %d: config refused; isolation ran less than %s ago, so the sync fails as before", serverID, isolationInterval)
		return nil, nil, false
	}
	if s.lastIsolate == nil {
		s.lastIsolate = map[int64]time.Time{}
	}
	s.lastIsolate[serverID] = time.Now()
	s.isoMu.Unlock()
	log.Printf("caddy sync: server %d: config refused; checking its %d non-admin row(s) to find the refused ones", serverID, len(first.candidates))
	return s.isolatePass(serverID, forceTLS, allowEmpty, first, first.candidates, nil)
}

// isolatePass finds the rows of cands Caddy refuses. base are candidates
// kept in every check (T-1079: the rows Caddy accepted at the last sync;
// nil for the full pass). Check 1 loads the admin rows plus base: if Caddy
// refuses that, ok is false.
func (s *Server) isolatePass(serverID int64, forceTLS, allowEmpty bool, first *syncIsolation, cands, base []isolationRow) (skips []guardSkip, err error, ok bool) {
	run := func(exclude map[string]bool, trial bool) error {
		for k := range first.exclude { // remembered refused rows stay out
			exclude[k] = true
		}
		iso := &syncIsolation{trial: trial, exclude: exclude, recorded: true, candidates: first.candidates,
			pinned: true, tenancy: first.tenancy, serverID: serverID,
			expected: first.expected, pre: first.pre, preJSON: first.preJSON, havePre: first.havePre, guard: first.guard}
		s.lastGuardPlan.Store(nil)
		err := s.syncCaddyInner(serverID, forceTLS, allowEmpty, iso)
		first.expected = iso.expected
		return err
	}
	excludeAllBut := func(keep []isolationRow) map[string]bool {
		ex := make(map[string]bool, len(first.candidates))
		for _, c := range first.candidates {
			ex[c.key] = true
		}
		for _, k := range keep {
			delete(ex, k.key)
		}
		return ex
	}

	// Check 1: everything but the rows to check.
	if terr := run(excludeAllBut(base), true); terr != nil {
		if configVersionError(terr) {
			return nil, terr, true
		}
		log.Printf("caddy sync: server %d: config refused even without %d non-admin row(s); not isolating them", serverID, len(cands))
		return nil, nil, false
	}

	accepted := slices.Clone(base)
	var refused, conflicted, unchecked []isolationRow
	pending := [][]isolationRow{cands}
	loads := 0
	stopChecking := func(g []isolationRow) {
		// Caddy stopped answering: stop checking, try the rest next sync.
		unchecked = append(unchecked, g...)
		for _, p := range pending {
			unchecked = append(unchecked, p...)
		}
		pending = nil
	}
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
		case configVersionError(terr):
			return nil, terr, true
		case terr == nil:
			accepted = append(accepted, g...)
		case errors.As(terr, &r) && len(g) == 1 && len(accepted) == len(base):
			// Checked against the admin base (and the rows kept in every
			// check) alone: Caddy refuses it.
			refused = append(refused, g[0])
		case errors.As(terr, &r) && len(g) == 1:
			// T-1044 item 1: refused with the rows accepted so far. Blame it
			// only if Caddy refuses it on its own too; otherwise it conflicts
			// with older rows (the candidates are in updated_at order), and
			// the newer row is the one left out.
			if loads >= maxIsolationLoads {
				unchecked = append(unchecked, g[0])
				continue
			}
			loads++
			aerr := run(excludeAllBut(append(slices.Clone(base), g...)), true)
			switch {
			case configVersionError(aerr):
				return nil, aerr, true
			case aerr == nil:
				conflicted = append(conflicted, g[0])
			case errors.As(aerr, &r):
				refused = append(refused, g[0])
			default:
				stopChecking(g)
			}
		case errors.As(terr, &r):
			mid := len(g) / 2
			pending = append([][]isolationRow{g[:mid], g[mid:]}, pending...)
		default:
			stopChecking(g)
		}
	}

	if len(refused) == 0 && len(conflicted) == 0 && len(unchecked) == 0 {
		// Every row passed on its own and together: nothing to leave out
		// (the refusal was not reproducible). Sync normally.
		return first.memoSkips(), s.restoreAfterIsolation(serverID, first, run(map[string]bool{}, false)), true
	}
	exclude := excludeAllBut(accepted)
	err = s.restoreAfterIsolation(serverID, first, run(exclude, false))
	if configVersionError(err) {
		return nil, err, true
	}
	s.rememberRefused(serverID, append(slices.Clone(refused), conflicted...))
	skips = first.memoSkips()
	refusedDetail := caddy.GuardSkipCaddyRefused
	if len(base) > 0 {
		// The activity log (administrators only) says what was checked.
		refusedDetail = "Caddy refused it together with the non-admin rows it accepted at the last sync, which stay deployed; it was left out"
	}
	for _, k := range refused {
		skips = append(skips, guardSkip{OwnerID: k.ref.owner.Int64, What: k.ref.what, Why: caddy.GuardSkipCaddyRefused})
		log.Printf("caddy sync: server %d: %s left out: Caddy refused it", serverID, k.key)
		_ = models.LogActivity(s.DB, serverID, "system", "sync_route_refused", k.key, refusedDetail, false)
	}
	// The banner reason is the same fixed sentence: it must not tell a
	// tenant that another account's route exists. The activity log
	// (administrators only) says it was a conflict.
	for _, k := range conflicted {
		skips = append(skips, guardSkip{OwnerID: k.ref.owner.Int64, What: k.ref.what, Why: caddy.GuardSkipCaddyRefused})
		log.Printf("caddy sync: server %d: %s left out: Caddy refused it only together with older rows (the newer row is left out)", serverID, k.key)
		_ = models.LogActivity(s.DB, serverID, "system", "sync_route_conflict", k.key, "Caddy refused it only together with older non-admin rows on this server; the newer row was left out", false)
	}
	for _, k := range unchecked {
		skips = append(skips, guardSkip{OwnerID: k.ref.owner.Int64, What: k.ref.what, Why: caddy.GuardSkipNotChecked})
	}
	if len(unchecked) > 0 {
		log.Printf("caddy sync: server %d: %d non-admin row(s) left out untested after %d checks", serverID, len(unchecked), loads)
	}
	return skips, err, true
}

// splitByLastAccepted (T-1079) splits the candidates into the rows Caddy
// accepted, unchanged, at this server's last sync (base) and the rest. A
// row is unchanged when its stored content and what this sync built for it
// (first.guard's outputs, review M1) are both what Caddy accepted: a row
// held then (a blocked address, its account's rate-limit budget) or
// deployed only in part is built differently once the hold lifts, so it is
// checked, not trusted.
func (s *Server) splitByLastAccepted(serverID int64, first *syncIsolation) (base, changed []isolationRow) {
	s.isoMu.Lock()
	known := s.lastAccepted[serverID]
	s.isoMu.Unlock()
	if known == nil {
		return nil, first.candidates
	}
	for _, c := range first.candidates {
		if v, ok := known[c.key]; ok && v == acceptedValue(c, first.guard) {
			base = append(base, c)
		} else {
			changed = append(changed, c)
		}
	}
	return base, changed
}

// acceptedValue is what lastAccepted holds for a row this run built: its
// content hash and the hash of the routes built for it, or "" when none
// was (the row was held, so Caddy did not receive it).
func acceptedValue(c isolationRow, g *tenantGuard) string {
	out := g.outputHash(c.key)
	if out == "" {
		return ""
	}
	return c.hash + "/" + out
}

// rememberAccepted (T-1079) records the non-admin rows a sync's /load just
// deployed, as deployed: Caddy accepted them. Review M1: only rows this run
// built routes for, so a row the guard held is not recorded. It replaces
// what was recorded before, so a deleted, disabled or edited row is no
// longer counted. syncCaddyInner calls it only for a sync's own load, not
// for an isolation check's. When the users table could not be read there
// are no candidates, so nothing is remembered and the next refusal goes to
// the full pass.
func (s *Server) rememberAccepted(serverID int64, iso *syncIsolation, g *tenantGuard) {
	if iso == nil {
		return
	}
	m := make(map[string]string, len(iso.candidates))
	for _, c := range iso.candidates {
		if iso.exclude[c.key] {
			continue
		}
		if v := acceptedValue(c, g); v != "" {
			m[c.key] = v
		}
	}
	s.isoMu.Lock()
	defer s.isoMu.Unlock()
	if s.lastAccepted == nil {
		s.lastAccepted = map[int64]map[string]string{}
	}
	s.lastAccepted[serverID] = m
}

// rowOutput is a fingerprint of what one run of a sync built for one
// non-admin row. It only tells whether a row is built as it was when Caddy
// accepted it, and it is kept in memory only, so it is a seeded maphash,
// not a cryptographic hash: the routes can hold credentials (basic-auth
// hashes, header values), and nothing here should look like a password
// hash of them. The seed is random per process; a row's content is
// compared by its SHA-256 (rowHash) as well, so a row whose content
// changed is never taken for unchanged.
type rowOutput struct {
	h maphash.Hash
}

// outputSeed is the seed of every rowOutput, so fingerprints of two runs
// compare.
var outputSeed = maphash.MakeSeed()

// isolationKey is a row's key in the isolation state ("proxy:ID", ...).
func isolationKey(kind string, id int64) string {
	switch kind {
	case models.FleetResourceRawRoute:
		return fmt.Sprintf("raw:%d", id)
	case models.FleetResourceRedirect:
		return fmt.Sprintf("redirect:%d", id)
	}
	return fmt.Sprintf("proxy:%d", id)
}

// resetOutputs starts a run's record of what it builds (T-1079 review M1).
func (g *tenantGuard) resetOutputs() {
	if g == nil || g.guardShared == nil {
		return
	}
	g.outMu.Lock()
	g.outputs = map[string]*rowOutput{}
	g.outMu.Unlock()
	g.resetCrowdSecPolicies() // issue #183: each run notes its own routes
}

// recordOutput adds one route built for a non-admin row to this run's
// record. A row not saved yet (a preview) is not recorded.
func (g *tenantGuard) recordOutput(kind string, id int64, route any) {
	if g == nil || g.guardShared == nil || id == 0 {
		return
	}
	b, err := json.Marshal(route)
	if err != nil {
		b = []byte("unreadable")
	}
	key := isolationKey(kind, id)
	g.outMu.Lock()
	defer g.outMu.Unlock()
	if g.outputs == nil {
		g.outputs = map[string]*rowOutput{}
	}
	o := g.outputs[key]
	if o == nil {
		o = &rowOutput{}
		o.h.SetSeed(outputSeed)
		g.outputs[key] = o
	}
	_, _ = o.h.Write(b)
	_ = o.h.WriteByte(0)
}

// outputHash is the hash of the routes this run built for the row, or ""
// when it built none.
func (g *tenantGuard) outputHash(key string) string {
	if g == nil || g.guardShared == nil {
		return ""
	}
	g.outMu.Lock()
	defer g.outMu.Unlock()
	o := g.outputs[key]
	if o == nil {
		return ""
	}
	return strconv.FormatUint(o.h.Sum64(), 16)
}

// restoreAfterIsolation: once a trial was accepted, Caddy runs that trial,
// not the config it had before the sync. When the final run then fails
// before its own post-apply rollback (code review r1), the original config
// is loaded back so a refused sync still leaves the live config unchanged.
func (s *Server) restoreAfterIsolation(serverID int64, first *syncIsolation, err error) error {
	if err == nil || configVersionError(err) || s.syncHoldFor(serverID) != nil || !first.havePre || first.pre == nil {
		return err
	}
	// syncCaddyInner already restored the default client. Target the same
	// fleet node that ran the trials, never the default one.
	srv, lookupErr := models.GetCaddyServer(s.DB, serverID)
	if lookupErr != nil {
		return fmt.Errorf("%w; cannot look up server for rollback: %v", err, lookupErr)
	}
	cl := newCaddyClient(srv.AdminURL, srv.AdminUsername, srv.AdminPassword)
	if rerr := s.restoreConfigVersion(serverID, cl, first.pre, first.expected); rerr != nil {
		log.Printf("caddy sync: server %d: restoring the config from before the isolation checks failed: %v", serverID, rerr)
		_ = models.LogActivity(s.DB, serverID, "system", "sync_isolation_restore_failed", "", rerr.Error(), false)
		return fmt.Errorf("%w; restoring the previous config also failed: %w", err, rerr)
	}
	log.Printf("caddy sync: server %d: final sync failed after the isolation checks; previous config restored", serverID)
	return err
}

// applyRefusedMemo (first run only) moves remembered refused rows that are
// unchanged out of the candidates and into the exclusions.
func (s *Server) applyRefusedMemo(iso *syncIsolation) {
	s.isoMu.Lock()
	defer s.isoMu.Unlock()
	memo := s.refusedMemo[iso.serverID]
	if len(memo) == 0 {
		return
	}
	keep := iso.candidates[:0:0]
	live := map[string]refusedMemoEntry{}
	for _, c := range iso.candidates {
		// T-1044 item 4: an entry older than refusedMemoTTL is tried again.
		if m, ok := memo[c.key]; ok && m.hash == c.hash && time.Since(m.at) < refusedMemoTTL {
			if iso.exclude == nil {
				iso.exclude = map[string]bool{}
			}
			iso.exclude[c.key] = true
			iso.remembered = append(iso.remembered, c)
			live[c.key] = m
			continue
		}
		keep = append(keep, c)
	}
	iso.candidates = keep
	// Edited, deleted, disabled, no-longer-tenant and expired rows are
	// forgotten.
	s.refusedMemo[iso.serverID] = live
}

// forgetServerIsolation drops a deleted server's remembered refused rows and
// isolation rate limit (T-1044 item 4), and any queued automatic retry sync.
func (s *Server) forgetServerIsolation(serverID int64) {
	s.isoMu.Lock()
	delete(s.refusedMemo, serverID)
	delete(s.lastIsolate, serverID)
	delete(s.lastAccepted, serverID)
	s.isoMu.Unlock()
	r := &s.guardedRetry
	r.mu.Lock()
	if st := r.by[serverID]; st != nil {
		if st.timer != nil {
			st.timer.Stop()
		}
		delete(r.by, serverID)
	}
	r.mu.Unlock()
}

func (s *Server) rememberRefused(serverID int64, refused []isolationRow) {
	s.isoMu.Lock()
	defer s.isoMu.Unlock()
	if s.refusedMemo == nil {
		s.refusedMemo = map[int64]map[string]refusedMemoEntry{}
	}
	m := s.refusedMemo[serverID]
	if m == nil {
		m = map[string]refusedMemoEntry{}
		s.refusedMemo[serverID] = m
	}
	now := time.Now()
	for _, r := range refused {
		m[r.key] = refusedMemoEntry{hash: r.hash, at: now}
	}
}
