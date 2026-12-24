// SPDX-License-Identifier: Apache-2.0

package web

import (
	"encoding/json"
	"io/fs"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// englishTemplateText expands literal translation calls so structural tests can
// still verify the English copy in its original location in the markup.
func englishTemplateText(t *testing.T, body []byte) string {
	t.Helper()
	raw, err := FS.ReadFile("i18n/en.json")
	if err != nil {
		t.Fatal(err)
	}
	var catalog map[string]string
	if err := json.Unmarshal(raw, &catalog); err != nil {
		t.Fatal(err)
	}
	call := regexp.MustCompile(`\{\{t \$ "([^"]+)"\}\}`)
	return call.ReplaceAllStringFunc(string(body), func(m string) string {
		key := call.FindStringSubmatch(m)[1]
		value, ok := catalog[key]
		if !ok {
			t.Fatalf("missing English key %q", key)
		}
		return value
	})
}

func TestToastAutoConversionRequiresExplicitMarker(t *testing.T) {
	appJS, err := FS.ReadFile("static/app.js")
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	js := string(appJS)
	if !strings.Contains(js, "main.querySelectorAll('[data-toast]')") {
		t.Fatal("toast auto-conversion must select explicit data-toast markers")
	}
	for _, broadSelector := range []string{
		"querySelectorAll('.bg-brand-50.border-brand-200')",
		"querySelectorAll('.bg-red-50.border-red-200')",
		"querySelectorAll('.bg-amber-50.border-amber-200')",
	} {
		if strings.Contains(js, broadSelector) {
			t.Fatalf("toast auto-conversion still uses presentation selector %q", broadSelector)
		}
	}
}

func TestSettingsGuidanceStaysInline(t *testing.T) {
	settingsHTML, err := FS.ReadFile("templates/settings.html")
	if err != nil {
		t.Fatalf("read settings.html: %v", err)
	}
	html := englishTemplateText(t, settingsHTML)
	for _, guidance := range []string{
		"Pick a big enough model.",
		"Before each domain works:",
		"Use a dedicated IAM principal:",
		"Requires a custom Caddy build containing",
	} {
		at := strings.Index(html, guidance)
		if at < 0 {
			t.Fatalf("missing settings guidance %q", guidance)
		}
		open := strings.LastIndex(html[:at], "<div")
		if open < 0 {
			t.Fatalf("could not locate container for %q", guidance)
		}
		close := strings.Index(html[open:at], ">")
		if close < 0 {
			t.Fatalf("could not locate container for %q", guidance)
		}
		openingTag := html[open : open+close+1]
		if strings.Contains(openingTag, "data-toast=") {
			t.Fatalf("permanent guidance %q must remain inline, got %s", guidance, openingTag)
		}
	}
}

func TestSettingsPrometheusMetricsControls(t *testing.T) {
	settingsHTML, err := FS.ReadFile("templates/settings.html")
	if err != nil {
		t.Fatalf("read settings.html: %v", err)
	}
	html := string(settingsHTML)
	for _, field := range []string{
		`name="prometheus_metrics_enabled"`,
		`name="prometheus_metrics_per_host"`,
		`name="prometheus_metrics_observe_catchall_hosts"`,
		`name="prometheus_metrics_server_ids"`,
		`{{index $.MetricsScrapeTargets .ID}}`,
	} {
		if !strings.Contains(html, field) {
			t.Fatalf("settings template missing metrics control %s", field)
		}
	}
}

func TestOperationalTablesExposeRefreshAndSortingControls(t *testing.T) {
	certificatesHTML, err := FS.ReadFile("templates/certificates.html")
	if err != nil {
		t.Fatalf("read certificates.html: %v", err)
	}
	certificates := string(certificatesHTML)
	for _, marker := range []string{
		`id="refresh-certificate-status"`,
		`id="certificates-table"`,
		`id="auto-certificates-table"`,
		`data-sort-table`,
		`data-sort-index=`,
	} {
		if !strings.Contains(certificates, marker) {
			t.Fatalf("certificates template missing %s", marker)
		}
	}

	serverLogsHTML, err := FS.ReadFile("templates/server_logs.html")
	if err != nil {
		t.Fatalf("read server_logs.html: %v", err)
	}
	serverLogs := string(serverLogsHTML)
	for _, marker := range []string{
		`id="stream-status"`,
		`id="refresh-logs"`,
		`data-log-sort="0"`,
		`data-log-sort="5"`,
		`source.onopen`,
		`body.querySelectorAll('[data-entry-id]')`,
		`Number(item.dataset.entryId)`,
	} {
		if !strings.Contains(serverLogs, marker) {
			t.Fatalf("server logs template missing %s", marker)
		}
	}
	if strings.Contains(serverLogs, "removeChild(body.firstChild)") {
		t.Fatal("server log retention must evict by entry ID, not visual sort order")
	}
}

func TestDashboardClarifiesFleetTelemetryScopes(t *testing.T) {
	dashboardHTML, err := FS.ReadFile("templates/dashboard.html")
	if err != nil {
		t.Fatalf("read dashboard.html: %v", err)
	}
	dashboard := string(dashboardHTML)
	if !strings.Contains(dashboard, "fetch('/api/system-stats')") {
		t.Fatal("dashboard template no longer fetches /api/system-stats")
	}
	// v2.63.0: the wording lives in the English catalog behind translation keys.
	enJSON, err := FS.ReadFile("i18n/en.json")
	if err != nil {
		t.Fatalf("read en.json: %v", err)
	}
	var en map[string]string
	if err := json.Unmarshal(enJSON, &en); err != nil {
		t.Fatal(err)
	}
	for key, marker := range map[string]string{
		"dashboard.routes.certificates":    "Certificate definitions",
		"dashboard.system.description":     "CaddyUI host resources · Caddy telemetry from",
		"dashboard.system.uptime":          "CaddyUI host uptime",
		"dashboard.system.active_requests": "Node active requests",
	} {
		if !strings.Contains(dashboard, `"`+key+`"`) || !strings.Contains(en[key], marker) {
			t.Fatalf("dashboard is missing scope marker %q (key %s)", marker, key)
		}
	}
	if strings.Contains(dashboard, "/api/system-stats?sid=") {
		t.Fatal("dashboard system stats must follow the active-server cookie, not a separate query parameter")
	}
}

func TestProxyHostFormHasLiveCaddyfilePreviewAndConfiguredFilter(t *testing.T) {
	formHTML, err := FS.ReadFile("templates/proxy_host_form.html")
	if err != nil {
		t.Fatalf("read proxy host form: %v", err)
	}
	form := string(formHTML)
	for _, marker := range []string{
		`id="mode-configured"`,
		`id="ph-preview-caddyfile"`,
		`id="ph-preview-json"`,
		`id="ph-preview-tab-caddyfile"`,
		`document.getElementById('ph-preview')`,
		`d.caddyfile`,
		`dataset.configuredCount`,
		`data-config-default="*"`,
		`data-config-default="30"`,
		`data-config-default="5"`,
		`data-config-default="Restricted"`,
		`data-config-default="{}"`,
		`data-config-default="checked"`,
		`t === 'number' && value !== '' && Number(value) === 0`,
		`setProxyFormMode(window.currentProxyFormMode)`,
		`window.applyProxyFormSearch = applyFilter`,
		`configuredDefault === '{}' && (value === '' || value === '{}')`,
		`var requestGeneration = 0`,
		`generation !== requestGeneration`,
		`new MutationObserver`,
		`This configuration cannot be saved:`,
	} {
		if !strings.Contains(form, marker) {
			t.Fatalf("proxy host form missing preview/filter marker %q", marker)
		}
	}
	if strings.Contains(form, `document.getElementById('ph-preview-details')`) {
		t.Fatal("proxy host preview still looks up the stale ph-preview-details ID")
	}
}

// TestVendoredStaticAssetsAreCommitted guards the class of bug behind issue
// #37: htmx and the Inter font were downloaded by the Dockerfile at image
// build time rather than committed, so `go build` from a plain checkout
// produced a binary whose embed.FS silently lacked them. A missing file
// inside an embedded *directory* is not a compile error, so nothing caught
// it — every GitHub release archive shipped a UI that 404'd on those paths.
//
// Any asset a template references must be committed under web/static.
func TestVendoredStaticAssetsAreCommitted(t *testing.T) {
	for _, path := range []string{
		"static/fonts/InterVariable.woff2",
		"static/app.css",
		"static/app.js",
		"static/auth.css",
	} {
		info, err := fs.Stat(FS, path)
		if err != nil {
			t.Errorf("%s must be committed and embedded, not fetched at build time: %v", path, err)
			continue
		}
		if info.Size() == 0 {
			t.Errorf("%s is embedded but empty", path)
		}
	}
}

// TestNoExternalScriptTags keeps third-party JavaScript out of the templates.
// The qrcode CDN path in totp_setup.html started returning 404 (and was
// blocked by CORB besides), which silently broke 2FA enrolment for everyone.
// CaddyUI is self-hosted and must render its own admin UI without reaching
// out to the public internet.
func TestNoExternalScriptTags(t *testing.T) {
	entries, err := fs.ReadDir(FS, "templates")
	if err != nil {
		t.Fatalf("read templates dir: %v", err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		body, err := FS.ReadFile("templates/" + entry.Name())
		if err != nil {
			t.Fatalf("read %s: %v", entry.Name(), err)
		}
		html := string(body)
		for _, host := range []string{"cdn.jsdelivr.net", "unpkg.com", "ajax.googleapis.com"} {
			if strings.Contains(html, host) {
				t.Errorf("%s loads a script from %s — vendor it under web/static instead", entry.Name(), host)
			}
		}
		if strings.Contains(html, "htmx.min.js") {
			t.Errorf("%s still references htmx, which was removed in v2.27.0", entry.Name())
		}
	}
}

// TestTOTPSetupRendersServerSideQR asserts the 2FA page uses the server-rendered
// PNG data URI rather than a client-side QR library. See issue #37.
func TestTOTPSetupRendersServerSideQR(t *testing.T) {
	body, err := FS.ReadFile("templates/totp_setup.html")
	if err != nil {
		t.Fatalf("read totp_setup.html: %v", err)
	}
	html := string(body)
	if !strings.Contains(html, "{{.OTPQRCode}}") {
		t.Error("totp_setup.html must render the server-generated QR data URI")
	}
	if strings.Contains(html, "QRCode.toCanvas") {
		t.Error("totp_setup.html still uses the client-side qrcode library")
	}
}

// TestAdvancedRouteFormOffersCrossDeploy covers issue #38: advanced (raw)
// routes were the only resource type without an "Also deploy to" picker, so
// the only way to mirror one onto another node was a full fleet sync that
// clobbered the destination's other config.
func TestAdvancedRouteFormOffersCrossDeploy(t *testing.T) {
	body, err := FS.ReadFile("templates/raw_route_form.html")
	if err != nil {
		t.Fatalf("read raw_route_form.html: %v", err)
	}
	html := string(body)
	for _, marker := range []string{
		"{{if .OtherServers}}",
		`name="deploy_to"`,
		"Also deploy to",
	} {
		if !strings.Contains(html, marker) {
			t.Errorf("raw route form missing cross-deploy marker %q", marker)
		}
	}
}

// TestRawRoutesTableAndCardListShareABreakpoint guards v2.35.4. /raw-routes
// renders every route twice on purpose — once as a desktop table row and once
// as a mobile card — and relies on the two containers flipping visibility at
// the SAME Tailwind breakpoint so only one is ever on screen. Before v2.35.4
// the table was `hidden md:table` while the card list was `lg:hidden`, so at
// 768–1024 CSS px (tablets, or a zoomed desktop browser) both rendered and each
// route appeared twice. The two copies are the same database row, so deleting
// "one" removed "both". Keep the pair on `lg`, matching /certificates and
// /snapshots.
func TestRawRoutesTableAndCardListShareABreakpoint(t *testing.T) {
	body, err := FS.ReadFile("templates/raw_routes.html")
	if err != nil {
		t.Fatalf("read raw_routes.html: %v", err)
	}
	html := string(body)
	// Both assertions are needed: if either container is moved to a different
	// breakpoint on its own, exactly one of them fails and names the culprit.
	if !strings.Contains(html, `class="hidden lg:table`) {
		t.Errorf("raw_routes.html: desktop table must be `hidden lg:table` so it only shows from the lg breakpoint (the card list hides at lg)")
	}
	if !strings.Contains(html, `class="lg:hidden`) {
		t.Errorf("raw_routes.html: mobile card list must be `lg:hidden` so it hides from the lg breakpoint (the table shows at lg)")
	}
}

// TestMonitoringControlsAndOffStateAreWired covers issue #39. Two halves have
// to stay in sync: the form must offer the mode selector, and every status-dot
// painter must special-case "off". If a painter loses its "off" branch the
// status falls through to the red "down" dot — the precise opposite of what
// switching monitoring off is supposed to convey.
func TestMonitoringControlsAndOffStateAreWired(t *testing.T) {
	form, err := FS.ReadFile("templates/proxy_host_form.html")
	if err != nil {
		t.Fatalf("read proxy_host_form.html: %v", err)
	}
	formHTML := string(form)
	for _, marker := range []string{
		`name="monitor_mode"`,
		`name="monitor_path"`,
		`name="monitor_method"`,
		`name="monitor_expect_status"`,
		`name="monitor_interval_sec"`,
		`name="monitor_timeout_sec"`,
		`id="monitor-custom"`,
		`page.proxy_host_form.caddyui_status_monitoring`,
	} {
		if !strings.Contains(formHTML, marker) {
			t.Errorf("proxy host form missing monitoring control %q", marker)
		}
	}

	for _, name := range []string{"templates/proxy_hosts.html", "templates/dashboard.html"} {
		body, err := FS.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		html := string(body)
		// Both painters live in each file: the Port dot keys off h.status and
		// the App dot off a local `s`, so require both spellings.
		for _, branch := range []string{`h.status === 'off'`, `s === 'off'`} {
			if !strings.Contains(html, branch) {
				t.Errorf("%s missing status-dot branch %q — an off host would paint red", name, branch)
			}
		}
	}
}

// TestMonitorMethodSelectOffersEveryMethod guards v2.36.0 (issue #59): the
// custom-monitoring Method select must offer every method the backend
// whitelist (models.MonitorMethods) accepts — a POST-only route can't be
// probed any other way — must not offer TRACE/CONNECT, and must keep GET as
// the selected choice for blank (legacy/default) rows.
func TestMonitorMethodSelectOffersEveryMethod(t *testing.T) {
	form, err := FS.ReadFile("templates/proxy_host_form.html")
	if err != nil {
		t.Fatalf("read proxy_host_form.html: %v", err)
	}
	html := string(form)
	start := strings.Index(html, `name="monitor_method"`)
	if start < 0 {
		t.Fatal("proxy host form has no monitor_method select")
	}
	end := strings.Index(html[start:], "</select>")
	if end < 0 {
		t.Fatal("monitor_method select is never closed")
	}
	sel := html[start : start+end]
	for _, m := range []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"} {
		if !strings.Contains(sel, `value="`+m+`"`) {
			t.Errorf("monitor_method select is missing %s", m)
		}
	}
	for _, m := range []string{"TRACE", "CONNECT"} {
		if strings.Contains(sel, `value="`+m+`"`) {
			t.Errorf("monitor_method select must not offer %s", m)
		}
	}
	if !strings.Contains(sel, `(eq .Host.MonitorMethod "")`) {
		t.Error("GET option must be selected when MonitorMethod is blank, or legacy rows would render with nothing chosen")
	}
}

// TestAdvancedRouteListenIsSurfaced guards v2.36.1 (issue #64): the Advanced
// route form must offer the "Listen on" field (JSON-only routes have no
// Caddyfile block to take the port from) and both list renderings — table row
// and mobile card — must show which routes are on their own listener, since
// such a route is deliberately absent from the normal :443/:80 servers.
func TestAdvancedRouteListenIsSurfaced(t *testing.T) {
	form, err := FS.ReadFile("templates/raw_route_form.html")
	if err != nil {
		t.Fatalf("read raw_route_form.html: %v", err)
	}
	for _, marker := range []string{`name="listen"`, "{{.Row.ListenDisplay}}"} {
		if !strings.Contains(string(form), marker) {
			t.Errorf("raw route form missing listen control %q", marker)
		}
	}
	list, err := FS.ReadFile("templates/raw_routes.html")
	if err != nil {
		t.Fatalf("read raw_routes.html: %v", err)
	}
	if n := strings.Count(string(list), "listens on {{.ListenDisplay}}"); n != 2 {
		t.Errorf("raw_routes.html shows the listener badge %d time(s), want 2 (table row and mobile card)", n)
	}
}

// TestPerNodeIngestTargetIsSurfaced guards v2.37.0: the server form must offer
// the per-node log ingest target, the Fleet list must show each node's
// effective target and the unreachable-target warning, and the Analytics page
// must explain the scoped node's target when it has no traffic.
func TestPerNodeIngestTargetIsSurfaced(t *testing.T) {
	for file, markers := range map[string][]string{
		"templates/server_form.html": {`name="ingest_target"`, "{{.Target.IngestTarget}}"},
		"templates/servers.html":     {"$.IngestTargets", "$.IngestWarnings"},
		"templates/analytics.html":   {".ScopeIngest"},
	} {
		body, err := FS.ReadFile(file)
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		for _, m := range markers {
			if !strings.Contains(string(body), m) {
				t.Errorf("%s missing %q", file, m)
			}
		}
	}
}

// TestExpectationsAreSurfaced guards v2.38.0: the host form must carry the
// expectations table, the health page must show results and offer a manual
// run, the layout must render the rollback hold banner on every page, and
// Settings must offer the auto-rollback toggle.
func TestExpectationsAreSurfaced(t *testing.T) {
	for file, markers := range map[string][]string{
		"templates/proxy_host_form.html":   {`id="ph-expectations"`, `name="expectations_json"`},
		"templates/proxy_host_health.html": {"/expectations/run", ".ExpectationResults", ".Expectations"},
		"templates/layout.html":            {".SyncHolds", "/sync-reapply", "/sync-hold/clear"},
		"templates/settings.html":          {`name="expectations_auto_rollback"`},
	} {
		body, err := FS.ReadFile(file)
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		for _, m := range markers {
			if !strings.Contains(string(body), m) {
				t.Errorf("%s missing %q", file, m)
			}
		}
	}
}

// blankTemplateNoise replaces Go template comments and <script> bodies with
// spaces, preserving every byte offset so the caller can still compare
// positions against the untouched document.
//
// Both have to go before any structural scan of settings.html: a </form>
// written inside a {{/* ... */}} comment is prose, not a tag, and app-script
// text like getElementById('timezone-select') otherwise reads as a <select.
// Scanning the raw bytes finds both and silently mismeasures the boundary.
func blankTemplateNoise(html string) string {
	blank := func(m string) string { return strings.Repeat(" ", len(m)) }
	html = regexp.MustCompile(`(?s)\{\{/\*.*?\*/\}\}`).ReplaceAllStringFunc(html, blank)
	return regexp.MustCompile(`(?s)<script\b.*?</script>`).ReplaceAllStringFunc(html, blank)
}

// TestSettingsFormEnclosesEverySectionControl guards issue #166.
//
// The Settings page is one big <form method="post" action="/settings">, and
// the hidden settings_section input plus the server-injected CSRF field live
// just inside it. A card rendered AFTER </form> still looks completely normal
// on screen — but its inputs belong to no form (button.form === null), so its
// submit button posts nothing at all and the save silently does nothing.
//
// That is exactly what happened to the Backup card: scheduled backups shipped
// in v2.52.0 (issue #104) and could never be configured from the UI, because
// the card sat below the closing tag. Nothing caught it, because every
// existing settings test asserts that markup is *present*, not where it sits
// relative to the form boundary.
//
// So assert the boundary itself, for every control on the page rather than
// just the backup ones — this is a whole class of bug, not one card.
func TestSettingsFormEnclosesEverySectionControl(t *testing.T) {
	body, err := FS.ReadFile("templates/settings.html")
	if err != nil {
		t.Fatal(err)
	}
	html := blankTemplateNoise(string(body))

	open := strings.Index(html, `<form method="post" action="/settings"`)
	if open < 0 {
		t.Fatal("settings.html has no main <form action=\"/settings\"> — the page cannot save at all")
	}
	close := strings.Index(html[open:], "</form>")
	if close < 0 {
		t.Fatal("the main settings form is never closed")
	}
	close += open

	inside := func(at int) bool { return at > open && at < close }

	// The controls issue #166 was actually about. Named explicitly so a
	// regression names the field rather than just a byte offset.
	for _, control := range []string{
		`name="backup_schedule_enabled"`,
		`name="backup_schedule_dir"`,
		`name="backup_schedule_interval_hours"`,
		`name="backup_schedule_keep"`,
		`formaction="/settings/backup/run"`,
	} {
		at := strings.Index(html, control)
		if at < 0 {
			t.Errorf("settings.html no longer has %s", control)
			continue
		}
		if !inside(at) {
			t.Errorf("%s is outside the settings form (at %d, form is %d..%d) — it would post nothing and the save would silently do nothing (issue #166)", control, at, open, close)
		}
	}

	// The backup card must still submit as the backup section, or the handler
	// would treat it as a legacy whole-form post.
	if at := strings.Index(html, `name="settings_section"`); !inside(at) {
		t.Errorf("the settings_section input must be inside the form (at %d)", at)
	}

	// And the general rule: no form control of any kind may sit after the
	// closing tag. This is what makes the test guard the class of bug — a new
	// card appended below </form> fails here without anyone remembering #166.
	for _, m := range regexp.MustCompile(`<(input|select|textarea|button)\b[^>]*`).FindAllStringIndex(html, -1) {
		if m[0] > close {
			line := strings.Count(html[:m[0]], "\n") + 1
			t.Errorf("settings.html line %d: %q sits after </form> — it belongs to no form and cannot be saved; move it above the closing tag", line, strings.TrimSpace(html[m[0]:m[1]]))
		}
	}

	// Both late cards specifically, since they are the two that used to be
	// stranded and are the natural place for a future one to be appended.
	for _, id := range []string{`id="settings-notifier"`, `id="settings-backup"`} {
		if at := strings.Index(html, id); at < 0 || !inside(at) {
			t.Errorf("%s must render inside the settings form (at %d, form is %d..%d)", id, at, open, close)
		}
	}

	// The per-provider "Clear credentials" forms must stay OUTSIDE: HTML
	// forbids nested forms, and browsers drop the inner one, which would take
	// the clear buttons down with it.
	if at := strings.Index(html, `id="clear-dns-{{.ID}}"`); at < 0 || inside(at) {
		t.Errorf("the clear-dns helper forms must stay outside the main form — nested forms are invalid HTML (at %d, form is %d..%d)", at, open, close)
	}
}

// TestSettingsPagesAreGuarded guards v2.44.0: every card sits inside a page
// guard, the form carries the page it posts for, the integrations-only
// hidden input lives inside its page, and the nav links to every page.
func TestSettingsPagesAreGuarded(t *testing.T) {
	body, err := FS.ReadFile("templates/settings.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(body)
	for _, m := range []string{`name="settings_section"`, "data-settings-nav", `href="/settings/{{.Slug}}"`, ".SettingsAnchorsJSON", `{{if eq .SettingsSection "general"}}`, `{{if eq .SettingsSection "backup"}}`} {
		if !strings.Contains(html, m) {
			t.Errorf("settings.html missing %q", m)
		}
	}
	if strings.Count(html, "{{if eq .SettingsSection") < 10 {
		t.Errorf("expected every card to be page-guarded, found %d guards", strings.Count(html, "{{if eq .SettingsSection"))
	}
	present := strings.Index(html, `name="fleet_integrations_present"`)
	guard := strings.Index(html, `{{if eq .SettingsSection "integrations"}}`)
	if present < 0 || guard < 0 || present < guard {
		t.Errorf("fleet_integrations_present must sit inside the integrations page guard (input at %d, guard at %d)", present, guard)
	}
	if strings.Contains(html, `href="#settings-`) {
		t.Errorf("in-page jump links should be gone")
	}
}

// TestCertificateReadRootsAreSurfaced guards v2.53.0 (review finding #8): the
// directories CaddyUI may open certificate files from are configurable from
// the Security page, and the page shows which ones are in effect, so the
// confinement is never a DB-only setting an operator cannot discover.
func TestCertificateReadRootsAreSurfaced(t *testing.T) {
	body, err := FS.ReadFile("templates/settings.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(body)
	for _, m := range []string{`name="certificate_read_roots"`, ".CertificateReadRoots", ".CertificateReadRootsEffective"} {
		if !strings.Contains(html, m) {
			t.Errorf("settings.html missing %q", m)
		}
	}
	field := strings.Index(html, `name="certificate_read_roots"`)
	guard := strings.Index(html, `{{if eq .SettingsSection "security"}}`)
	if field < 0 || guard < 0 || field < guard {
		t.Errorf("certificate_read_roots must sit inside the security page guard (field at %d, guard at %d)", field, guard)
	}
}

// TestAnalyticsRetentionIsSurfaced guards v2.43.0: the retention field and
// the storage view with Prune now / Reclaim space live on the Analytics card.
func TestAnalyticsRetentionIsSurfaced(t *testing.T) {
	body, err := FS.ReadFile("templates/settings.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{`name="analytics_retention_days"`, "data-analytics-storage", `formaction="/settings/analytics/prune"`, `formaction="/settings/analytics/vacuum"`, ".FreePageBytes"} {
		if !strings.Contains(string(body), m) {
			t.Errorf("settings.html missing %q", m)
		}
	}
}

// TestFailedSyncBannerIsSurfaced guards v2.42.1 (issue #74): a sync Caddy
// rejected is shown on every page with retry and dismiss actions.
func TestFailedSyncBannerIsSurfaced(t *testing.T) {
	body, err := FS.ReadFile("templates/layout.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{".SyncErrors", "data-sync-error", "/sync-error/clear", "/sync-reapply"} {
		if !strings.Contains(string(body), m) {
			t.Errorf("layout.html missing %q", m)
		}
	}
}

// TestCertificateExportIsSurfaced guards v2.42.0: the managed section of
// the certificate form carries the export settings and status, and the fleet
// server form carries the data-directory field the export depends on.
func TestCertificateExportIsSurfaced(t *testing.T) {
	for file, markers := range map[string][]string{
		"templates/certificate_form.html": {"data-certificate-export", `name="export_dir"`, `name="export_cert_file"`, `name="export_key_file"`, `formaction="/certificates/{{.Cert.ID}}/export"`, ".ExportStatus"},
		"templates/server_form.html":      {"data-data-dir-field", `name="data_dir"`},
		"templates/docs.html":             {"Export a managed certificate to a directory"},
	} {
		body, err := FS.ReadFile(file)
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		text := englishTemplateText(t, body)
		for _, m := range markers {
			if !strings.Contains(text, m) {
				t.Errorf("%s missing %q", file, m)
			}
		}
	}
}

// TestCertificateDeployPickerCoversEverySource guards v2.41.0: the "Also
// configure on" picker is outside the managed-only section and explains what
// travels for each source.
func TestCertificateDeployPickerCoversEverySource(t *testing.T) {
	body, err := FS.ReadFile("templates/certificate_form.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(body)
	picker := strings.Index(html, "data-certificate-deploy-picker")
	managed := strings.Index(html, `id="src-managed"`)
	if picker < 0 || managed < 0 || picker < managed && strings.Index(html[picker:], `id="src-managed"`) >= 0 {
		t.Fatalf("picker must come after the managed section (picker=%d managed=%d)", picker, managed)
	}
	for _, m := range []string{`name="deploy_to"`, "<strong>PEM:</strong>", `<strong>{{t $ "page.certificate_form.file_path"}}</strong>`, `page.certificate_form.if_caddyui_can_read_the_files_they_are_copied_to`} {
		if !strings.Contains(html, m) {
			t.Errorf("certificate_form.html missing %q", m)
		}
	}
}

// TestAdvancedConfigReverseProxyHintIsSurfaced guards v2.40.0: the form
// tells users that a reverse_proxy block (no upstream) is merged into the
// host's own handler, and no longer lists reverse_proxy as rejected.
func TestAdvancedConfigReverseProxyHintIsSurfaced(t *testing.T) {
	body, err := FS.ReadFile("templates/proxy_host_form.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"data-advanced-reverse-proxy-hint", "flush_interval -1", `page.proxy_host_form.an_upstream_address_its_sub_directives`,
		"data-advanced-transport-replace-hint", `page.proxy_host_form.for_one_replaces_this_hosts_own_transport_whole`} { // T-1082 round 2
		if !strings.Contains(string(body), m) {
			t.Errorf("proxy_host_form.html missing %q", m)
		}
	}
	if strings.Contains(string(body), `Terminal handlers are rejected: <code class="font-mono bg-ink-100 px-1 rounded">reverse_proxy</code>`) {
		t.Error("reverse_proxy must no longer be listed as a rejected directive")
	}
}

// TestLiveCertificateProbeIsSurfaced guards v2.39.0: file-path certificates
// CaddyUI cannot read get their expiry from a live TLS probe of the node, and
// every page that shows a custom certificate says where the data came from.
func TestLiveCertificateProbeIsSurfaced(t *testing.T) {
	for file, markers := range map[string][]string{
		"templates/certificates.html":        {`action="/certificates/probe"`, `.ExpirySource "probe"`, `.ServedDiffers`, `.Probe.Status "mismatch"`},
		"templates/certificate_inspect.html": {`.FromProbe`, `data-live-check`, `/probe"`, `.ServedMatches`, `:ro`},
		"templates/certificate_form.html":    {"live TLS probe", "read-only"},
		"templates/docs.html":                {"File-path certificates", ":ro"},
	} {
		body, err := FS.ReadFile(file)
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		text := englishTemplateText(t, body)
		for _, m := range markers {
			if !strings.Contains(text, m) {
				t.Errorf("%s missing %q", file, m)
			}
		}
	}
}

// TestCSRFClientPlumbing guards the two client-side halves of CSRF protection.
// The hidden form input is stamped into rendered HTML server-side (see
// csrfInjectForms), but scripted callers depend on these two pieces: the meta
// tag carrying the token, and the fetch wrapper that turns it into a header.
// Lose either and every fetch()-based mutation starts returning 403.
func TestCSRFClientPlumbing(t *testing.T) {
	layout, err := FS.ReadFile("templates/layout.html")
	if err != nil {
		t.Fatalf("read layout.html: %v", err)
	}
	if !strings.Contains(string(layout), `name="csrf-token"`) {
		t.Error("layout.html must emit the csrf-token meta tag for app.js to read")
	}

	appJS, err := FS.ReadFile("static/app.js")
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	js := string(appJS)
	for _, marker := range []string{
		`meta[name="csrf-token"]`,
		"X-CSRF-Token",
		"window.fetch =",
	} {
		if !strings.Contains(js, marker) {
			t.Errorf("app.js missing CSRF fetch-wrapper marker %q", marker)
		}
	}
	// The wrapper must not attach the token to cross-origin requests, or it
	// leaks the token to whatever third-party host a future call talks to.
	if !strings.Contains(js, "sameOrigin") {
		t.Error("app.js fetch wrapper must gate the token on a same-origin check")
	}
}

// TestCaptchaSecretsNeverRenderIntoTheDOM covers the settings-page leak where
// turnstile_secret_key / recaptcha_secret_key were emitted as input values.
// type="password" masks them visually, but the plaintext is readable via
// DevTools or document.querySelector(...).value. Matches the pattern already
// used for the SMTP password and the AI provider API keys.
func TestCaptchaSecretsNeverRenderIntoTheDOM(t *testing.T) {
	body, err := FS.ReadFile("templates/settings.html")
	if err != nil {
		t.Fatalf("read settings.html: %v", err)
	}
	html := string(body)
	for _, leak := range []string{
		`value="{{.TurnstileSecretKey}}"`,
		`value="{{.RecaptchaSecretKey}}"`,
	} {
		if strings.Contains(html, leak) {
			t.Errorf("settings.html leaks a captcha secret into the DOM: %s", leak)
		}
	}
	for _, marker := range []string{
		`name="turnstile_secret_key"`,
		`name="recaptcha_secret_key"`,
		"{{if .TurnstileSecretKeySet}}",
		"{{if .RecaptchaSecretKeySet}}",
	} {
		if !strings.Contains(html, marker) {
			t.Errorf("settings.html missing captcha secret marker %s", marker)
		}
	}
}

// TestUpdateNoticeLivesOnlyOnTheDashboard pins where the "a new version is
// available" message appears. v2.34.0 removed the sidebar pill because the
// Operations dashboard already announces the same update in context and links
// to the release — two places to notice it meant two places to dismiss it.
//
// The dashboard banner is the one that stays; the sidebar keeps the running
// version but nothing else.
func TestUpdateNoticeLivesOnlyOnTheDashboard(t *testing.T) {
	layout, err := FS.ReadFile("templates/layout.html")
	if err != nil {
		t.Fatalf("read layout.html: %v", err)
	}
	if strings.Contains(string(layout), `id="update-badge"`) {
		t.Error("the sidebar update pill is back in layout.html — the dashboard banner is the single place for this")
	}
	if !strings.Contains(string(layout), "{{.AppVersion}}") {
		t.Error("layout.html should still show the running version in the sidebar")
	}

	appJS, err := FS.ReadFile("static/app.js")
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	if strings.Contains(string(appJS), "update-badge") {
		t.Error("app.js still populates the removed sidebar pill")
	}

	dash, err := FS.ReadFile("templates/dashboard.html")
	if err != nil {
		t.Fatalf("read dashboard.html: %v", err)
	}
	for _, marker := range []string{`id="update-notice"`, "/api/version-check", "has_update"} {
		if !strings.Contains(string(dash), marker) {
			t.Errorf("dashboard.html lost its update banner marker %q — removing the pill must not take the banner with it", marker)
		}
	}
}

// Tailwind's sr-only inputs are absolutely positioned. Without a containing
// block inside the desktop scroll area, controls far down a form can give
// the document a second scrollbar.
func TestDesktopScrollContainsHiddenControls(t *testing.T) {
	layout, err := FS.ReadFile("templates/layout.html")
	if err != nil {
		t.Fatal(err)
	}
	scroll := regexp.MustCompile(`<div id="app-scroll" class="([^"]+)"`).FindSubmatch(layout)
	if scroll == nil {
		t.Fatal("missing app scroll container")
	}
	classes := strings.Fields(string(scroll[1]))
	for _, class := range []string{"lg:relative", "lg:overflow-y-auto"} {
		if !slices.Contains(classes, class) {
			t.Errorf("#app-scroll needs %s to contain desktop form scrolling", class)
		}
	}
}

// TestBulkBarDoesNotOverlapListContent guards the fix for the floating
// "N selected" bulk-action bar covering the last row of a long list.
// #bulk-bar is `position: fixed` and never reserved space for itself, so on
// a short viewport (or just a list long enough to scroll) the last row's
// Edit/Delete buttons sat directly under it once rows were selected — an
// unreadable overlap once you scrolled to the bottom.
//
// The fix has two halves that must both stay in place: layout.html's scroll
// container needs the id the JS targets, and app.js needs the observer that
// reserves space for the bar's actual (possibly wrapped) height. Losing
// either silently brings the overlap back with no compile-time signal.
func TestBulkBarDoesNotOverlapListContent(t *testing.T) {
	layout, err := FS.ReadFile("templates/layout.html")
	if err != nil {
		t.Fatalf("read layout.html: %v", err)
	}
	if !strings.Contains(string(layout), `id="app-scroll"`) {
		t.Error(`layout.html must give its scroll container id="app-scroll" — app.js's bulk-bar spacer targets it by that id`)
	}

	appJS, err := FS.ReadFile("static/app.js")
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	js := string(appJS)
	for _, marker := range []string{
		`getElementById('bulk-bar')`,
		`getElementById('app-scroll')`,
		"paddingBottom",
		"MutationObserver",
	} {
		if !strings.Contains(js, marker) {
			t.Errorf("app.js missing bulk-bar spacer marker %q", marker)
		}
	}

	// Every page with a bulk-action bar must render inside the shared layout
	// that defines #app-scroll — a page with its own layout would silently
	// fall outside the fix.
	entries, err := fs.ReadDir(FS, "templates")
	if err != nil {
		t.Fatalf("read templates dir: %v", err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		body, err := FS.ReadFile("templates/" + entry.Name())
		if err != nil {
			t.Fatalf("read %s: %v", entry.Name(), err)
		}
		html := string(body)
		if strings.Contains(html, `id="bulk-bar"`) && !strings.Contains(html, `{{define "content"}}`) {
			t.Errorf("%s has a bulk-bar but does not render inside the shared layout's content block — it will not get the overlap fix", entry.Name())
		}
	}
}

// TestPublicHealthDotHonorsMonitoringOff guards the fix for issue #39's
// follow-up: a third CaddyUI-run probe (the persisted "Public" health check
// behind /proxy-hosts/{id}/health) was never wired to MonitorMode, so a host
// set to "Off" kept showing a stale or misleading status there indefinitely.
// Both the list page and the detail page must check MonitorMode before
// trusting any persisted HealthMap/Checks data — see the matching Go-side
// tests in internal/server/public_health_monitor_test.go for the poller
// itself.
func TestPublicHealthDotHonorsMonitoringOff(t *testing.T) {
	listHTML, err := FS.ReadFile("templates/proxy_hosts.html")
	if err != nil {
		t.Fatalf("read proxy_hosts.html: %v", err)
	}
	list := englishTemplateText(t, listHTML)
	if n := strings.Count(list, `{{if eq .MonitorMode "off"}}`); n != 2 {
		t.Errorf("proxy_hosts.html has %d MonitorMode-off guards on the Public dot, want 2 (card view + table view)", n)
	}
	// v2.35.1: a standalone "view health" button next to the dot, since the
	// dot itself stops being clickable once monitoring is off or there's no
	// data yet — the exact dead end a user hit when asking where the button
	// to reach this page was.
	if n := strings.Count(list, `title="View public health history"`); n != 2 {
		t.Errorf("proxy_hosts.html has %d always-present health-history buttons, want 2 (card view + table view) — the dot alone is not enough once it stops being a link", n)
	}

	detailHTML, err := FS.ReadFile("templates/proxy_host_health.html")
	if err != nil {
		t.Fatalf("read proxy_host_health.html: %v", err)
	}
	detail := string(detailHTML)
	for _, marker := range []string{
		`{{if eq .Host.MonitorMode "off"}}`,
		"Monitoring off",
		"CadenceLabel",
	} {
		if !strings.Contains(detail, marker) {
			t.Errorf("proxy_host_health.html missing marker %q", marker)
		}
	}

	formHTML, err := FS.ReadFile("templates/proxy_host_form.html")
	if err != nil {
		t.Fatalf("read proxy_host_form.html: %v", err)
	}
	// The monitoring section's copy must name all three probes it drives, not
	// just the App and Port dots — that omission is what left the reporter
	// unable to find where the Public check was managed.
	if !strings.Contains(string(formHTML), "Public") {
		t.Error("proxy_host_form.html's monitoring section no longer mentions the Public dot/check")
	}
}

// TestLiveTrafficEmptyStatesAreDistinct guards T-1024: with rows loaded but a
// host / status / LAN filter hiding all of them, Live traffic says "No rows
// match the filters" rather than "No traffic yet". The "no traffic" state goes
// by every loaded row; the counter and the no-match line go by visible rows.
func TestLiveTrafficEmptyStatesAreDistinct(t *testing.T) {
	raw, err := FS.ReadFile("templates/live_traffic.html")
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	for _, m := range []string{
		`id="empty-state"`,
		`id="no-match-state"`,
		`{{t $ "page.live_traffic.no_rows_match_the_filters"}}`,
		`emptyState.style.display = total > 0 ? 'none' : ''`,
		`noMatchState.style.display = total > 0 && visible === 0 ? '' : 'none'`,
		`.replace('{count}', String(visible))`,
	} {
		if !strings.Contains(body, m) {
			t.Errorf("live_traffic.html missing %q", m)
		}
	}
	if strings.Contains(body, `emptyState.style.display = visible`) {
		t.Error(`live_traffic.html bases "No traffic yet" on the visible rows`)
	}
	if !strings.Contains(englishTemplateText(t, raw), "No rows match the filters") {
		t.Error("live_traffic.html no-match line does not render its English text")
	}
}

// #286: the Live Traffic badge has exactly one text slot, never writes into
// the dot via childNodes, and has a distinct Paused state.
func TestLiveTrafficSingleStatusBadgeWithPausedState(t *testing.T) {
	b, err := FS.ReadFile("templates/live_traffic.html")
	if err != nil {
		t.Fatalf("read live_traffic.html: %v", err)
	}
	s := string(b)
	if n := strings.Count(s, `id="status-text"`); n != 1 {
		t.Fatalf("want exactly one #status-text, got %d", n)
	}
	if strings.Contains(s, "childNodes") {
		t.Fatal("status badge must not be updated via childNodes (renders a duplicate label, #286)")
	}
	for _, want := range []string{"setStatus('paused')", `"js.traffic.paused"`, "bg-amber-"} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q: paused state not rendered", want)
		}
	}
}
