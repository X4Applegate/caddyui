// SPDX-License-Identifier: Apache-2.0

package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

const (
	settingAccessLogEnabled    = "fleet_access_log_enabled"
	settingAccessLogPath       = "fleet_access_log_path"
	settingAccessLogFormat     = "fleet_access_log_format"
	settingAccessLogScope      = "fleet_access_log_scope"
	settingAccessLogRollSize   = "fleet_access_log_roll_size_mb"
	settingAccessLogRollKeep   = "fleet_access_log_roll_keep"
	settingAccessLogRollDays   = "fleet_access_log_roll_keep_days"
	settingAccessLogServerIDs  = "fleet_access_log_server_ids"
	settingClientIPHeaders     = "client_ip_headers"
	settingCrowdSecEnabled     = "crowdsec_enabled"
	settingCrowdSecAPIURL      = "crowdsec_api_url"
	settingCrowdSecAPIKey      = "crowdsec_api_key"
	settingCrowdSecStreaming   = "crowdsec_streaming"
	settingCrowdSecTicker      = "crowdsec_ticker_interval"
	settingCrowdSecHardFails   = "crowdsec_hard_fails"
	settingCrowdSecServerIDs   = "crowdsec_server_ids"
	settingCrowdSecExcludeHost = "crowdsec_excluded_hosts"
	settingCrowdSecExcludePath = "crowdsec_excluded_paths"
	settingMetricsEnabled      = "prometheus_metrics_enabled"
	settingMetricsPerHost      = "prometheus_metrics_per_host"
	settingMetricsCatchAll     = "prometheus_metrics_observe_catchall_hosts"
	settingMetricsServerIDs    = "prometheus_metrics_server_ids"

	fleetAccessLoggerName = "caddyui_file_access"
)

// Issue #183: the CrowdSec AppSec component. An empty URL is AppSec off.
const (
	settingCrowdSecAppSecURL      = "crowdsec_appsec_url"
	settingCrowdSecAppSecMaxBody  = "crowdsec_appsec_max_body_kb"
	settingCrowdSecAppSecTimeout  = "crowdsec_appsec_timeout"
	settingCrowdSecAppSecFailOpen = "crowdsec_appsec_fail_open"
)

type fleetAccessLogConfig struct {
	Enabled      bool
	Path         string
	Format       string
	Scope        string
	RollSizeMB   int
	RollKeep     int
	RollKeepDays int
	ServerIDs    map[int64]bool
}

// prometheusMetricsConfig owns only the HTTP app's metrics enablement,
// per_host, and observe_catchall_hosts fields on explicitly selected Caddy
// servers. Unselected servers are deliberately untouched so a global metrics
// block loaded from a Caddyfile or maintained through the admin API survives
// every CaddyUI sync.
type prometheusMetricsConfig struct {
	Enabled             bool
	PerHost             bool
	ObserveCatchAllHost bool
	ServerIDs           map[int64]bool
}

func loadPrometheusMetricsConfig(db *sql.DB) prometheusMetricsConfig {
	return prometheusMetricsConfig{
		Enabled:             mustGetSetting(db, settingMetricsEnabled) == "1",
		PerHost:             mustGetSetting(db, settingMetricsPerHost) == "1",
		ObserveCatchAllHost: mustGetSetting(db, settingMetricsCatchAll) == "1",
		ServerIDs:           parseServerIDs(mustGetSetting(db, settingMetricsServerIDs)),
	}
}

func (c prometheusMetricsConfig) manages(serverID int64) bool {
	return c.ServerIDs[serverID]
}

func prometheusMetricsConfigFromForm(r *http.Request) (prometheusMetricsConfig, error) {
	cfg := prometheusMetricsConfig{
		Enabled:             formHasValue(r, "prometheus_metrics_enabled", "1"),
		PerHost:             formHasValue(r, "prometheus_metrics_per_host", "1"),
		ObserveCatchAllHost: formHasValue(r, "prometheus_metrics_observe_catchall_hosts", "1"),
		ServerIDs:           parseServerIDs(strings.Join(r.PostForm["prometheus_metrics_server_ids"], ",")),
	}
	return cfg, validatePrometheusMetricsConfig(cfg)
}

func validatePrometheusMetricsConfig(cfg prometheusMetricsConfig) error {
	if cfg.ObserveCatchAllHost && !cfg.PerHost {
		return fmt.Errorf("observe catch-all hosts requires per-host metrics")
	}
	if cfg.Enabled && len(cfg.ServerIDs) == 0 {
		return fmt.Errorf("select at least one Caddy server for Prometheus metrics")
	}
	return nil
}

func loadFleetAccessLogConfig(db *sql.DB) fleetAccessLogConfig {
	cfg := fleetAccessLogConfig{
		Enabled:      mustGetSetting(db, settingAccessLogEnabled) == "1",
		Path:         strings.TrimSpace(mustGetSetting(db, settingAccessLogPath)),
		Format:       strings.ToLower(strings.TrimSpace(mustGetSetting(db, settingAccessLogFormat))),
		Scope:        strings.ToLower(strings.TrimSpace(mustGetSetting(db, settingAccessLogScope))),
		RollSizeMB:   positiveIntSetting(db, settingAccessLogRollSize, 100),
		RollKeep:     nonNegativeIntSetting(db, settingAccessLogRollKeep, 10),
		RollKeepDays: nonNegativeIntSetting(db, settingAccessLogRollDays, 90),
		ServerIDs:    parseServerIDs(mustGetSetting(db, settingAccessLogServerIDs)),
	}
	if cfg.Path == "" {
		cfg.Path = "/var/log/caddy/access.log"
	}
	if cfg.Format != "console" {
		cfg.Format = "json"
	}
	if cfg.Scope != "http" && cfg.Scope != "https" {
		cfg.Scope = "all"
	}
	return cfg
}

func (c fleetAccessLogConfig) enabledFor(serverID int64) bool {
	return c.Enabled && c.ServerIDs[serverID]
}

func (c fleetAccessLogConfig) logger() map[string]any {
	return map[string]any{
		"writer": map[string]any{
			"output":         "file",
			"filename":       c.Path,
			"roll_size_mb":   c.RollSizeMB,
			"roll_keep":      c.RollKeep,
			"roll_keep_days": c.RollKeepDays,
		},
		"encoder": map[string]any{"format": c.Format},
		"include": []any{"http.log.access"},
	}
}

type crowdSecConfig struct {
	Enabled       bool
	APIURL        string
	APIKey        string
	Streaming     bool
	Ticker        string
	HardFails     bool
	ServerIDs     map[int64]bool
	ExcludedHosts map[string]bool
	ExcludedPaths []string
	// Issue #183: the AppSec component of the same CrowdSec installation
	// (caddy-crowdsec-bouncer's appsec_* app options; the bouncer API key
	// authenticates there too). Only routes that opt in are inspected
	// (crowdsec_routes.go). AppSecURL "" means AppSec is off.
	AppSecURL string
	// AppSecMaxBodyKB is how much of a request body is sent to AppSec, in
	// KiB (1 to maxAppSecMaxBodyKB); the rest still reaches the upstream,
	// uninspected. The bouncer reads that much of every inspected request
	// into memory (io.ReadAll) before any handler of the route runs, the
	// host's own request body limit included, and any account may turn
	// AppSec on for its routes, so it is always bounded: the bouncer's own
	// default, no limit, is never used (round 2 review).
	AppSecMaxBodyKB int
	// AppSecTimeout is a Go duration; "" is the bouncer's default (2s).
	AppSecTimeout string
	// AppSecFailOpen lets requests through when AppSec cannot be reached or
	// answers with an error. Off is the bouncer's default: such a request
	// fails.
	AppSecFailOpen bool
}

// defaultAppSecMaxBodyKB is the AppSec body limit of a new install: 10 MiB,
// the default of CrowdSec's Traefik bouncer, so a large upload is not
// buffered whole in Caddy's memory to be inspected.
const defaultAppSecMaxBodyKB = 10240

// maxAppSecMaxBodyKB is the largest AppSec body limit accepted: 100 MiB.
const maxAppSecMaxBodyKB = 102400

// clampAppSecMaxBodyKB keeps a stored body limit within 1..100 MiB: a value
// from an earlier save (0 once meant the whole body) or written by hand
// never reaches Caddy as no limit, or as more than the maximum.
func clampAppSecMaxBodyKB(kb int) int {
	switch {
	case kb <= 0:
		return defaultAppSecMaxBodyKB
	case kb > maxAppSecMaxBodyKB:
		return maxAppSecMaxBodyKB
	}
	return kb
}

func loadCrowdSecConfig(db *sql.DB) crowdSecConfig {
	cfg := crowdSecConfig{
		Enabled:       mustGetSetting(db, settingCrowdSecEnabled) == "1",
		APIURL:        strings.TrimSpace(mustGetSetting(db, settingCrowdSecAPIURL)),
		APIKey:        strings.TrimSpace(mustGetSetting(db, settingCrowdSecAPIKey)),
		Streaming:     mustGetSetting(db, settingCrowdSecStreaming) != "0",
		Ticker:        strings.TrimSpace(mustGetSetting(db, settingCrowdSecTicker)),
		HardFails:     mustGetSetting(db, settingCrowdSecHardFails) == "1",
		ServerIDs:     parseServerIDs(mustGetSetting(db, settingCrowdSecServerIDs)),
		ExcludedHosts: parseHostSet(mustGetSetting(db, settingCrowdSecExcludeHost)),
		ExcludedPaths: parsePathList(mustGetSetting(db, settingCrowdSecExcludePath)),
	}
	// Issue #183
	cfg.AppSecURL = strings.TrimSpace(mustGetSetting(db, settingCrowdSecAppSecURL))
	cfg.AppSecMaxBodyKB = clampAppSecMaxBodyKB(nonNegativeIntSetting(db, settingCrowdSecAppSecMaxBody, defaultAppSecMaxBodyKB))
	cfg.AppSecTimeout = strings.TrimSpace(mustGetSetting(db, settingCrowdSecAppSecTimeout))
	cfg.AppSecFailOpen = mustGetSetting(db, settingCrowdSecAppSecFailOpen) == "1"
	if cfg.APIURL == "" {
		cfg.APIURL = "http://crowdsec:8080/"
	}
	if cfg.Ticker == "" {
		cfg.Ticker = "15s"
	}
	return cfg
}

func fleetAccessLogConfigFromForm(r *http.Request) (fleetAccessLogConfig, error) {
	rollSize, err := strconv.Atoi(strings.TrimSpace(r.FormValue("fleet_access_log_roll_size_mb")))
	if err != nil {
		return fleetAccessLogConfig{}, fmt.Errorf("access log maximum file size must be a number")
	}
	rollKeep, err := strconv.Atoi(strings.TrimSpace(r.FormValue("fleet_access_log_roll_keep")))
	if err != nil {
		return fleetAccessLogConfig{}, fmt.Errorf("access log retained-file count must be a number")
	}
	rollDays, err := strconv.Atoi(strings.TrimSpace(r.FormValue("fleet_access_log_roll_keep_days")))
	if err != nil {
		return fleetAccessLogConfig{}, fmt.Errorf("access log retention period must be a number")
	}
	cfg := fleetAccessLogConfig{
		Enabled:      formHasValue(r, "fleet_access_log_enabled", "1"),
		Path:         strings.TrimSpace(r.FormValue("fleet_access_log_path")),
		Format:       strings.ToLower(strings.TrimSpace(r.FormValue("fleet_access_log_format"))),
		Scope:        strings.ToLower(strings.TrimSpace(r.FormValue("fleet_access_log_scope"))),
		RollSizeMB:   rollSize,
		RollKeep:     rollKeep,
		RollKeepDays: rollDays,
		ServerIDs:    parseServerIDs(strings.Join(r.PostForm["fleet_access_log_server_ids"], ",")),
	}
	if cfg.Format != "console" {
		cfg.Format = "json"
	}
	if cfg.Scope != "http" && cfg.Scope != "https" {
		cfg.Scope = "all"
	}
	return cfg, validateFleetAccessLogConfig(cfg)
}

func crowdSecConfigFromForm(r *http.Request, db *sql.DB) (crowdSecConfig, error) {
	key := strings.TrimSpace(r.FormValue("crowdsec_api_key"))
	if key == "" {
		key = strings.TrimSpace(mustGetSetting(db, settingCrowdSecAPIKey))
	}
	cfg := crowdSecConfig{
		Enabled:       formHasValue(r, "crowdsec_enabled", "1"),
		APIURL:        strings.TrimSpace(r.FormValue("crowdsec_api_url")),
		APIKey:        key,
		Streaming:     formHasValue(r, "crowdsec_streaming", "1"),
		Ticker:        strings.TrimSpace(r.FormValue("crowdsec_ticker_interval")),
		HardFails:     formHasValue(r, "crowdsec_hard_fails", "1"),
		ServerIDs:     parseServerIDs(strings.Join(r.PostForm["crowdsec_server_ids"], ",")),
		ExcludedHosts: parseHostSet(r.FormValue("crowdsec_excluded_hosts")),
		ExcludedPaths: parsePathList(r.FormValue("crowdsec_excluded_paths")),
	}
	// Issue #183
	cfg.AppSecURL = strings.TrimSpace(r.FormValue("crowdsec_appsec_url"))
	cfg.AppSecTimeout = strings.TrimSpace(r.FormValue("crowdsec_appsec_timeout"))
	cfg.AppSecFailOpen = formHasValue(r, "crowdsec_appsec_fail_open", "1")
	cfg.AppSecMaxBodyKB = defaultAppSecMaxBodyKB
	if raw := strings.TrimSpace(r.FormValue("crowdsec_appsec_max_body_kb")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > maxAppSecMaxBodyKB {
			return cfg, fmt.Errorf("AppSec request body limit must be a number of KiB from 1 to %d (100 MiB)", maxAppSecMaxBodyKB)
		}
		cfg.AppSecMaxBodyKB = n
	}
	return cfg, validateCrowdSecConfig(cfg)
}

func formHasValue(r *http.Request, key, wanted string) bool {
	for _, value := range r.PostForm[key] {
		if value == wanted {
			return true
		}
	}
	return false
}

func fleetIntegrationSettings(access fleetAccessLogConfig, crowd crowdSecConfig, metrics prometheusMetricsConfig, clientIPHeaders string) map[string]string {
	boolString := func(v bool) string {
		if v {
			return "1"
		}
		return "0"
	}
	pathList := strings.Join(crowd.ExcludedPaths, "\n")
	hosts := make([]string, 0, len(crowd.ExcludedHosts))
	for host := range crowd.ExcludedHosts {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	out := map[string]string{
		settingAccessLogEnabled:    boolString(access.Enabled),
		settingAccessLogPath:       access.Path,
		settingAccessLogFormat:     access.Format,
		settingAccessLogScope:      access.Scope,
		settingAccessLogRollSize:   strconv.Itoa(access.RollSizeMB),
		settingAccessLogRollKeep:   strconv.Itoa(access.RollKeep),
		settingAccessLogRollDays:   strconv.Itoa(access.RollKeepDays),
		settingAccessLogServerIDs:  serverIDsCSV(mapKeys(access.ServerIDs)),
		settingClientIPHeaders:     strings.TrimSpace(clientIPHeaders),
		settingCrowdSecEnabled:     boolString(crowd.Enabled),
		settingCrowdSecAPIURL:      crowd.APIURL,
		settingCrowdSecStreaming:   boolString(crowd.Streaming),
		settingCrowdSecTicker:      crowd.Ticker,
		settingCrowdSecHardFails:   boolString(crowd.HardFails),
		settingCrowdSecServerIDs:   serverIDsCSV(mapKeys(crowd.ServerIDs)),
		settingCrowdSecExcludeHost: strings.Join(hosts, "\n"),
		settingCrowdSecExcludePath: pathList,
		settingMetricsEnabled:      boolString(metrics.Enabled),
		settingMetricsPerHost:      boolString(metrics.PerHost),
		settingMetricsCatchAll:     boolString(metrics.ObserveCatchAllHost),
		settingMetricsServerIDs:    serverIDsCSV(mapKeys(metrics.ServerIDs)),
	}
	// Issue #183
	out[settingCrowdSecAppSecURL] = crowd.AppSecURL
	out[settingCrowdSecAppSecMaxBody] = strconv.Itoa(crowd.AppSecMaxBodyKB)
	out[settingCrowdSecAppSecTimeout] = crowd.AppSecTimeout
	out[settingCrowdSecAppSecFailOpen] = boolString(crowd.AppSecFailOpen)
	return out
}

func prometheusMetricsConfigFingerprint(cfg prometheusMetricsConfig) string {
	return strings.Join([]string{
		strconv.FormatBool(cfg.Enabled),
		strconv.FormatBool(cfg.PerHost),
		strconv.FormatBool(cfg.ObserveCatchAllHost),
		serverIDsCSV(mapKeys(cfg.ServerIDs)),
	}, "\x00")
}

func mapKeys(values map[int64]bool) []string {
	out := make([]string, 0, len(values))
	for id, enabled := range values {
		if enabled {
			out = append(out, strconv.FormatInt(id, 10))
		}
	}
	return out
}

func crowdSecConfigFingerprint(cfg crowdSecConfig) string {
	servers := serverIDsCSV(mapKeys(cfg.ServerIDs))
	hosts := make([]string, 0, len(cfg.ExcludedHosts))
	for host := range cfg.ExcludedHosts {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	return strings.Join([]string{
		strconv.FormatBool(cfg.Enabled), cfg.APIURL, cfg.APIKey,
		strconv.FormatBool(cfg.Streaming), cfg.Ticker,
		strconv.FormatBool(cfg.HardFails), servers,
		strings.Join(hosts, ","), strings.Join(cfg.ExcludedPaths, ","),
		cfg.AppSecURL, strconv.Itoa(cfg.AppSecMaxBodyKB), cfg.AppSecTimeout,
		strconv.FormatBool(cfg.AppSecFailOpen),
	}, "\x00")
}

func (c crowdSecConfig) enabledFor(serverID int64) bool {
	return c.Enabled && c.ServerIDs[serverID]
}

// appSecFor reports whether routes on serverID may be inspected by AppSec:
// CrowdSec is on there and an AppSec URL is set (issue #183).
func (c crowdSecConfig) appSecFor(serverID int64) bool {
	return c.enabledFor(serverID) && c.AppSecURL != ""
}

func (c crowdSecConfig) app() map[string]any {
	app := map[string]any{
		"api_url":           c.APIURL,
		"api_key":           c.APIKey,
		"ticker_interval":   c.Ticker,
		"enable_streaming":  c.Streaming,
		"enable_hard_fails": c.HardFails,
	}
	// Issue #183: nothing is added while AppSec is off, so an install that
	// does not use it pushes the same app as before.
	if c.AppSecURL != "" {
		app["appsec_url"] = c.AppSecURL
		// Always set: without it the bouncer reads whole bodies.
		app["appsec_max_body_bytes"] = clampAppSecMaxBodyKB(c.AppSecMaxBodyKB) * 1024
		if c.AppSecTimeout != "" {
			app["appsec_timeout"] = c.AppSecTimeout
		}
		if c.AppSecFailOpen {
			app["appsec_fail_open"] = true
		}
	}
	return app
}

func positiveIntSetting(db *sql.DB, key string, fallback int) int {
	v, err := strconv.Atoi(strings.TrimSpace(mustGetSetting(db, key)))
	if err != nil || v <= 0 {
		return fallback
	}
	return v
}

func nonNegativeIntSetting(db *sql.DB, key string, fallback int) int {
	v, err := strconv.Atoi(strings.TrimSpace(mustGetSetting(db, key)))
	if err != nil || v < 0 {
		return fallback
	}
	return v
}

func parseServerIDs(raw string) map[int64]bool {
	out := map[int64]bool{}
	for _, field := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '\n' || r == ' ' }) {
		if id, err := strconv.ParseInt(strings.TrimSpace(field), 10, 64); err == nil && id > 0 {
			out[id] = true
		}
	}
	return out
}

func serverIDsCSV(values []string) string {
	set := parseServerIDs(strings.Join(values, ","))
	ids := make([]int64, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		parts = append(parts, strconv.FormatInt(id, 10))
	}
	return strings.Join(parts, ",")
}

func parseHostSet(raw string) map[string]bool {
	out := map[string]bool{}
	for _, field := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '\n' || r == ' ' }) {
		host := strings.ToLower(strings.TrimSpace(field))
		if host != "" {
			out[host] = true
		}
	}
	return out
}

func parsePathList(raw string) []string {
	seen := map[string]bool{}
	var out []string
	for _, field := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '\n' }) {
		path := strings.TrimSpace(field)
		if path == "" {
			continue
		}
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		if !seen[path] {
			seen[path] = true
			out = append(out, path)
		}
	}
	return out
}

func validateFleetAccessLogConfig(cfg fleetAccessLogConfig) error {
	if !cfg.Enabled {
		return nil
	}
	if len(cfg.ServerIDs) == 0 {
		return fmt.Errorf("select at least one Caddy server for file access logging")
	}
	if !filepath.IsAbs(cfg.Path) {
		return fmt.Errorf("access log path must be absolute")
	}
	if cfg.RollSizeMB <= 0 || cfg.RollSizeMB > 1_000_000 {
		return fmt.Errorf("access log maximum size must be between 1 and 1000000 MB")
	}
	if cfg.RollKeep < 0 || cfg.RollKeep > 100_000 || cfg.RollKeepDays < 0 || cfg.RollKeepDays > 36500 {
		return fmt.Errorf("access log retention values are outside the supported range")
	}
	return nil
}

func validateCrowdSecConfig(cfg crowdSecConfig) error {
	if !cfg.Enabled {
		return nil
	}
	if len(cfg.ServerIDs) == 0 {
		return fmt.Errorf("select at least one Caddy server for CrowdSec")
	}
	if cfg.APIKey == "" {
		return fmt.Errorf("CrowdSec bouncer API key is required")
	}
	if !strings.HasPrefix(cfg.APIURL, "http://") && !strings.HasPrefix(cfg.APIURL, "https://") {
		return fmt.Errorf("CrowdSec LAPI URL must begin with http:// or https://")
	}
	if d, err := time.ParseDuration(cfg.Ticker); err != nil || d <= 0 {
		return fmt.Errorf("CrowdSec decision refresh interval must be a positive duration such as 15s")
	}
	if why := appSecURLShapeProblem(cfg.AppSecURL); why != "" {
		return errors.New(why)
	}
	if cfg.AppSecURL != "" && (cfg.AppSecMaxBodyKB < 1 || cfg.AppSecMaxBodyKB > maxAppSecMaxBodyKB) {
		return fmt.Errorf("AppSec request body limit must be a number of KiB from 1 to %d (100 MiB)", maxAppSecMaxBodyKB)
	}
	if cfg.AppSecTimeout != "" {
		if d, err := time.ParseDuration(cfg.AppSecTimeout); err != nil || d <= 0 {
			return fmt.Errorf("AppSec timeout must be a positive duration such as 2s")
		}
	}
	return nil
}

// applyPrometheusMetrics updates only the fields CaddyUI explicitly manages.
// When the server is not selected, the complete live metrics object is left
// alone. This is the important round-trip guarantee for issue #25: Caddyfile
// global options and direct JSON/API configuration must not be downgraded by a
// routine route sync.
func applyPrometheusMetrics(cfg map[string]any, metricsCfg prometheusMetricsConfig, serverID int64) {
	if !metricsCfg.manages(serverID) {
		return
	}

	var apps, httpApp map[string]any
	if metricsCfg.Enabled {
		apps = ensureMap(cfg, "apps")
		httpApp = ensureMap(apps, "http")
	} else {
		// Disabling an already-absent feature must not synthesize an empty HTTP
		// app in the validation copy.
		apps, _ = cfg["apps"].(map[string]any)
		if apps == nil {
			return
		}
		httpApp, _ = apps["http"].(map[string]any)
		if httpApp == nil {
			return
		}
	}
	metrics, _ := httpApp["metrics"].(map[string]any)
	if metrics == nil {
		if !metricsCfg.Enabled {
			return
		}
		metrics = map[string]any{}
	}

	if metricsCfg.Enabled {
		if metricsCfg.PerHost {
			metrics["per_host"] = true
		} else {
			delete(metrics, "per_host")
		}
		if metricsCfg.ObserveCatchAllHost {
			metrics["observe_catchall_hosts"] = true
		} else {
			delete(metrics, "observe_catchall_hosts")
		}
		// An empty object is meaningful: it enables the base HTTP metrics.
		httpApp["metrics"] = metrics
		return
	}

	// Disabling removes only CaddyUI's two detailed-metrics options. Preserve
	// future/externally-owned fields such as otlp rather than replacing the
	// entire metrics object.
	delete(metrics, "per_host")
	delete(metrics, "observe_catchall_hosts")
	if len(metrics) == 0 {
		delete(httpApp, "metrics")
	} else {
		httpApp["metrics"] = metrics
	}
}

func (s *Server) writePrometheusMetricsConfig(proposed map[string]any, metricsCfg prometheusMetricsConfig, serverID int64) error {
	if !metricsCfg.manages(serverID) {
		return nil
	}
	var want any
	if apps, _ := proposed["apps"].(map[string]any); apps != nil {
		if httpApp, _ := apps["http"].(map[string]any); httpApp != nil {
			want = httpApp["metrics"]
		}
	}
	return s.writeOptionalConfigValue("/config/apps/http/metrics", want)
}

// validatePrometheusMetricsServers lets each selected Caddy check its own
// schema before settings are persisted. In particular,
// observe_catchall_hosts requires Caddy 2.11+, while per_host works on older
// releases. Asking Caddy also supports custom builds without relying on a
// manually-entered version string.
//
// T-0965: only provisioning can tell whether Caddy knows a JSON field (an
// /adapt cannot), so this uses ProbeLoad, which puts the live config back
// afterwards whether the probe was accepted or not. Before T-0965 it used a
// /load?validate_only=true that Caddy ignores, so metrics went live on every
// node it checked before the settings were even saved, and stayed live on
// nodes 1..N-1 when node N rejected them.
func (s *Server) validatePrometheusMetricsServers(metricsCfg prometheusMetricsConfig) error {
	if !metricsCfg.Enabled {
		return nil
	}
	servers, err := models.ListCaddyServers(s.DB)
	if err != nil {
		return fmt.Errorf("list Caddy servers: %w", err)
	}
	seen := map[int64]bool{}
	for _, srv := range servers {
		if !metricsCfg.manages(srv.ID) {
			continue
		}
		seen[srv.ID] = true
		if srv.Type == models.CaddyServerTypeExternal {
			return fmt.Errorf("Prometheus metrics cannot be managed on read-only server %q", srv.Name)
		}
		if err := s.probePrometheusMetrics(srv, metricsCfg); err != nil {
			return err
		}
	}
	for id := range metricsCfg.ServerIDs {
		if !seen[id] {
			return fmt.Errorf("selected metrics server %d no longer exists", id)
		}
	}
	return nil
}

// probePrometheusMetrics loads the live config plus the metrics block on one
// server and restores it. It holds syncMu for the whole probe so a sync of a
// save made at the same moment cannot land between the read and the restore
// and be rolled back (T-0966). Nothing here calls syncCaddy, so the lock
// cannot deadlock. When the restore itself fails the server is resynced from
// the database after the lock is released.
func (s *Server) probePrometheusMetrics(srv models.CaddyServer, metricsCfg prometheusMetricsConfig) error {
	client := newCaddyClient(srv.AdminURL, srv.AdminUsername, srv.AdminPassword)
	var err error
	func() {
		s.syncMu.Lock()
		defer s.syncMu.Unlock()
		err = client.ProbeLoad(func(cfg map[string]any) {
			applyPrometheusMetrics(cfg, metricsCfg, srv.ID)
		})
	}()
	if err == nil {
		return nil
	}
	var restoreErr *caddy.RestoreError
	if errors.As(err, &restoreErr) {
		s.trySyncCaddy(srv.ID, false)
	}
	if metricsCfg.ObserveCatchAllHost {
		return fmt.Errorf("Caddy server %q rejected detailed metrics; observe_catchall_hosts requires Caddy 2.11 or newer: %w", srv.Name, err)
	}
	return fmt.Errorf("Caddy server %q rejected Prometheus metrics: %w", srv.Name, err)
}

func prometheusScrapeTarget(adminURL string) string {
	adminURL = strings.TrimRight(strings.TrimSpace(adminURL), "/")
	if strings.HasPrefix(adminURL, "unix://") {
		return adminURL + " (/metrics)"
	}
	if adminURL == "" {
		return "/metrics"
	}
	return adminURL + "/metrics"
}

func applyClientIPSettings(cfg map[string]any, db *sql.DB) {
	apps := ensureMap(cfg, "apps")
	httpApp := ensureMap(apps, "http")
	servers := ensureMap(httpApp, "servers")
	rawProxies := strings.TrimSpace(mustGetSetting(db, settingTrustedProxies))
	rawHeaders := strings.TrimSpace(mustGetSetting(db, settingClientIPHeaders))

	var ranges []any
	for _, field := range strings.FieldsFunc(rawProxies, func(r rune) bool { return r == ',' || r == '\n' }) {
		if value := strings.TrimSpace(field); value != "" {
			ranges = append(ranges, value)
		}
	}
	var headers []any
	for _, field := range strings.FieldsFunc(rawHeaders, func(r rune) bool { return r == ',' || r == '\n' }) {
		if value := http.CanonicalHeaderKey(strings.TrimSpace(field)); value != "" {
			headers = append(headers, value)
		}
	}

	strict := len(ranges) > 0 && clientIPHeadersReadXFF(headers)
	for _, name := range []string{"srv0", "caddyui_http"} {
		srv, ok := servers[name].(map[string]any)
		if !ok {
			continue
		}
		if len(ranges) > 0 {
			srv["trusted_proxies"] = map[string]any{"source": "static", "ranges": ranges}
		} else {
			delete(srv, "trusted_proxies")
		}
		if len(headers) > 0 {
			srv["client_ip_headers"] = headers
		} else {
			delete(srv, "client_ip_headers")
		}
		if strict {
			srv["trusted_proxies_strict"] = 1
		} else {
			delete(srv, "trusted_proxies_strict")
		}
	}
}

// clientIPHeadersReadXFF reports whether Caddy reads X-Forwarded-For for
// the client IP with these client IP headers (canonical names): when it is
// one of them, or when there are none (Caddy's default is X-Forwarded-For).
//
// T-1093: without trusted_proxies_strict, Caddy v2.11.9 takes the LEFTMOST
// address of X-Forwarded-For (caddyhttp/server.go trustedRealClientIP),
// which is the one the client wrote: a proxy appends the address it saw to
// whatever the client sent. So {http.vars.client_ip} — the key of the
// per-host rate limit, the address the client_ip matcher of IP allow and
// block lists checks, and the client IP in access logs — was the client's
// to choose. With trusted_proxies_strict, Caddy reads each header from the
// right and takes the first address that is not a trusted proxy
// (strictUntrustedClientIp): the one the nearest trusted proxy appended.
// The headers are still read in their order, one at a time: with
// "CF-Connecting-IP, X-Forwarded-For", a request that has CF-Connecting-IP
// gets its address, as before. A single-address header such as
// CF-Connecting-IP or X-Real-IP is unchanged by strict mode unless its
// address is itself a trusted proxy, so strict mode is set only when
// X-Forwarded-For is read.
func clientIPHeadersReadXFF(headers []any) bool {
	if len(headers) == 0 {
		return true
	}
	for _, h := range headers {
		if h == "X-Forwarded-For" {
			return true
		}
	}
	return false
}

func applyFleetAccessLog(cfg map[string]any, access fleetAccessLogConfig, analyticsEnabled bool, serverID int64) {
	logging, _ := cfg["logging"].(map[string]any)
	if logging == nil {
		logging = map[string]any{}
		cfg["logging"] = logging
	}
	logs := ensureMap(logging, "logs")
	enabled := access.enabledFor(serverID)
	if enabled {
		logs[fleetAccessLoggerName] = access.logger()
	} else {
		delete(logs, fleetAccessLoggerName)
	}
	if len(logs) == 0 {
		delete(logging, "logs")
	}
	if len(logging) == 0 {
		delete(cfg, "logging")
	}

	apps := ensureMap(cfg, "apps")
	httpApp := ensureMap(apps, "http")
	servers := ensureMap(httpApp, "servers")
	for _, name := range []string{"srv0", "caddyui_http"} {
		srv, ok := servers[name].(map[string]any)
		if !ok {
			continue
		}
		fleetApplies := enabled && (access.Scope == "all" || (access.Scope == "https" && name == "srv0") || (access.Scope == "http" && name == "caddyui_http"))
		applies := analyticsEnabled || fleetApplies
		logsCfg, _ := srv["logs"].(map[string]any)
		if applies {
			if logsCfg == nil {
				logsCfg = map[string]any{}
				srv["logs"] = logsCfg
			}
			// v2.25.0/v2.25.1 selected a CaddyUI-owned logger as the HTTP
			// server default, which redirected access output away from the
			// user's console/file logger. Named include rules already tee the
			// event, so remove only our legacy override and preserve all others.
			if logsCfg["default_logger_name"] == fleetAccessLoggerName || logsCfg["default_logger_name"] == caddy.AccessLogLoggerName {
				delete(logsCfg, "default_logger_name")
			}
			continue
		}
		if logsCfg == nil {
			continue
		}
		if logsCfg["default_logger_name"] == fleetAccessLoggerName || logsCfg["default_logger_name"] == caddy.AccessLogLoggerName {
			delete(logsCfg, "default_logger_name")
		}
		if len(logsCfg) == 0 {
			delete(srv, "logs")
		}
	}
}

func applyCrowdSecApp(cfg map[string]any, crowd crowdSecConfig, serverID int64) {
	apps := ensureMap(cfg, "apps")
	if crowd.enabledFor(serverID) {
		apps["crowdsec"] = crowd.app()
	} else {
		delete(apps, "crowdsec")
	}
}

// applyLayer4App merges layer4App — the apps.layer4 subtree produced by
// adapting a server's pasted layer4 Caddyfile block (see buildLayer4App and
// extractAdaptedLayer4App) — into the proposed config. v2.56.0 (issue #113).
// Mirrors applyCrowdSecApp: layer4 is a whole top-level app most syncs don't
// have, injected only when configured and removed otherwise. Unlike the
// CrowdSec fleet integration there's no separate "enabled for this serverID"
// flag to consult — Layer4Caddyfile is a plain per-server field, so the
// emptiness of layer4App itself (nil/empty when the field is "" or the
// adapt response had no apps.layer4 key) is the on/off switch.
func applyLayer4App(cfg map[string]any, layer4App map[string]any) {
	apps := ensureMap(cfg, "apps")
	if len(layer4App) > 0 {
		apps["layer4"] = layer4App
	} else {
		delete(apps, "layer4")
	}
}

// protectRoutesWithCrowdSec puts the CrowdSec handlers at the front of each
// route on a server CrowdSec is enabled for: the crowdsec handler (IP
// blocking, behind the server's excluded paths), then, on a route that opted
// in, the appsec handler, so both run before anything the route does.
//
// Issue #183: g carries the per-row choices of the routes this sync or
// preview built (crowdsec_routes.go). A route the row skipped CrowdSec for
// gets no crowdsec handler; one that opted in to AppSec gets the appsec
// handler. Every other route (and every route when g is nil) is wrapped as
// before: the server's excluded hosts are the only routes left alone.
//
// T-1169: the excluded hosts are matched against the host matcher only of
// routes CaddyUI wrote the matcher for (from the row's domains). A
// non-admin's Advanced route entry is never excluded by host.
func protectRoutesWithCrowdSec(routes []any, crowd crowdSecConfig, serverID int64, g *tenantGuard) []any {
	if !crowd.enabledFor(serverID) {
		return routes
	}
	appSec := crowd.appSecFor(serverID)
	out := make([]any, 0, len(routes))
	for _, raw := range routes {
		route, ok := raw.(map[string]any)
		if !ok {
			out = append(out, raw)
			continue
		}
		policy := g.crowdSecPolicyOf(route)
		var front []any
		if !policy.Skip && !(g.crowdSecHostsTrusted(route) && crowdSecRouteExcluded(route, crowd.ExcludedHosts)) {
			front = append(front, crowdSecGuard(crowd.ExcludedPaths))
		}
		if policy.AppSec && appSec {
			front = append(front, map[string]any{"handler": "appsec"})
		}
		if len(front) == 0 {
			out = append(out, raw)
			continue
		}
		handlers, _ := route["handle"].([]any)
		route["handle"] = append(front, handlers...)
		out = append(out, route)
	}
	return out
}

// crowdSecGuard is the crowdsec handler, behind a subroute that lets the
// server's excluded paths through when there are any.
func crowdSecGuard(excludedPaths []string) any {
	if len(excludedPaths) == 0 {
		return map[string]any{"handler": "crowdsec"}
	}
	paths := make([]any, 0, len(excludedPaths))
	for _, path := range excludedPaths {
		paths = append(paths, path)
	}
	return map[string]any{
		"handler": "subroute",
		"routes": []any{
			map[string]any{"match": []any{map[string]any{"path": paths}}, "terminal": true},
			map[string]any{"handle": []any{map[string]any{"handler": "crowdsec"}}},
		},
	}
}

func crowdSecRouteExcluded(route map[string]any, excluded map[string]bool) bool {
	if len(excluded) == 0 {
		return false
	}
	matches, _ := route["match"].([]any)
	for _, rawMatch := range matches {
		match, _ := rawMatch.(map[string]any)
		hosts, _ := match["host"].([]any)
		for _, rawHost := range hosts {
			if host, ok := rawHost.(string); ok && excluded[strings.ToLower(strings.TrimSpace(host))] {
				return true
			}
		}
	}
	return false
}

func (s *Server) writeLoggingConfig(proposed map[string]any) error {
	want, _ := proposed["logging"].(map[string]any)
	existing, err := s.caddyClient().FetchPath("/config/logging")
	if err != nil {
		return err
	}
	if len(want) == 0 {
		if existing == nil {
			return nil
		}
		return s.caddyClient().DeletePath("/logging")
	}
	if configValuesEqual(existing, want) {
		return nil
	}
	return s.caddyClient().PutPath("/config/logging", want)
}

func (s *Server) writeCrowdSecApp(proposed map[string]any, enabled bool) error {
	apps, _ := proposed["apps"].(map[string]any)
	want, _ := apps["crowdsec"].(map[string]any)
	existing, err := s.caddyClient().FetchPath("/config/apps/crowdsec")
	if err != nil {
		return err
	}
	if !enabled || len(want) == 0 {
		if existing == nil {
			return nil
		}
		return s.caddyClient().DeletePath("/apps/crowdsec")
	}
	if configValuesEqual(existing, want) {
		return nil
	}
	return s.caddyClient().PutPath("/config/apps/crowdsec", want)
}

// writeLayer4App pushes or removes the apps.layer4 subtree populated by
// applyLayer4App. v2.56.0 (issue #113). Mirrors writeCrowdSecApp: layer4 is a
// whole top-level app CaddyUI now owns once a server's Layer4Caddyfile is
// non-empty, so clearing the field must remove apps.layer4 from the live
// config on the next sync, not just stop adding to it.
func (s *Server) writeLayer4App(proposed map[string]any) error {
	apps, _ := proposed["apps"].(map[string]any)
	want, _ := apps["layer4"].(map[string]any)
	existing, err := s.caddyClient().FetchPath("/config/apps/layer4")
	if err != nil {
		return err
	}
	if len(want) == 0 {
		if existing == nil {
			return nil
		}
		return s.caddyClient().DeletePath("/apps/layer4")
	}
	if configValuesEqual(existing, want) {
		return nil
	}
	return s.caddyClient().PutPath("/config/apps/layer4", want)
}

// writeFleetServerOptions applies the small server-level fields managed by the
// fleet integration cards without replacing the complete server object. That
// preserves listeners, TLS policies, routes, and any options owned outside
// CaddyUI while ensuring HTTP/HTTPS log and real-client-IP settings stay in
// sync on both generated servers.
func (s *Server) writeFleetServerOptions(proposed map[string]any) error {
	apps, _ := proposed["apps"].(map[string]any)
	httpApp, _ := apps["http"].(map[string]any)
	servers, _ := httpApp["servers"].(map[string]any)
	for _, name := range []string{"srv0", "caddyui_http"} {
		srv, exists := servers[name].(map[string]any)
		if !exists {
			continue
		}
		for _, key := range []string{"logs", "trusted_proxies", "client_ip_headers"} {
			path := "/config/apps/http/servers/" + name + "/" + key
			if err := s.writeOptionalConfigValue(path, srv[key]); err != nil {
				return fmt.Errorf("write %s.%s: %w", name, key, err)
			}
		}
	}
	return nil
}

func (s *Server) writeOptionalConfigValue(path string, want any) error {
	existing, err := s.caddyClient().FetchPath(path)
	if err != nil {
		return err
	}
	if want == nil {
		if existing == nil {
			return nil
		}
		return s.caddyClient().DeletePath(strings.TrimPrefix(path, "/config"))
	}
	if existing == nil {
		return s.caddyClient().PutPath(path, want)
	}
	if configValuesEqual(existing, want) {
		return nil
	}
	return s.caddyClient().PatchPath(path, want)
}

func configValuesEqual(a, b any) bool {
	aJSON, errA := json.Marshal(a)
	bJSON, errB := json.Marshal(b)
	return errA == nil && errB == nil && string(aJSON) == string(bJSON)
}

// appSecAdminPaths are Caddy admin API endpoints (the first path segment)
// an AppSec URL may not name: the bouncer POSTs each inspected request's
// body to the AppSec URL, so an AppSec URL on an admin API's /load would let
// any client of an AppSec route replace the Caddy config.
// /id/<tag> reaches the config by @id and changes it (round 3).
var appSecAdminPaths = map[string]bool{"load": true, "config": true, "adapt": true, "stop": true, "id": true}

// appSecNumericHostRe matches a host made only of decimal or 0x-hex parts
// separated by dots: 2130706433, 0177.0.0.1, 127.1, 0x7f000001, 0x7f.1.
// Resolvers that follow inet_aton read such names as IPv4 addresses, so
// one that is not a standard dotted quad could reach an address the
// checks here do not recognise (round 3).
var appSecNumericHostRe = regexp.MustCompile(`^(?:0x[0-9a-f]*|[0-9]+)(?:\.(?:0x[0-9a-f]*|[0-9]+))*$`)

// appSecNonStandardIPv4 reports whether host looks numeric but is not a
// standard dotted-quad IPv4 address. net.ParseIP takes only four decimal
// octets with no leading zeros, so 0177.0.0.1, 127.1, 2130706433 and
// 0x7f000001 all fail it.
func appSecNonStandardIPv4(host string) bool {
	h := normalizeGuardHost(host)
	return appSecNumericHostRe.MatchString(h) && net.ParseIP(h) == nil
}

// caddyDefaultAdminPort is where Caddy's admin API listens when nothing
// else is configured, on the loopback interface of the Caddy that runs the
// bouncer: a loopback AppSec URL on this port reaches it.
const caddyDefaultAdminPort = "2019"

// appSecURLShapeProblem is why an AppSec URL is refused on its own, or "":
// not http(s), no host, a numeric host that is not a standard IP address, a
// link-local or cloud metadata address, or a path of the Caddy admin API.
func appSecURLShapeProblem(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "AppSec URL must be an http:// or https:// URL such as http://crowdsec:7422/"
	}
	if appSecNonStandardIPv4(u.Hostname()) {
		return "AppSec URL must use a host name or a standard IP address (such as 10.0.0.5), not a numeric form like 2130706433, 127.1 or 0x7f000001"
	}
	if ip := parseGuardIP(u.Hostname()); ip != nil && (ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || extraBlockedIP(ip)) {
		return "AppSec URL may not use a link-local or cloud metadata address"
	}
	clean := strings.ToLower(path.Clean("/" + u.Path))
	if first := strings.SplitN(strings.TrimPrefix(clean, "/"), "/", 2)[0]; appSecAdminPaths[first] {
		return "AppSec URL may not use the path /" + first + " of the Caddy admin API"
	}
	return ""
}

// appSecLoopbackHost reports whether an AppSec URL's host is the machine of
// the Caddy that runs the bouncer: a loopback or unspecified address, or
// the name localhost.
func appSecLoopbackHost(h string) bool {
	h = normalizeGuardHost(h)
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	ip := parseGuardIP(h)
	return ip != nil && (ip.IsLoopback() || ip.IsUnspecified())
}

// appSecURLProblem is appSecURLShapeProblem plus the Caddy admin API
// endpoints CaddyUI knows: every server's admin URL and the default one,
// by host name or address and port, and a loopback AppSec URL on any of
// their ports or on Caddy's default admin port (round 2 review).
func (s *Server) appSecURLProblem(raw string) string {
	if why := appSecURLShapeProblem(raw); why != "" || raw == "" {
		return why
	}
	u, _ := url.Parse(raw)
	host := normalizeGuardHost(u.Hostname())
	port := u.Port()
	if port == "" {
		port = defaultSchemePort(u.Scheme)
	}
	hostIP := parseGuardIP(host)
	refuse := "AppSec URL points at a Caddy admin API (" + net.JoinHostPort(host, port) + "); requests on AppSec routes would be sent to it"
	if appSecLoopbackHost(host) && port == caddyDefaultAdminPort {
		return refuse
	}
	var admins []string
	if cl := s.caddyClient(); cl != nil {
		admins = append(admins, cl.AdminURL)
	}
	if s.DB != nil {
		if servers, err := models.ListCaddyServers(s.DB); err == nil {
			for _, srv := range servers {
				admins = append(admins, srv.AdminURL)
			}
		}
	}
	for _, a := range admins {
		ah := normalizeGuardHost(adminHostFromURL(a))
		if ah == "" {
			continue // a unix socket: no URL reaches it
		}
		if adminURLPort(a) != port {
			continue
		}
		if ah == host || appSecLoopbackHost(host) {
			return refuse
		}
		if aip := parseGuardIP(ah); aip != nil && hostIP != nil && aip.Equal(hostIP) {
			return refuse
		}
	}
	return ""
}

// crowdSecConfigForSync is loadCrowdSecConfig for building a config Caddy
// loads: an AppSec URL refused by appSecURLProblem (stored before the check
// existed, or written by hand) turns AppSec off rather than reaching Caddy.
func (s *Server) crowdSecConfigForSync() crowdSecConfig {
	cfg := loadCrowdSecConfig(s.DB)
	if why := s.appSecURLProblem(cfg.AppSecURL); why != "" {
		log.Printf("crowdsec: AppSec is off for this sync: %s", why)
		cfg.AppSecURL = ""
	}
	return cfg
}

// validateCrowdSecServers checks that each selected Caddy has the CrowdSec
// app and HTTP handler before the settings are saved. T-0965: it asks
// through /adapt (HasCrowdSecModule), which never changes the live config.
// It used to /load the current config plus the unsaved CrowdSec app and a
// throwaway caddyui_crowdsec_probe server; Caddy ignores validate_only, so
// both went live and the probe server stayed (removeCrowdSecProbeServer
// cleans it up on the next sync).
func (s *Server) validateCrowdSecServers(crowd crowdSecConfig) error {
	if !crowd.Enabled {
		return nil
	}
	servers, err := models.ListCaddyServers(s.DB)
	if err != nil {
		return fmt.Errorf("list Caddy servers: %w", err)
	}
	seen := map[int64]bool{}
	for _, srv := range servers {
		if !crowd.ServerIDs[srv.ID] {
			continue
		}
		seen[srv.ID] = true
		if srv.Type == models.CaddyServerTypeExternal {
			return fmt.Errorf("CrowdSec cannot be enabled on read-only server %q", srv.Name)
		}
		client := newCaddyClient(srv.AdminURL, srv.AdminUsername, srv.AdminPassword)
		present, known := client.HasCrowdSecModule()
		if !known {
			return fmt.Errorf("check CrowdSec modules on %s: Caddy could not be asked (is its admin API reachable?)", srv.Name)
		}
		if !present {
			return fmt.Errorf("Caddy server %q does not have the CrowdSec app and http.handlers.crowdsec modules; use a Caddy build with the CrowdSec bouncer, such as applegater/caddyui-caddy", srv.Name)
		}
		// Issue #183: the AppSec options would make Caddy refuse the
		// crowdsec app on a bouncer that predates them.
		if crowd.AppSecURL != "" {
			present, known := client.HasAppSecModule(caddy.AppSecProbeOptions{
				MaxBody: true, Timeout: crowd.AppSecTimeout != "", FailOpen: crowd.AppSecFailOpen,
			})
			if !known {
				return fmt.Errorf("check CrowdSec AppSec support on %s: Caddy could not be asked (is its admin API reachable?)", srv.Name)
			}
			if !present {
				return fmt.Errorf("Caddy server %q does not support CrowdSec AppSec (http.handlers.appsec and the appsec_* options of caddy-crowdsec-bouncer v0.15 or later); use applegater/caddyui-caddy, or clear the AppSec URL", srv.Name)
			}
		}
	}
	for id := range crowd.ServerIDs {
		if !seen[id] {
			return fmt.Errorf("selected CrowdSec server %d no longer exists", id)
		}
	}
	return nil
}

// crowdSecProbeServerName is the throwaway server the pre-T-0965 CrowdSec
// check loaded into the live config.
const crowdSecProbeServerName = "caddyui_crowdsec_probe"

// removeCrowdSecProbeServer drops the leftover caddyui_crowdsec_probe server
// from a config a sync is about to /load (T-0965). Installs that ran the old
// CrowdSec check still have it in their live config and in Caddy's
// autosave.json; every sync path does a full /load, so removing it from the
// proposed config removes it from Caddy. Reports whether it was there.
func removeCrowdSecProbeServer(cfg map[string]any) bool {
	apps, _ := cfg["apps"].(map[string]any)
	httpApp, _ := apps["http"].(map[string]any)
	servers, _ := httpApp["servers"].(map[string]any)
	if _, ok := servers[crowdSecProbeServerName]; !ok {
		return false
	}
	delete(servers, crowdSecProbeServerName)
	return true
}

func (s *Server) postTestCrowdSec(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	serverID, err := strconv.ParseInt(strings.TrimSpace(r.FormValue("server_id")), 10, 64)
	if err != nil || serverID <= 0 {
		http.Error(w, "invalid Caddy server", http.StatusBadRequest)
		return
	}
	crowd := loadCrowdSecConfig(s.DB)
	if !crowd.enabledFor(serverID) {
		http.Error(w, "CrowdSec is not enabled for that server", http.StatusBadRequest)
		return
	}
	srv, err := models.GetCaddyServer(s.DB, serverID)
	if err != nil || srv.Type == models.CaddyServerTypeExternal {
		http.Error(w, "Caddy server is unavailable or read-only", http.StatusBadRequest)
		return
	}
	client := newCaddyClient(srv.AdminURL, srv.AdminUsername, srv.AdminPassword)
	var response struct {
		OK bool `json:"Ok"`
	}
	if err := client.PostAdminJSON("/crowdsec/ping", map[string]any{}, &response); err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"ok":false,"error":` + strconv.Quote(err.Error()) + `}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if !response.OK {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"ok":false,"error":"CrowdSec LAPI did not respond successfully"}`))
		return
	}
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func integrationServerSelection(servers []models.CaddyServer, selected map[int64]bool) map[int64]bool {
	out := map[int64]bool{}
	for _, srv := range servers {
		out[srv.ID] = selected[srv.ID]
	}
	return out
}
