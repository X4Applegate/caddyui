// SPDX-License-Identifier: Apache-2.0

package models

import (
	"database/sql"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	CaddyServerTypeManaged  = "managed"
	CaddyServerTypeExternal = "external"

	CaddyServerStatusOnline  = "online"
	CaddyServerStatusOffline = "offline"
	CaddyServerStatusUnknown = "unknown"
)

type CaddyServer struct {
	ID       int64
	Name     string
	AdminURL string
	Type     string
	Tags     string
	Status   string
	Version  string
	// AdminUsername / AdminPassword are optional HTTP Basic Auth credentials
	// sent on every call to the Caddy admin API. Useful when the admin
	// endpoint is exposed through a reverse proxy that enforces basic auth.
	AdminUsername string
	AdminPassword string
	// PublicIP is the WAN IP this server answers on — written into the A
	// record content by every DNS provider when a proxy host is created on
	// this server. Empty = fall back to the legacy global setting.
	PublicIP string
	// IngestTarget (v2.37.0) is the host:port THIS node connects to to ship
	// access logs, certificate events and runtime logs to CaddyUI. Empty =
	// the fleet-wide target from Settings → Analytics. One global target
	// defaulted to "caddyui:9019" — a Docker service name only containers on
	// the same network can resolve — so every node on another host silently
	// shipped nothing: no analytics, no certificate status, no runtime logs.
	IngestTarget string
	// DataDir (v2.42.0) is where THIS node's Caddy data volume is mounted
	// inside the CaddyUI container (e.g. /caddy-data for the compose
	// service's caddy_data volume). Lets CaddyUI read the certificates Caddy
	// stored and export them to a directory (Certificates → Export). Empty =
	// not mounted; only a Caddy whose volume this host can see can set it.
	DataDir string
	// Layer4Caddyfile (v2.56.0, issue #113) is an optional, complete
	// `layer4 { ... }` Caddyfile block (github.com/mholt/caddy-l4) pasted by
	// the admin, including the wrapper. On every sync it is adapted through
	// THIS server's own admin API and only the resulting apps.layer4 subtree
	// is merged into the pushed config — any other key the adapt response
	// happens to contain is discarded. Requires a Caddy build with the
	// caddy-l4 module compiled in (e.g. the applegater/caddyui-caddy image).
	// Empty = no layer4 app pushed, the behavior for every server before
	// this field existed.
	Layer4Caddyfile string
	// DefaultDeployTargets (v2.57.0, issue #120) is a comma-separated list of
	// CaddyServer IDs that every proxy host, redirection and advanced route
	// saved on THIS server in the web UI is automatically mirrored to — the
	// persistent form of the per-save "Also deploy to" picker, for a fleet
	// where one Caddy is the configuration source for a fixed set of edge
	// nodes. Empty = nothing automatic, the behavior before this field existed.
	// Independent of Layer4Caddyfile's own "Also copy to" picker.
	DefaultDeployTargets string
	// PropagateDeletions (v2.59.0, issue #120) makes the deletion of a proxy
	// host, redirection, advanced route or Layer4 proxy on THIS server also
	// delete the paired copies it previously deployed to its
	// DefaultDeployTargets. Off by default: nothing is ever deleted on another
	// server unless an administrator opts in.
	PropagateDeletions bool
	// LogSourceID (issue #164) is an optional identifier chosen by the
	// operator — typically a host or inventory name — that forwarded log lines
	// may carry as caddyui_source_id instead of the numeric caddyui_server_id,
	// so a node provisioned outside CaddyUI can be configured before its row
	// exists. Lower-case, unique, never all digits; "" = not set (stored as
	// NULL). See log_source.go for the format and resolution rules.
	LogSourceID string
	// Issue #179: managed DNS record defaults for proxy hosts on THIS server,
	// set by an administrator under Settings → DNS. DNSRecordType is "" or
	// "A" (an A record at PublicIP — the behaviour before this existed) or
	// "CNAME" (a CNAME pointing at DNSCNAMETarget, typically a host name an
	// external DDNS client keeps current, so PublicIP is not needed).
	// DNSTenantRecordType lets non-admin accounts pick A or CNAME on their own
	// hosts; they can never pick the target. Written only by
	// SetCaddyServerDNSDefaults, never by Create/UpdateCaddyServer, so the
	// server edit form cannot clear them.
	DNSRecordType       string
	DNSCNAMETarget      string
	DNSTenantRecordType bool
	LastContactAt       sql.NullTime
	CreatedAt           time.Time

	// IsDefaultDeployTarget is view state, never stored: set on the entries of
	// a resource form's "Also deploy to" list when that server is one of the
	// currently selected server's DefaultDeployTargets, so the form can show
	// it as always-on instead of an unchecked box that has to be re-ticked.
	IsDefaultDeployTarget bool
}

// DefaultDeployTargetIDs parses DefaultDeployTargets into server IDs, dropping
// anything blank, non-numeric, non-positive or repeated. Same comma-separated
// convention as Certificate.FleetPushTargetIDs.
func (c CaddyServer) DefaultDeployTargetIDs() []int64 {
	var out []int64
	seen := map[int64]bool{}
	for _, part := range strings.Split(c.DefaultDeployTargets, ",") {
		id, err := strconv.ParseInt(strings.TrimSpace(part), 10, 64)
		if err != nil || id <= 0 || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

// DefaultDeployTargetSet is DefaultDeployTargetIDs as a set, for template
// lookups — server_form.html pre-checks the boxes already saved as defaults.
func (c CaddyServer) DefaultDeployTargetSet() map[int64]bool {
	ids := c.DefaultDeployTargetIDs()
	out := make(map[int64]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	return out
}

// JoinServerIDs formats server IDs as the comma-separated string
// DefaultDeployTargets stores.
func JoinServerIDs(ids []int64) string {
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = strconv.FormatInt(id, 10)
	}
	return strings.Join(parts, ",")
}

func (c CaddyServer) TagList() []string {
	parts := strings.Split(c.Tags, ",")
	out := make([]string, 0, len(parts))
	for _, t := range parts {
		t = strings.TrimSpace(t)
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

const caddyServerCols = `id, name, admin_url, type, tags, status, COALESCE(version,''), COALESCE(admin_username,''), COALESCE(admin_password,''), COALESCE(public_ip,''), COALESCE(ingest_target,''), COALESCE(data_dir,''), COALESCE(layer4_caddyfile,''), COALESCE(default_deploy_targets,''), COALESCE(propagate_deletions,0), COALESCE(log_source_id,''), COALESCE(dns_record_type,''), COALESCE(dns_cname_target,''), COALESCE(dns_tenant_record_type,0), last_contact_at, created_at`

func scanCaddyServer(s interface {
	Scan(dest ...any) error
}) (CaddyServer, error) {
	var c CaddyServer
	err := s.Scan(&c.ID, &c.Name, &c.AdminURL, &c.Type, &c.Tags, &c.Status, &c.Version, &c.AdminUsername, &c.AdminPassword, &c.PublicIP, &c.IngestTarget, &c.DataDir, &c.Layer4Caddyfile, &c.DefaultDeployTargets, &c.PropagateDeletions, &c.LogSourceID, &c.DNSRecordType, &c.DNSCNAMETarget, &c.DNSTenantRecordType, &c.LastContactAt, &c.CreatedAt)
	return c, err
}

// EffectiveIngestTarget is where this node ships its logs: its own
// IngestTarget when set, otherwise the fleet-wide target from Settings →
// Analytics. v2.37.0.
func (c CaddyServer) EffectiveIngestTarget(global string) string {
	if t := strings.TrimSpace(c.IngestTarget); t != "" {
		return t
	}
	return strings.TrimSpace(global)
}

// LooksDockerInternalHost reports whether hostport names a bare, single-label
// host such as "caddyui:9019" — resolvable only inside the Docker network
// that defines it. IP addresses, "localhost", dotted names and unix sockets
// return false.
func LooksDockerInternalHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(strings.TrimSpace(hostport)); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" || host == "localhost" || strings.Contains(host, ".") || strings.Contains(host, "/") || net.ParseIP(host) != nil {
		return false
	}
	return true
}

// IngestTargetWarning explains, in one sentence, why this node very likely
// cannot deliver its logs to effectiveTarget, or returns "" when nothing looks
// wrong. Only the unambiguous case is flagged: a node whose admin API lives on
// another host (an IP address or a dotted name) that was handed a bare Docker
// service name. A node reached at a bare name itself ("http://caddy:2019")
// shares CaddyUI's Docker network, where the default target works; unix
// sockets are left alone because their placement is ambiguous.
//
// This is a guess from configuration only: an IP address can also be the Caddy
// container on CaddyUI's own Docker network (the default compose layout).
// Callers with a running ingest listener should use the evidence-backed
// Server.ingestTargetWarning, which drops it once logs arrive (T-1205).
func (c CaddyServer) IngestTargetWarning(effectiveTarget string) string {
	if !LooksDockerInternalHost(effectiveTarget) {
		return ""
	}
	u, err := url.Parse(strings.TrimSpace(c.AdminURL))
	if err != nil || u.Scheme == "unix" {
		return ""
	}
	adminHost := strings.ToLower(u.Hostname())
	if adminHost == "" || adminHost == "localhost" || (!strings.Contains(adminHost, ".") && net.ParseIP(adminHost) == nil) {
		return ""
	}
	return fmt.Sprintf("This node is reached at %s but was told to send its logs to %q — a Docker service name another host cannot resolve, so CaddyUI receives nothing from it (no analytics, certificate status or runtime logs). Give it an ingest target it can reach: the CaddyUI host as seen from that node, e.g. 192.168.1.10:9019 on a LAN or 10.8.0.1:9019 over a VPN.", adminHost, effectiveTarget)
}

// AdminHost is the lower-cased host part of AdminURL, or "" for unix sockets
// and unparseable URLs.
func (c CaddyServer) AdminHost() string {
	u, err := url.Parse(strings.TrimSpace(c.AdminURL))
	if err != nil || u.Scheme == "unix" {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func SetCaddyServerVersion(db *sql.DB, id int64, version string) error {
	_, err := db.Exec(`UPDATE caddy_servers SET version=? WHERE id=?`, version, id)
	return err
}

func ListCaddyServers(db *sql.DB) ([]CaddyServer, error) {
	rows, err := db.Query(`SELECT ` + caddyServerCols + ` FROM caddy_servers ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CaddyServer
	for rows.Next() {
		c, err := scanCaddyServer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func GetCaddyServer(db *sql.DB, id int64) (*CaddyServer, error) {
	c, err := scanCaddyServer(db.QueryRow(`SELECT `+caddyServerCols+` FROM caddy_servers WHERE id = ?`, id))
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func CountCaddyServers(db *sql.DB) (int, error) {
	var n int
	err := db.QueryRow(`SELECT COUNT(*) FROM caddy_servers`).Scan(&n)
	return n, err
}

func normalizeServerType(t string) string {
	if t == CaddyServerTypeExternal {
		return CaddyServerTypeExternal
	}
	return CaddyServerTypeManaged
}

func CreateCaddyServer(db *sql.DB, c *CaddyServer) (int64, error) {
	c.Type = normalizeServerType(c.Type)
	if c.Status == "" {
		c.Status = CaddyServerStatusUnknown
	}
	if err := CheckLogSourceID(db, c, 0); err != nil {
		return 0, err
	}
	res, err := db.Exec(
		`INSERT INTO caddy_servers (name, admin_url, type, tags, status, admin_username, admin_password, public_ip, ingest_target, data_dir, layer4_caddyfile, default_deploy_targets, propagate_deletions, log_source_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		strings.TrimSpace(c.Name), strings.TrimRight(strings.TrimSpace(c.AdminURL), "/"),
		c.Type, strings.TrimSpace(c.Tags), c.Status,
		strings.TrimSpace(c.AdminUsername), c.AdminPassword,
		strings.TrimSpace(c.PublicIP), strings.TrimSpace(c.IngestTarget), strings.TrimSpace(c.DataDir),
		strings.TrimSpace(c.Layer4Caddyfile), strings.TrimSpace(c.DefaultDeployTargets), c.PropagateDeletions,
		nullableLogSourceID(c.LogSourceID),
	)
	if isLogSourceIDConflict(err) {
		return 0, ErrLogSourceIDTaken
	}
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func UpdateCaddyServer(db *sql.DB, c *CaddyServer) error {
	c.Type = normalizeServerType(c.Type)
	if err := CheckLogSourceID(db, c, c.ID); err != nil {
		return err
	}
	_, err := db.Exec(
		`UPDATE caddy_servers SET name=?, admin_url=?, type=?, tags=?, version=?, admin_username=?, admin_password=?, public_ip=?, ingest_target=?, data_dir=?, layer4_caddyfile=?, default_deploy_targets=?, propagate_deletions=?, log_source_id=? WHERE id=?`,
		strings.TrimSpace(c.Name), strings.TrimRight(strings.TrimSpace(c.AdminURL), "/"),
		c.Type, strings.TrimSpace(c.Tags), strings.TrimSpace(c.Version),
		strings.TrimSpace(c.AdminUsername), c.AdminPassword,
		strings.TrimSpace(c.PublicIP), strings.TrimSpace(c.IngestTarget), strings.TrimSpace(c.DataDir),
		strings.TrimSpace(c.Layer4Caddyfile), strings.TrimSpace(c.DefaultDeployTargets), c.PropagateDeletions,
		nullableLogSourceID(c.LogSourceID), c.ID,
	)
	if isLogSourceIDConflict(err) {
		return ErrLogSourceIDTaken
	}
	return err
}

// SetCaddyServerPublicIP updates only the public_ip column. Used by the
// settings page's per-server IP editor and returns the old value so the
// caller can decide whether to trigger DNS retargeting.
func SetCaddyServerPublicIP(db *sql.DB, id int64, ip string) (old string, err error) {
	if err := db.QueryRow(`SELECT COALESCE(public_ip,'') FROM caddy_servers WHERE id=?`, id).Scan(&old); err != nil {
		return "", err
	}
	_, err = db.Exec(`UPDATE caddy_servers SET public_ip=? WHERE id=?`, strings.TrimSpace(ip), id)
	return old, err
}

// SetCaddyServerDNSDefaults stores a server's managed DNS record defaults
// (issue #179) and returns the previous values, so the caller can tell
// whether the proxy hosts that inherit them need their records re-pointed.
// recordType is stored as given; callers normalise and validate it first.
func SetCaddyServerDNSDefaults(db *sql.DB, id int64, recordType, cnameTarget string, tenantChoice bool) (oldType, oldTarget string, err error) {
	if err := db.QueryRow(`SELECT COALESCE(dns_record_type,''), COALESCE(dns_cname_target,'') FROM caddy_servers WHERE id=?`, id).Scan(&oldType, &oldTarget); err != nil {
		return "", "", err
	}
	_, err = db.Exec(`UPDATE caddy_servers SET dns_record_type=?, dns_cname_target=?, dns_tenant_record_type=? WHERE id=?`,
		strings.TrimSpace(recordType), strings.TrimSpace(cnameTarget), tenantChoice, id)
	return oldType, oldTarget, err
}

func DeleteCaddyServer(db *sql.DB, id int64) error {
	if err := DeleteFleetDeploymentsForServer(db, id); err != nil {
		return err
	}
	if err := DeleteFleetPendingForServer(db, id); err != nil {
		return err
	}
	if err := removeDefaultDeployTarget(db, id); err != nil {
		return err
	}
	if _, err := db.Exec(`DELETE FROM layer4_proxies WHERE server_id=?`, id); err != nil {
		return err
	}
	_, err := db.Exec(`DELETE FROM caddy_servers WHERE id=?`, id)
	return err
}

// removeDefaultDeployTarget drops a deleted server's ID from every other
// server's DefaultDeployTargets, so a later server that reuses the ID can never
// start receiving another server's resources by accident.
func removeDefaultDeployTarget(db *sql.DB, deletedID int64) error {
	servers, err := ListCaddyServers(db)
	if err != nil {
		return err
	}
	for _, srv := range servers {
		ids := srv.DefaultDeployTargetIDs()
		kept := ids[:0:0]
		for _, id := range ids {
			if id != deletedID {
				kept = append(kept, id)
			}
		}
		if len(kept) == len(ids) {
			continue
		}
		if _, err := db.Exec(`UPDATE caddy_servers SET default_deploy_targets=? WHERE id=?`, JoinServerIDs(kept), srv.ID); err != nil {
			return err
		}
	}
	return nil
}

func SetCaddyServerStatus(db *sql.DB, id int64, status string, contactedAt *time.Time) error {
	if contactedAt != nil {
		// UTC: SQLite stores the zone name, and one like "+0530" cannot be read back.
		_, err := db.Exec(`UPDATE caddy_servers SET status=?, last_contact_at=? WHERE id=?`, status, contactedAt.UTC(), id)
		return err
	}
	_, err := db.Exec(`UPDATE caddy_servers SET status=? WHERE id=?`, status, id)
	return err
}
