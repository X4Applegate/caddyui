package caddy

import (
	"bytes"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// localAddrRow is one local_address and how Caddy v2.11 reads it: whether
// it accepts the value short of a lookup, and the name it looks up.
type localAddrRow struct {
	value string
	ok    bool
	name  LocalAddrName
}

// localAddrRows is the T-1046 review round 2 table: values that passed the
// old check but Caddy refuses, the valid controls, and the edges of Caddy's
// own rules (read from caddy.ParseNetworkAddressWithDefaults and
// HTTPTransport.NewTransport in v2.11.9, and net.ResolveTCPAddr).
var localAddrRows = []localAddrRow{
	// Refused by Caddy, accepted by the old check.
	{"127.0.0.1:+80", false, LocalAddrName{}},          // ParseUint takes no sign
	{"127.0.0.1:-0", false, LocalAddrName{}},           // "invalid start port"
	{"192.0.2.1:000000000080", false, LocalAddrName{}}, // "longer than 11 characters"
	{"tcp6/192.0.2.1", false, LocalAddrName{}},         // "no suitable address found"
	{"tcp4/::1", false, LocalAddrName{}},
	{"tcp4/2001:db8::1", false, LocalAddrName{}},
	{"tcp6/::ffff:192.0.2.1", false, LocalAddrName{}},                   // IPv4-mapped is not IPv6 to Go
	{"tcp6/ipv4only.arpa", true, LocalAddrName{"ipv4only.arpa", "ip6"}}, // A records only: the lookup refuses it
	// Valid controls.
	{"127.0.0.1", true, LocalAddrName{}},
	{"127.0.0.1:0", true, LocalAddrName{}},
	{"[::1]:8080", true, LocalAddrName{}},
	{"tcp4/127.0.0.1", true, LocalAddrName{}},
	{"tcp6/::1", true, LocalAddrName{}},
	{"ipv4only.arpa", true, LocalAddrName{"ipv4only.arpa", "ip"}},
	{"tcp4/ipv4only.arpa", true, LocalAddrName{"ipv4only.arpa", "ip4"}},
	{"tcp4/localhost", true, LocalAddrName{"localhost", "ip4"}},
	// Edges of Caddy's rules, each way.
	{"192.0.2.1:00000000080", true, LocalAddrName{}}, // 11 characters
	{"127.0.0.1:80-80", true, LocalAddrName{}},       // a range of one port
	{"127.0.0.1:80-81", false, LocalAddrName{}},
	{"127.0.0.1:81-80", false, LocalAddrName{}},
	{"127.0.0.1:65536", false, LocalAddrName{}},
	{"127.0.0.1:0x50", false, LocalAddrName{}},
	{"127.0.0.1:+80-80", false, LocalAddrName{}}, // each end of a range: ParseUint, no sign
	{"127.0.0.1:80-+80", false, LocalAddrName{}},
	{"TCP4/127.0.0.1", true, LocalAddrName{}}, // the network is read case-insensitively
	{"/127.0.0.1", true, LocalAddrName{}},     // an empty network is tcp
	{"tcp4/::", true, LocalAddrName{}},        // Go falls back from "::" to 0.0.0.0
	{"tcp4/::ffff:192.0.2.1", true, LocalAddrName{}},
	{"tcp6/::", true, LocalAddrName{}},
	{"tcp6/[fe80::1%lo]:0", true, LocalAddrName{}},
	{":8080", true, LocalAddrName{}}, // no host: any address
	{"tcp6/", true, LocalAddrName{}},
	{"::1", true, LocalAddrName{}},
	{"[::1]", true, LocalAddrName{}},
	{"udp/127.0.0.1", false, LocalAddrName{}},
	{"tcp9/127.0.0.1", false, LocalAddrName{}},
	{"127.0.0.1:80-90", false, LocalAddrName{}},
	{"bad_name.invalid", false, LocalAddrName{}},
	{"1.2.3.4%eth0", false, LocalAddrName{}},
}

// localAddrStricter is accepted by Caddy and refused here on purpose (see
// localAddrParts): none of these can stop a config from loading.
var localAddrStricter = []string{
	"unix//tmp/caddyui-t1046-none.sock",
	"tcp4 /127.0.0.1",
}

func TestLocalAddrPartsMirrorsCaddy(t *testing.T) {
	for _, r := range localAddrRows {
		name, ok := localAddrParts(r.value)
		if ok != r.ok || name != r.name {
			t.Errorf("%q: ok=%v name=%+v, want ok=%v name=%+v", r.value, ok, name, r.ok, r.name)
		}
		if LocalAddrOK(r.value) != r.ok {
			t.Errorf("LocalAddrOK(%q) != %v", r.value, r.ok)
		}
		if n, has := LocalAddrLookupName(r.value); has != (r.name.Host != "") || n != r.name {
			t.Errorf("LocalAddrLookupName(%q) = %+v, %v", r.value, n, has)
		}
	}
	for _, v := range localAddrStricter {
		if LocalAddrOK(v) {
			t.Errorf("%q accepted", v)
		}
	}
	if LocalAddrOK("") {
		t.Error(`"" accepted (Caddy reads it as no local_address; the builder must not emit it)`)
	}
}

// The IP family rule is Go's own: net.ResolveTCPAddr, which Caddy binds
// the local address with, is the oracle (IP literals: no DNS involved).
func TestLocalAddrIPFamilyMatchesGo(t *testing.T) {
	ips := []string{"127.0.0.1", "0.0.0.0", "192.0.2.1", "::1", "::", "2001:db8::1", "::ffff:192.0.2.1",
		"::ffff:0.0.0.0", "::192.0.2.1", "fe80::1%lo", "::%lo", "64:ff9b::192.0.2.1"}
	for _, nw := range []string{"tcp", "tcp4", "tcp6"} {
		ipNet := map[string]string{"tcp": "ip", "tcp4": "ip4", "tcp6": "ip6"}[nw]
		for _, s := range ips {
			_, err := net.ResolveTCPAddr(nw, net.JoinHostPort(s, "0"))
			if got := localAddrIPInNet(netip.MustParseAddr(s), ipNet); got != (err == nil) {
				t.Errorf("%s/%s: here %v, Go %v", nw, s, got, err)
			}
			if got := LocalAddrOK(nw + "/" + s); got != (err == nil) {
				t.Errorf("LocalAddrOK(%s/%s) = %v, Go %v", nw, s, got, err)
			}
		}
	}
}

// T-1046 review round 2: every row of the table is checked against Caddy
// itself. Skipped when no caddy binary is on PATH.
func TestLocalAddrOKAgreesWithCaddy(t *testing.T) {
	bin, err := exec.LookPath("caddy")
	if err != nil {
		t.Skip("no caddy binary on PATH")
	}
	dir := t.TempDir()
	caddyAccepts := func(v string) (bool, string) {
		cfg := map[string]any{
			"admin": map[string]any{"disabled": true},
			"apps": map[string]any{"http": map[string]any{"servers": map[string]any{"s": map[string]any{
				"listen":          []any{"127.0.0.1:18446"},
				"automatic_https": map[string]any{"disable": true},
				"routes": []any{map[string]any{"handle": []any{map[string]any{
					"handler":   "reverse_proxy",
					"upstreams": []any{map[string]any{"dial": "127.0.0.1:9"}},
					"transport": map[string]any{"protocol": "http", "local_address": v},
				}}}},
			}}}},
		}
		b, _ := json.Marshal(cfg)
		f := filepath.Join(dir, "c.json")
		if err := os.WriteFile(f, b, 0o600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cmd := exec.Command(bin, "validate", "--config", f)
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		return err == nil, out.String()
	}
	for _, r := range localAddrRows {
		here := LocalAddrOK(r.value)
		if n, has := LocalAddrLookupName(r.value); has {
			here = ResolveLocalAddrName(n) == nil
		}
		field := len(RouteValueProblems(&models.ProxyHost{UpstreamLocalAddr: r.value})) == 0
		caddyOK, out := caddyAccepts(r.value)
		t.Logf("%-26q caddy=%-5v caddyui=%-5v save=%v", r.value, caddyOK, here, field)
		if here != caddyOK || field != caddyOK {
			t.Errorf("%q: Caddy accepts=%v, CaddyUI check=%v, field save=%v\n%s", r.value, caddyOK, here, field, lastLine(out))
		}
	}
	for _, v := range localAddrStricter {
		if ok, out := caddyAccepts(v); !ok {
			t.Errorf("%q: listed as accepted by Caddy, but it refused it:\n%s", v, lastLine(out))
		}
	}
}

func lastLine(s string) string {
	lines := bytes.Split(bytes.TrimSpace([]byte(s)), []byte("\n"))
	return string(lines[len(lines)-1])
}
