// SPDX-License-Identifier: Apache-2.0

package guardedtransport

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/reverseproxy"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

func TestDeniedSet(t *testing.T) {
	extra, err := parsePrefixes([]string{"10.20.0.0/16", "203.0.113.7", "::ffff:198.51.100.0/120"})
	if err != nil {
		t.Fatal(err)
	}
	deny := append(append([]netip.Prefix{}, builtinDeny...), extra...)
	cases := []struct {
		ip   string
		want bool
	}{
		{"127.0.0.1", true},
		{"127.8.9.10", true},
		{"::1", true},
		{"::ffff:127.0.0.1", true}, // v4-mapped v6
		{"0.0.0.0", true},
		{"::", true},
		{"::ffff:0.0.0.0", true},
		{"0.1.2.3", true},
		{"169.254.169.254", true},
		{"::ffff:169.254.169.254", true},
		{"fe80::1", true},
		{"fe80::1%eth0", true},
		{"fd00:ec2::254", true},
		{"100.100.100.200", true},
		{"192.0.0.192", true},
		{"168.63.129.16", true},
		{"224.0.0.251", true},
		{"ff02::1", true},
		// extra CIDRs (deny_cidrs), e.g. the admin endpoint and a tenant range
		{"203.0.113.7", true},
		{"::ffff:203.0.113.7", true},
		{"10.20.5.5", true},
		{"198.51.100.9", true},
		// IPv6 forms that carry a denied IPv4 address (NAT64, 6to4, IPv4-compatible)
		{"64:ff9b::7f00:1", true},          // NAT64 127.0.0.1
		{"64:ff9b::169.254.169.254", true}, // NAT64 metadata
		{"64:ff9b::a14:505", true},         // NAT64 10.20.5.5 (deny_cidrs)
		{"64:ff9b::cb00:7107", true},       // NAT64 203.0.113.7 (deny_cidrs)
		{"2002:7f00:1::1", true},           // 6to4 127.0.0.1
		{"2002:a9fe:a9fe::", true},         // 6to4 169.254.169.254
		{"2002:6464:64c8::", true},         // 6to4 100.100.100.200 (Alibaba metadata)
		{"::127.0.0.1", true},              // IPv4-compatible 127.0.0.1
		{"::169.254.169.254", true},        // IPv4-compatible metadata
		{"::203.0.113.7", true},            // IPv4-compatible deny_cidrs
		// allowed
		{"64:ff9b::808:808", false}, // NAT64 8.8.8.8
		{"2002:808:808::1", false},  // 6to4 8.8.8.8
		{"::8.8.8.8", false},        // IPv4-compatible 8.8.8.8
		{"203.0.113.8", false},
		{"8.8.8.8", false},
		{"::ffff:8.8.8.8", false},
		{"2606:4700:4700::1111", false},
		{"10.21.0.1", false},    // private LAN outside deny_cidrs stays allowed, as at save time
		{"192.168.1.10", false}, // ditto
	}
	for _, c := range cases {
		a := netip.MustParseAddr(c.ip)
		if got := Denied(a, deny); got != c.want {
			t.Errorf("Denied(%s) = %v, want %v", c.ip, got, c.want)
		}
	}
	if !Denied(netip.Addr{}, deny) {
		t.Error("an invalid address must be denied")
	}
}

func TestParsePrefixesRejectsJunk(t *testing.T) {
	for _, s := range []string{"nope", "10.0.0.0/99", "localhost"} {
		if _, err := parsePrefixes([]string{s}); err == nil {
			t.Errorf("parsePrefixes(%q) accepted junk", s)
		}
	}
}

func provisionCtx(t *testing.T) caddy.Context {
	t.Helper()
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	t.Cleanup(cancel)
	return ctx
}

func TestProvisionRefusesUnguardablePaths(t *testing.T) {
	cases := map[string]Transport{
		"proxy_protocol": {HTTPTransport: reverseproxy.HTTPTransport{ProxyProtocol: "v2"}},
		"placeholder SNI": {HTTPTransport: reverseproxy.HTTPTransport{
			TLS: &reverseproxy.TLSConfig{ServerName: "{http.request.host}"}}},
		"http3":          {HTTPTransport: reverseproxy.HTTPTransport{Versions: []string{"3"}}},
		"bad deny_cidrs": {DenyCIDRs: []string{"not-a-cidr"}},
	}
	for name, tr := range cases {
		tr := tr
		if err := tr.Provision(provisionCtx(t)); err == nil {
			t.Errorf("%s: Provision succeeded, want refusal", name)
		}
	}
}

func TestProvisionWrapsDialContext(t *testing.T) {
	tr := &Transport{HTTPTransport: reverseproxy.HTTPTransport{
		TLS:      &reverseproxy.TLSConfig{ServerName: "example.com"},
		Versions: []string{"1.1", "2"},
	}}
	if err := tr.Provision(provisionCtx(t)); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 64)
		n, _ := c.Read(buf)
		accepted <- buf[:n]
		c.Close()
	}()
	_, err = tr.Transport.DialContext(context.Background(), "tcp", ln.Addr().String())
	var de reverseproxy.DialError
	if err == nil || !errors.As(err, &de) {
		t.Fatalf("dial to loopback: err=%v, want a DialError refusal", err)
	}
	select {
	case b := <-accepted:
		if len(b) != 0 {
			t.Fatalf("peer received %d bytes before the refusal, want 0", len(b))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("listener never saw the connection")
	}
}

type fakeConn struct {
	net.Conn
	remote net.Addr
	closed bool
}

func (f *fakeConn) RemoteAddr() net.Addr { return f.remote }
func (f *fakeConn) Close() error         { f.closed = true; return nil }

func TestGuardDecisionsAndLog(t *testing.T) {
	core, logs := observer.New(zapcore.InfoLevel)
	extra, _ := parsePrefixes([]string{"198.51.100.5"})
	tr := &Transport{deny: append(append([]netip.Prefix{}, builtinDeny...), extra...), logger: zap.New(core)}
	try := func(remote net.Addr) (*fakeConn, error) {
		fc := &fakeConn{remote: remote}
		g := tr.guard(func(context.Context, string, string) (net.Conn, error) { return fc, nil })
		_, err := g(context.Background(), "tcp", "rebind.example:80")
		return fc, err
	}
	for _, ip := range []string{"8.8.8.8", "2606:4700:4700::1111", "192.168.1.2"} {
		fc, err := try(&net.TCPAddr{IP: net.ParseIP(ip), Port: 80})
		if err != nil || fc.closed {
			t.Errorf("%s: err=%v closed=%v, want allowed", ip, err, fc.closed)
		}
	}
	for _, ip := range []string{"127.0.0.1", "::ffff:127.0.0.1", "::1", "0.0.0.0", "::", "169.254.169.254", "198.51.100.5"} {
		fc, err := try(&net.TCPAddr{IP: net.ParseIP(ip), Port: 80})
		if err == nil || !fc.closed {
			t.Errorf("%s: err=%v closed=%v, want refused and closed", ip, err, fc.closed)
		}
	}
	// Not an IP connection (unix socket): refused.
	if fc, err := try(&net.UnixAddr{Name: "/run/x.sock", Net: "unix"}); err == nil || !fc.closed {
		t.Errorf("unix peer: err=%v closed=%v, want refused", err, fc.closed)
	}
	if logs.Len() == 0 {
		t.Fatal("no log entry for a refused dial")
	}
	e := logs.All()[0]
	if e.Level != zapcore.ErrorLevel || !strings.Contains(e.Message, "refused") {
		t.Errorf("log entry = %v %q", e.Level, e.Message)
	}
	f := e.ContextMap()
	if f["upstream"] != "rebind.example:80" || f["peer_ip"] != "127.0.0.1" {
		t.Errorf("log fields = %v", f)
	}
}

func TestEmbeddedIPv4(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"64:ff9b::7f00:1", []string{"127.0.0.1"}},
		{"64:ff9b::c000:2c0", []string{"192.0.2.192"}},
		{"2002:c000:201::1", []string{"192.0.2.1"}},
		{"::10.1.2.3", []string{"10.1.2.3"}},
		// T-0976 review round 2 (F5): SIIT IPv4-translated.
		{"::ffff:0:7f00:1", []string{"127.0.0.1"}},
		{"::ffff:0:a9fe:a9fe", []string{"169.254.169.254"}},
		// Local-use NAT64 64:ff9b:1::/48: every RFC 6052 layout.
		{"64:ff9b:1::7f00:1", []string{"127.0.0.1"}},
		{"64:ff9b:1:7f00:0:100::", []string{"127.0.0.1", "0.0.0.0"}},
		{"64:ff9b:1::a9:fea9:fe00:0", []string{"169.254.169.254", "254.0.0.0"}},
		{"2606:4700:4700::1111", nil},
		{"64:ff9b:2::7f00:1", nil}, // outside the local-use /48
		{"::ffff:127.0.0.1", nil},  // IPv4-mapped is handled by Unmap, not here
		{"127.0.0.1", nil},
	}
	for _, c := range cases {
		var got []string
		for _, a := range EmbeddedIPv4s(netip.MustParseAddr(c.in)) {
			got = append(got, a.String())
		}
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("EmbeddedIPv4s(%s) = %v, want %v", c.in, got, c.want)
		}
	}
}

// T-0976 review round 2 (F5), from the security review's PoC
// (/tmp/t0976-sr/zz_sr_mod_test.go): every IPv6 form that carries a denied
// IPv4 address is denied; Teredo and ISATAP are documented out of scope.
func TestDeniedEmbeddedForms(t *testing.T) {
	deny := mustPrefixes("10.9.8.7/32")
	for _, s := range []string{
		"::1", "::", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "::127.0.0.1",
		"64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "2002:7f00:1::1", "2002:a9fe:a9fe::",
		"::ffff:0:7f00:1",           // SIIT IPv4-translated
		"::ffff:0:a9fe:a9fe",        // SIIT, metadata
		"::ffff:0:a09:807",          // SIIT, a deny_cidrs address
		"64:ff9b:1::7f00:1",         // local-use NAT64, /96 layout
		"64:ff9b:1:7f00:0:100::",    // local-use NAT64, /48 layout (127.0.0.1)
		"64:ff9b:1::a9:fea9:fe00:0", // local-use NAT64, /64 layout (169.254.169.254)
		"64:ff9b:1::a09:807",        // local-use NAT64, a deny_cidrs address
		"fe80::1%eth0",
	} {
		if !Denied(netip.MustParseAddr(s), deny) {
			t.Errorf("Denied(%s) = false, want true", s)
		}
	}
	for _, s := range []string{
		"8.8.8.8", "2606:4700::1111", "::ffff:0:808:808", "64:ff9b:1::808:808", "64:ff9b:2::7f00:1",
		// Out of scope (documented): Teredo, ISATAP.
		"2001:0:4136:e378:8000:63bf:80ff:fffe", "2001:db8::5efe:7f00:1",
	} {
		if Denied(netip.MustParseAddr(s), deny) {
			t.Errorf("Denied(%s) = true, want false", s)
		}
	}
}
