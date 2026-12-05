// SPDX-License-Identifier: Apache-2.0

package netclass

import "testing"

func TestIsLAN(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		// RFC 1918
		{"10.0.0.1", true}, {"10.255.255.255", true},
		{"172.16.0.1", true}, {"172.31.255.254", true}, {"172.15.255.255", false}, {"172.32.0.1", false},
		{"192.168.1.10", true}, {"192.169.0.1", false},
		// CGNAT 100.64/10
		{"100.64.0.1", true}, {"100.127.255.254", true}, {"100.63.255.255", false}, {"100.128.0.1", false},
		// loopback
		{"127.0.0.1", true}, {"127.8.9.10", true}, {"::1", true},
		// link-local
		{"169.254.10.20", true}, {"169.253.0.1", false}, {"fe80::1", true}, {"fe80::1%eth0", true}, {"febf::1", true}, {"fec0::1", false},
		// IPv6 ULA fc00::/7
		{"fc00::1", true}, {"fd12:3456::1", true}, {"fe00::1", false},
		// IPv4-mapped IPv6
		{"::ffff:10.1.2.3", true}, {"::ffff:192.168.0.5", true}, {"::ffff:100.64.1.1", true},
		{"::ffff:127.0.0.1", true}, {"::ffff:169.254.1.1", true}, {"::ffff:8.8.8.8", false},
		// host:port and brackets
		{"192.168.1.1:443", true}, {"[fd00::1]:8080", true}, {"[fd00::1]", true}, {"8.8.8.8:53", false},
		// WAN
		{"8.8.8.8", false}, {"1.1.1.1", false}, {"2606:4700::1111", false}, {"2001:db8::1", false},
		// garbage is WAN
		{"", false}, {"not-an-ip", false}, {"999.1.1.1", false},
	}
	for _, c := range cases {
		if got := IsLAN(c.ip); got != c.want {
			t.Errorf("IsLAN(%q) = %v, want %v", c.ip, got, c.want)
		}
	}
}

func TestParseFilter(t *testing.T) {
	for raw, want := range map[string]Filter{"lan": LAN, "LAN": LAN, " wan ": WAN, "": All, "all": All, "x": All} {
		if got := ParseFilter(raw); got != want {
			t.Errorf("ParseFilter(%q) = %v, want %v", raw, got, want)
		}
		if want != All && ParseFilter(want.String()) != want {
			t.Errorf("round trip %v", want)
		}
	}
}
