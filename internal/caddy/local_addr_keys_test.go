package caddy

import (
	"encoding/json"
	"strings"
	"testing"
)

// T-1081: Caddy reads a local_address under any spelling encoding/json v1
// matches to the field ("Transport", "Local_Address", "local_addreſs" with
// U+017F), and refuses the whole config when the name does not resolve.
// LocalAddrRefs finds each, and the route loads once WithoutLocalAddrs
// leaves it out. "local-address" names no field: Caddy refuses it as an
// unknown field, and it is no local_address here either.
func TestLocalAddrKeySpellingsReadByCaddy(t *testing.T) {
	bin := imageCaddy(t)
	const nx = "nx-t1081.invalid"
	cases := []struct {
		name, json string
	}{
		{"exact", `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"127.0.0.1:9"}],"transport":{"protocol":"http","local_address":"` + nx + `"}}]}`},
		{"upper", `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"127.0.0.1:9"}],"Transport":{"protocol":"http","Local_Address":"` + nx + `"}}]}`},
		{"folded", `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"127.0.0.1:9"}],"TRANSPORT":{"protocol":"http","local_addreſs":"` + nx + `"}}]}`},
		{"nested", `{"HANDLE":[{"handler":"subroute","Routes":[{"Handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"127.0.0.1:9"}],"transport":{"protocol":"http","local_address":"` + nx + `"}}]}]}]}`},
		{"handle_response", `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"127.0.0.1:9"}],"Handle_Response":[{"ROUTES":[{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"127.0.0.1:10"}],"transport":{"protocol":"http","Local_address":"` + nx + `"}}]}]}]}]}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var route map[string]any
			if err := json.Unmarshal([]byte(c.json), &route); err != nil {
				t.Fatal(err)
			}
			if msg := caddyValidateRoute(t, bin, c.name, route); !strings.Contains(msg, nx) {
				t.Fatalf("caddy validate: %q, want a refusal naming %s (Caddy read the key)", msg, nx)
			}
			refs := LocalAddrRefs(route)
			if len(refs) != 1 || refs[0].Value != nx || !refs[0].HTTP {
				t.Fatalf("refs = %+v", refs)
			}
			if msg := caddyValidateRoute(t, bin, c.name+"-left-out", WithoutLocalAddrs(route, []bool{true})); msg != "" {
				t.Fatalf("caddy validate after leaving it out: %s", msg)
			}
		})
	}
	var dash map[string]any
	_ = json.Unmarshal([]byte(`{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"127.0.0.1:9"}],"transport":{"protocol":"http","local-address":"`+nx+`"}}]}`), &dash)
	if refs := LocalAddrRefs(dash); len(refs) != 0 {
		t.Fatalf("local-address read as local_address: %+v", refs)
	}
	if msg := caddyValidateRoute(t, bin, "dash", dash); !strings.Contains(msg, "unknown field") {
		t.Fatalf("caddy validate of local-address: %q", msg)
	}
}
