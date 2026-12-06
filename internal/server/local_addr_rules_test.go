package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1086: with Additional Upstream Rules, the host's own reverse_proxy is
// the one the field's local_address is noted for and the one an Advanced
// reverse_proxy block merges into, not the first rule's.
func TestAdvancedMergeAndNotesWithUpstreamRules(t *testing.T) {
	f := newLAAdv(t)
	rules := `[{"path":"/push/*","scheme":"https","host":"10.0.0.21","port":7867},{"path":"/app/*","scheme":"http","host":"10.0.0.22","port":23000}]`
	withRules := func(p models.ProxyHost) models.ProxyHost {
		p.AdditionalUpstreamRules = rules
		return p
	}
	a := withRules(f.host(f.admin, "rules.example.test", "nx-field.test", ""))
	f.build(a)
	if got := f.notes("local_address_skipped"); len(got) != 1 || got[0] != "proxy host rules.example.test: deployed without its Upstream Local Address, the host name does not resolve" {
		t.Fatalf("notes = %q", got)
	}

	b := withRules(f.host(f.admin, "merge.example.test", "", `[{"handler":"reverse_proxy","flush_interval":-1,"transport":{"protocol":"http","read_timeout":30000000000}}]`))
	var rs []map[string]any
	if err := json.Unmarshal([]byte(f.build(b)), &rs); err != nil || len(rs) != 1 {
		t.Fatalf("routes: %v", err)
	}
	var own map[string]any
	var ruleProxies []map[string]any
	for _, h := range rs[0]["handle"].([]any) {
		hm := h.(map[string]any)
		switch hm["handler"] {
		case "reverse_proxy":
			own = hm
		case "subroute":
			for _, r := range hm["routes"].([]any) {
				for _, sh := range r.(map[string]any)["handle"].([]any) {
					if shm := sh.(map[string]any); shm["handler"] == "reverse_proxy" {
						ruleProxies = append(ruleProxies, shm)
					}
				}
			}
		}
	}
	if own == nil || own["flush_interval"] != float64(-1) || deployedJSON(own["upstreams"]) != `[[{"dial":"10.0.0.5:8080"}]]` {
		t.Fatalf("host's own reverse_proxy did not get the Advanced block: %s", deployedJSON(own))
	}
	if len(ruleProxies) != 2 {
		t.Fatalf("rule proxies: %d", len(ruleProxies))
	}
	for _, rp := range ruleProxies {
		if _, ok := rp["flush_interval"]; ok {
			t.Fatalf("an Additional Upstream Rule's proxy got the Advanced block: %s", deployedJSON(rp))
		}
		if strings.Contains(deployedJSON(rp), "read_timeout") {
			t.Fatalf("an Additional Upstream Rule's transport got the Advanced block: %s", deployedJSON(rp))
		}
	}
	if !strings.Contains(deployedJSON(ruleProxies[0]), `"insecure_skip_verify":true`) {
		t.Fatalf("the https rule lost its own transport: %s", deployedJSON(ruleProxies[0]))
	}
}
