package server

import (
	"strings"
	"testing"
)

// T-1085: a host that answers 503 for a while (its Advanced config cannot
// be applied) keeps its local-address state, so when the config applies
// again with the name still unresolvable no second skipped entry is
// written; once the name resolves, the restored entry is.
func TestLocalAddrStateKeptWhileHostAnswers503(t *testing.T) {
	f := newLAAdv(t)
	p := f.host(f.admin, "fail.example.test", "nx-field.test", `[{"handler":"headers","response":{"set":{"X-A":["1"]}}}]`)
	good := p.AdvancedConfig
	f.build(p)
	if n := len(f.notes("local_address_skipped")); n != 1 {
		t.Fatalf("skipped notes = %d, want 1", n)
	}
	p.AdvancedConfig = "header X-Case x-case-not-registered\n" // the adapter refuses it
	if out := f.build(p); !strings.Contains(out, "503 Service Unavailable") {
		t.Fatalf("host not answering 503: %s", out)
	}
	p.AdvancedConfig = good
	f.build(p)
	if n := len(f.notes("local_address_skipped")); n != 1 {
		t.Fatalf("skipped notes after a 503 period = %d, want 1", n)
	}
	f.mu.Lock()
	f.resolve["nx-field.test"] = true
	f.mu.Unlock()
	out := f.build(p)
	if !strings.Contains(out, `"local_address":"nx-field.test"`) {
		t.Fatalf("not restored: %s", out)
	}
	if got := f.notes("local_address_restored"); len(got) != 1 || got[0] != "proxy host fail.example.test: Upstream Local Address resolves again and is deployed" {
		t.Fatalf("restored notes = %q", got)
	}
}
