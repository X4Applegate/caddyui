// SPDX-License-Identifier: Apache-2.0

package guardedtransport

import (
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig"
	_ "github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
)

// ProbeCaddyfile must stay in step with guardedTransportProbeCaddyfile in
// CaddyUI's internal/caddy/guarded_transport.go: it is how CaddyUI detects
// this module.
const probeCaddyfile = ":65531 {\n\treverse_proxy 127.0.0.1:65532 {\n\t\ttransport caddyui_guarded {\n\t\t\tdial_timeout 1s\n\t\t}\n\t}\n}\n"

func TestCaddyfileProbeAdapts(t *testing.T) {
	out, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(probeCaddyfile), nil)
	if err != nil {
		t.Fatalf("probe did not adapt: %v", err)
	}
	if !strings.Contains(string(out), `"protocol":"caddyui_guarded"`) || !strings.Contains(string(out), `"dial_timeout":1000000000`) {
		t.Fatalf("adapted probe = %s", out)
	}
}
