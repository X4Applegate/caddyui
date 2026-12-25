// SPDX-License-Identifier: Apache-2.0

package cachetester

import (
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
)

func adapt(t *testing.T, option string) error {
	t.Helper()
	_, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte("{\n\t"+option+"\n}\n:65532 {\n\trespond \"ok\"\n}\n"), nil)
	return err
}

func TestOptionIsRecognised(t *testing.T) {
	if err := adapt(t, Option); err != nil {
		t.Errorf("the probe CaddyUI sends was refused: %v", err)
	}
	if err := adapt(t, Option+" x"); err == nil {
		t.Error("an argument was accepted")
	}
	// What CaddyUI reads as "this Caddy does not have it".
	if err := adapt(t, "caddyui_no_such_option"); err == nil || !strings.Contains(err.Error(), "unrecognized global option") {
		t.Errorf("unknown option: %v", err)
	}
}

func TestBringsHandlerAndStorage(t *testing.T) {
	for _, id := range []string{"http.handlers.cache", "storages.cache.otter"} {
		if _, err := caddy.GetModule(id); err != nil {
			t.Error(err)
		}
	}
}
