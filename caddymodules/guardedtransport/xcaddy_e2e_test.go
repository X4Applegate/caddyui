// SPDX-License-Identifier: Apache-2.0

package guardedtransport

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestXcaddyImageE2E runs scripts/guarded-transport-e2e.sh: a real xcaddy
// build of Dockerfile.caddy's full flag set (memory-capped container), then a
// hostname resolving to 127.0.0.1 must get 502 and be logged. It needs docker
// and several minutes, so it runs only with CADDYUI_XCADDY_E2E=1.
func TestXcaddyImageE2E(t *testing.T) {
	if os.Getenv("CADDYUI_XCADDY_E2E") != "1" {
		t.Skip("set CADDYUI_XCADDY_E2E=1 to build the image flag set with xcaddy in docker (slow); the in-process e2e above covers the module itself")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not available: " + err.Error())
	}
	root, _ := filepath.Abs("../..")
	cmd := exec.Command("bash", "scripts/guarded-transport-e2e.sh")
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 77 {
		t.Skip(string(out))
	}
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
