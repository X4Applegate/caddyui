// SPDX-License-Identifier: Apache-2.0

package server

import (
	"runtime"
	"testing"
)

// verdictTB records how a check ends (Fatalf or Skipf) instead of ending
// the calling test.
type verdictTB struct {
	testing.TB
	failed, skipped bool
}

func (r *verdictTB) Helper()                  {}
func (r *verdictTB) Fatalf(string, ...any)    { r.failed = true; runtime.Goexit() }
func (r *verdictTB) Skipf(string, ...any)     { r.skipped = true; runtime.Goexit() }
func (r *verdictTB) Errorf(string, ...any)    { r.failed = true }
func (r *verdictTB) Logf(string, ...any)      {}
func (r *verdictTB) Setenv(key, value string) {}

// T-1089: TestRequestMatcherSetFieldsMatchCaddySource fails in CI when the
// Caddy image's plugin sources are not in the module cache (it skipped
// there, so the plugins were never checked in CI), and still skips on a
// developer's machine.
func TestCaddySourcesMissingFailsInCI(t *testing.T) {
	verdict := func(ci string) (failed, skipped bool) {
		t.Setenv("CI", ci)
		r := &verdictTB{TB: t}
		done := make(chan struct{})
		go func() {
			defer close(done)
			caddySourcesMissing(r, "/nowhere", []string{"github.com/mholt/caddy-ratelimit@v0.1.0"})
		}()
		<-done
		return r.failed, r.skipped
	}
	if f, s := verdict("true"); !f || s {
		t.Errorf("CI=true: failed=%v skipped=%v, want a failure", f, s)
	}
	if f, s := verdict(""); f || !s {
		t.Errorf("outside CI: failed=%v skipped=%v, want a skip", f, s)
	}
}
