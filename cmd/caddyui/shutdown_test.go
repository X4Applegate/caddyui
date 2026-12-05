// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"strings"
	"testing"
)

// T-1042 item 4: queued guarded-transport retry syncs are cancelled on
// shutdown, before the HTTP server stops, so none starts against a closing
// database.
func TestShutdownStopsGuardedRetriesBeforeHTTPServer(t *testing.T) {
	b, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	stop := strings.Index(src, "srv.StopGuardedRetries()")
	shut := strings.Index(src, "httpSrv.Shutdown(")
	if stop < 0 {
		t.Fatal("main does not call srv.StopGuardedRetries() on shutdown")
	}
	if shut < 0 || stop > shut {
		t.Fatal("srv.StopGuardedRetries() must run before httpSrv.Shutdown")
	}
}
