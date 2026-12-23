// SPDX-License-Identifier: Apache-2.0

package caddy

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestConditionalConfigWrite(t *testing.T) {
	const tag = `"/config/ 42"`
	writes := 0
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/config/" {
			t.Errorf("wrong endpoint %v", r.URL)
			w.WriteHeader(404)
			return
		}
		if r.Method == "GET" {
			w.Header().Set("ETag", tag)
			w.Write([]byte("{}"))
			return
		}
		writes++
		if r.Method != "POST" || r.Header.Get("If-Match") != tag {
			t.Error("missing precondition")
		}
		w.WriteHeader(http.StatusPreconditionFailed)
	}))
	defer api.Close()
	client := New(api.URL, "", "")
	cfg, _, version, err := client.FetchConfigVersion()
	if err != nil || version != tag {
		t.Fatalf("GET: %q, %v", version, err)
	}
	if err := client.ReplaceConfigIfMatch(cfg, ""); err == nil {
		t.Fatal("allowed a missing ETag")
	}
	if err := client.ReplaceConfigIfMatch(cfg, version); err != ErrConfigChanged || IsLoadRefusal(err) || writes != 1 {
		t.Fatalf("conflict: %v, writes: %d", err, writes)
	}
}
