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
			if got := r.Header.Get("Accept-Encoding"); got != "identity" {
				t.Errorf("Accept-Encoding = %q, want identity", got)
			}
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

func TestConfigRefusalStatus(t *testing.T) {
	for _, tc := range []struct {
		status  int
		message string
		refused bool
	}{
		{500, "loading new config: invalid route", true},
		{500, "unrelated server error", false},
		{400, "malformed If-Match", false},
	} {
		api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, `{"error":"`+tc.message+`"}`, tc.status)
		}))
		err := New(api.URL, "", "").ReplaceConfigIfMatch(nil, `"/config/ 42"`)
		api.Close()
		if err == nil || IsLoadRefusal(err) != tc.refused {
			t.Errorf("%v: want refusal=%t", err, tc.refused)
		}
	}
}

// Caddy answers 400 to an If-Match it did not write itself, so such a tag
// must count as none.
func TestFetchConfigVersionIgnoresForeignETag(t *testing.T) {
	for sent, want := range map[string]string{
		`"/config/ 9e3d90c822bbe7f6"`:   `"/config/ 9e3d90c822bbe7f6"`,
		`W/"/config/ 9e3d90c822bbe7f6"`: "",
		`"9e3d90c822bbe7f6"`:            "",
		`"/config/ a b"`:                "",
		`"`:                             "",
		"":                              "",
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("ETag", sent)
			_, _ = w.Write([]byte("{}"))
		}))
		_, _, tag, err := New(srv.URL, "", "").FetchConfigVersion()
		srv.Close()
		if err != nil || tag != want {
			t.Errorf("ETag %s: got %q, %v, want %q", sent, tag, err, want)
		}
	}
}
