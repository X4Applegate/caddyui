// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/caddy"
)

func TestConditionalConfigWriteWithRealCaddy(t *testing.T) {
	bin := e2eCaddyBinary(t)
	dir := t.TempDir()
	addr := freeLocalAddr(t)
	original := map[string]any{"admin": map[string]any{"listen": addr}}
	raw, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	configFile := filepath.Join(dir, "caddy.json")
	if err := os.WriteFile(configFile, raw, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "run", "--config", configFile)
	cmd.Env = append(os.Environ(), "HOME="+dir, "XDG_DATA_HOME="+dir, "XDG_CONFIG_HOME="+dir)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })

	client := caddy.New("http://"+addr, "", "")
	deadline := time.Now().Add(5 * time.Second)
	var stale map[string]any
	var initialTag string
	for {
		stale, _, initialTag, err = client.FetchConfigVersion()
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Caddy did not start: %v", err)
		}
		time.Sleep(30 * time.Millisecond)
	}
	if initialTag == "" {
		t.Fatal("Caddy did not return an ETag")
	}

	// Simulate a separate writer changing the live config after our read.
	if err := client.LoadConfig(map[string]any{
		"admin": original["admin"],
		"apps":  map[string]any{"http": map[string]any{}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := client.ReplaceConfigIfMatch(stale, initialTag); !errors.Is(err, caddy.ErrConfigChanged) {
		t.Fatalf("stale write error = %v, want ErrConfigChanged", err)
	}
	live, _, currentTag, err := client.FetchConfigVersion()
	if err != nil {
		t.Fatal(err)
	}
	if currentTag == "" || currentTag == initialTag || live["apps"] == nil {
		t.Fatalf("concurrent change not retained: tag %q, config %v", currentTag, live)
	}

	// A new, explicit operation can use the current ETag.
	if err := client.ReplaceConfigIfMatch(original, currentTag); err != nil {
		t.Fatalf("current write: %v", err)
	}
	applied, _, _, err := client.FetchConfigVersion()
	if err != nil {
		t.Fatal(err)
	}
	if applied["apps"] != nil {
		t.Fatalf("explicit write was not applied: %v", applied)
	}
}
