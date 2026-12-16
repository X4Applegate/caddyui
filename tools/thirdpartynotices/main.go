// Command thirdpartynotices writes THIRD_PARTY_NOTICES for a Go binary and
// enforces CaddyUI's third-party license policy (T-1402).
//
// It reads the module list embedded in the built binary (what `go version -m`
// prints), so the notices cannot drift from what ships. Each module's license,
// notice and patents files are read from the module cache; the Go standard
// library's from GOROOT.
//
// The policy fails the build when a linked module has no license file and is
// not on the known-unlicensed list in policy.txt, or when any license other
// than a permissive one or MPL-2.0 appears (GPL, AGPL, LGPL, SSPL, BUSL, ...),
// or when license text cannot be recognised. On failure nothing is written.
//
//	thirdpartynotices -binary ./caddyui -o THIRD_PARTY_NOTICES
package main

import (
	"bytes"
	"debug/buildinfo"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "thirdpartynotices:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	fl := flag.NewFlagSet("thirdpartynotices", flag.ContinueOnError)
	fl.SetOutput(stderr)
	binary := fl.String("binary", "", "Go binary to describe (required)")
	out := fl.String("o", "", "write the notices here (default stdout)")
	name := fl.String("name", "", "program name in the header (default: the binary's file name)")
	modcache := fl.String("modcache", "", "module cache (default: go env GOMODCACHE)")
	goroot := fl.String("goroot", "", "Go root holding LICENSE and PATENTS (default: go env GOROOT)")
	self := fl.String("self", "github.com/X4Applegate/caddyui", "module path prefix that is CaddyUI's own code")
	policyFile := fl.String("policy", "", "policy file (default: the embedded policy.txt)")
	extraFile := fl.String("extra", "", "text appended verbatim as \"Other files in this image\" (non-Go content an image ships)")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if *binary == "" || fl.NArg() != 0 {
		fl.Usage()
		return errors.New("-binary is required")
	}

	info, err := buildinfo.ReadFile(*binary)
	if err != nil {
		return fmt.Errorf("reading build info from %s: %w", *binary, err)
	}
	if *name == "" {
		*name = filepath.Base(*binary)
	}
	if *modcache == "" {
		if *modcache, err = goEnv("GOMODCACHE"); err != nil {
			return err
		}
	}
	if *goroot == "" {
		if *goroot, err = goEnv("GOROOT"); err != nil {
			return err
		}
	}
	policyText := defaultPolicy
	if *policyFile != "" {
		raw, err := os.ReadFile(*policyFile)
		if err != nil {
			return err
		}
		policyText = string(raw)
	}
	pol, err := ParsePolicy(policyText)
	if err != nil {
		return err
	}

	golic := GoLicense{Version: info.GoVersion}
	lic, err := os.ReadFile(filepath.Join(*goroot, "LICENSE"))
	if err != nil {
		return fmt.Errorf("Go standard library license: %w", err)
	}
	golic.License = string(lic)
	if pat, err := os.ReadFile(filepath.Join(*goroot, "PATENTS")); err == nil {
		golic.Patents = string(pat)
	}

	var extra string
	if *extraFile != "" {
		raw, err := os.ReadFile(*extraFile)
		if err != nil {
			return err
		}
		extra = string(raw)
	}

	mods := Collect(info, *modcache, *self, pol)
	summarize(stderr, *name, info.GoVersion, mods)
	if probs := Problems(mods); len(probs) > 0 {
		for _, p := range probs {
			fmt.Fprintln(stderr, "  FAIL", p)
		}
		return fmt.Errorf("%w: %d problem(s) in %s; nothing written", ErrProblems, len(probs), *binary)
	}

	var buf bytes.Buffer
	if err := Render(&buf, *name, golic, mods, extra); err != nil {
		return err
	}
	if *out == "" {
		_, err = stdout.Write(buf.Bytes())
		return err
	}
	return os.WriteFile(*out, buf.Bytes(), 0o644)
}

func goEnv(key string) (string, error) {
	o, err := exec.Command("go", "env", key).Output()
	if err != nil {
		return "", fmt.Errorf("go env %s: %w (pass -%s)", key, err, strings.ToLower(strings.TrimPrefix(key, "GO")))
	}
	v := strings.TrimSpace(string(o))
	if v == "" {
		return "", fmt.Errorf("go env %s is empty", key)
	}
	return v, nil
}

func summarize(w io.Writer, name, goVersion string, mods []*Module) {
	counts := map[string]int{}
	n := 0
	for _, m := range mods {
		if m.Self {
			continue
		}
		n++
		counts[licenseLabel(m)]++
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s %d", k, counts[k]))
	}
	fmt.Fprintf(w, "thirdpartynotices: %s (%s): %d third-party modules: %s\n", name, goVersion, n, strings.Join(parts, "; "))
}
