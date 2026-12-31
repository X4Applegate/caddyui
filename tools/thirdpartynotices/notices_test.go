package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
)

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// writeModule puts files into a fake module cache at path@version.
func writeModule(t *testing.T, modcache, path, version string, files map[string]string) {
	t.Helper()
	dir := moduleDir(modcache, path, version)
	for name, text := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func sha(text string) string {
	sum := sha256.Sum256([]byte(text))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func mustPolicy(t *testing.T, text string) *Policy {
	t.Helper()
	p, err := ParsePolicy(text)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func dep(path, version string) *debug.Module { return &debug.Module{Path: path, Version: version} }

func find(mods []*Module, path string) *Module {
	for _, m := range mods {
		if m.Path == path {
			return m
		}
	}
	return nil
}

func problemsFor(probs []string, path string) []string {
	var out []string
	for _, p := range probs {
		if strings.HasPrefix(p, path+" ") {
			out = append(out, p)
		}
	}
	return out
}

func TestEmbeddedPolicyParses(t *testing.T) {
	p := mustPolicy(t, defaultPolicy)
	for path, url := range map[string]string{
		"github.com/caddy-dns/digitalocean": "https://github.com/caddy-dns/digitalocean/issues/19",
		"github.com/caddy-dns/namecheap":    "https://github.com/caddy-dns/namecheap/issues/22",
		"github.com/hslatman/ipstore":       "https://github.com/hslatman/ipstore/issues/11",
	} {
		e := p.Unlicensed[path]
		if e == nil || e.IssueURL != url {
			t.Errorf("known-unlicensed %s: got %+v, want issue %s", path, e, url)
		}
	}
	if len(p.Unlicensed) != 3 {
		t.Errorf("known-unlicensed list has %d entries, want exactly the 3 reviewed ones", len(p.Unlicensed))
	}
}

func TestParsePolicyRejects(t *testing.T) {
	const h = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	for name, text := range map[string]string{
		"unknown directive":        "allow github.com/x/y MIT",
		"GPL review":               "license-file github.com/x/y LICENSE " + h + " GPL-3.0 because",
		"AGPL review":              "license-file github.com/x/y LICENSE " + h + " MIT,AGPL-3.0 because",
		"LGPL review":              "license-file github.com/x/y LICENSE " + h + " LGPL-2.1 because",
		"SSPL review":              "license-file github.com/x/y LICENSE " + h + " SSPL-1.0 because",
		"BUSL review":              "license-file github.com/x/y LICENSE " + h + " BUSL-1.1 because",
		"EPL review":               "license-file github.com/x/y LICENSE " + h + " EPL-2.0 weak copyleft is not admissible",
		"CDDL review":              "license-file github.com/x/y LICENSE " + h + " CDDL-1.0 because",
		"proprietary review":       "license-file github.com/x/y LICENSE " + h + " Proprietary-Custom because",
		"review without sha256":    "license-file github.com/x/y LICENSE MIT because",
		"review with short sha256": "license-file github.com/x/y LICENSE sha256:abc MIT because",
		"review no reason":         "license-file github.com/x/y LICENSE " + h + " MIT",
		"ignore without sha256":    "ignore-file github.com/x/y a/LICENSE logo only",
		"ignore no reason":         "ignore-file github.com/x/y a/LICENSE " + h,
		"duplicate ignore":         "ignore-file a/b x/L " + h + " r\nignore-file a/b x/L " + h + " r",
		"review and ignore":        "ignore-file a/b L " + h + " r\nlicense-file a/b L " + h + " MIT r",
		"duplicate review":         "license-file a/b LICENSE " + h + " MIT r\nlicense-file a/b LICENSE " + h + " MIT r",
		"plain http issue":         "unlicensed github.com/x/y http://example.com/1",
		"unlicensed no url":        "unlicensed github.com/x/y",
		"duplicate unlicensed":     "unlicensed github.com/x/y https://e.com/1\nunlicensed github.com/x/y https://e.com/2",
		"old module override":      "license github.com/x/y MIT because",
	} {
		if _, err := ParsePolicy(text); err == nil {
			t.Errorf("%s: policy accepted, want an error", name)
		}
	}
	// Review-only grants are admissible.
	mustPolicy(t, "license-file a/b F "+h+" OFL-1.1,Unicode-3.0,WTFPL,LicenseRef-Public-Domain,MIT fonts")
}

func TestFileKind(t *testing.T) {
	for name, want := range map[string]string{
		"LICENSE": "license", "LICENSE.txt": "license", "LICENSE.md": "license",
		"License": "license", "LICENCE": "license", "LICENSE-MIT": "license",
		"LICENSE-APACHE": "license", "MIT-LICENSE": "license", "COPYING": "license",
		"COPYRIGHT": "license", "UNLICENSE": "license", "LICENSE-3RD-PARTY.md": "license",
		"NOTICE": "notice", "NOTICE.txt": "notice", "PATENTS": "patents",
		"license.go": "", "licenses.json": "", "license_test.go": "", "README.md": "",
		"licensecheck.go": "", "notices.go": "",
		"COPYING3": "license", "COPYING.LESSER": "license", "gpl-3.0.txt": "license",
		"LGPL.txt": "license", "agpl-3.0.md": "license", "MPL-2.0.txt": "license",
		"LICENSES/GPL-3.0-or-later.txt": "license", "sub/LICENSES/MIT.txt": "license",
		"LICENSES/helper.go": "", "licenses/MIT.lre": "", "mplayer.go": "", "gpl.go": "",
	} {
		if got := fileKind(name); got != want {
			t.Errorf("fileKind(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestURLs(t *testing.T) {
	if got, want := moduleDir("/c", "github.com/BurntSushi/toml", "v1.6.0"), filepath.FromSlash("/c/github.com/!burnt!sushi/toml@v1.6.0"); got != want {
		t.Errorf("moduleDir = %s, want %s", got, want)
	}
	if got, want := ProxyZipURL("github.com/Masterminds/semver/v3", "v3.5.0"), "https://proxy.golang.org/github.com/!masterminds/semver/v3/@v/v3.5.0.zip"; got != want {
		t.Errorf("ProxyZipURL = %s, want %s", got, want)
	}
	for _, c := range []struct{ path, version, want string }{
		{"github.com/go-sql-driver/mysql", "v1.11.0", "https://github.com/go-sql-driver/mysql/tree/v1.11.0"},
		{"github.com/hashicorp/go-retryablehttp", "v0.7.8", "https://github.com/hashicorp/go-retryablehttp/tree/v0.7.8"},
		{"github.com/a/b/v2", "v2.1.0", "https://github.com/a/b/tree/v2.1.0"},
		{"github.com/caddy-dns/digitalocean", "v0.0.0-20250606074528-04bde2867106", "https://github.com/caddy-dns/digitalocean/tree/04bde2867106"},
		{"github.com/a/b", "v1.2.4-0.20261105213751-6d5a251fbe01", "https://github.com/a/b/tree/6d5a251fbe01"},
		{"github.com/a/b", "v2.0.0+incompatible", "https://github.com/a/b/tree/v2.0.0"},
		{"github.com/aws/aws-sdk-go-v2/service/route53", "v1.59.4", ""}, // subdirectory module: proxy link only
		{"golang.org/x/net", "v0.64.0", ""},
	} {
		if got := RepoURL(c.path, c.version); got != c.want {
			t.Errorf("RepoURL(%s, %s) = %q, want %q", c.path, c.version, got, c.want)
		}
	}
}

// TestPolicy drives Collect over a fake module cache covering every rule.
func TestPolicy(t *testing.T) {
	mc := t.TempDir()
	mit, mpl, gpl := fixture(t, "MIT.txt"), fixture(t, "MPL-2.0.txt"), fixture(t, "GPL-3.0.txt")
	agpl, lgpl, apache := fixture(t, "AGPL-3.0.txt"), fixture(t, "LGPL-2.1.txt"), fixture(t, "Apache-2.0.txt")
	busl := "Business Source License 1.1\n\nLicensor: Example Corp\nLicensed Work: Example\nAdditional Use Grant: None\nChange Date: 2030-01-01\n"
	sspl := "Server Side Public License\nVERSION 1, OCTOBER 16, 2018\n\nCopyright Example\n"
	custom := "Copyright Example. You may use this software only on Tuesdays.\n"

	writeModule(t, mc, "example.com/mit", "v1.0.0", map[string]string{"LICENSE": mit, "x.go": "package x"})
	writeModule(t, mc, "github.com/ex/mpl", "v1.2.3", map[string]string{"LICENSE": mpl})
	writeModule(t, mc, "example.com/apache", "v2.0.0", map[string]string{"LICENSE": apache, "NOTICE": "Example notice line\n"})
	writeModule(t, mc, "example.com/gpl", "v1.0.0", map[string]string{"COPYING": gpl})
	writeModule(t, mc, "example.com/agpl", "v1.0.0", map[string]string{"LICENSE": agpl})
	writeModule(t, mc, "example.com/lgpl", "v1.0.0", map[string]string{"LICENSE": lgpl})
	writeModule(t, mc, "example.com/busl", "v1.0.0", map[string]string{"LICENSE": busl})
	writeModule(t, mc, "example.com/sspl", "v1.0.0", map[string]string{"LICENSE": sspl})
	writeModule(t, mc, "example.com/custom", "v1.0.0", map[string]string{"LICENSE": custom})
	// MIT plus an extra condition: the classifier sees MIT but not all of
	// the text, so a person has to read the rest.
	writeModule(t, mc, "example.com/mitplus", "v1.0.0", map[string]string{"LICENSE": mit + "\n" + strings.Repeat("Additional condition: this software may not be used by any organisation with more than ten employees without a separate written agreement. ", 6)})
	writeModule(t, mc, "example.com/none", "v1.0.0", map[string]string{"x.go": "package x"})
	writeModule(t, mc, "example.com/knownnone", "v1.0.0", map[string]string{"x.go": "package x"})
	writeModule(t, mc, "example.com/nowlicensed", "v1.0.0", map[string]string{"LICENSE": mit})
	// Nested licenses: fixtures and examples are never linked and are skipped;
	// a package directory is linked and is checked.
	writeModule(t, mc, "example.com/nested", "v1.0.0", map[string]string{
		"LICENSE": mit, "testdata/LICENSE": gpl, "node_modules/x/LICENSE": gpl,
		".github/LICENSE": gpl, "_tools/LICENSE": gpl, "vendor/x/LICENSE": gpl,
	})
	writeModule(t, mc, "example.com/nestedgpl", "v1.0.0", map[string]string{
		"LICENSE": mit, "internal/vendored/LICENSE": gpl,
	})
	// docs/ and examples/ can hold linked packages, so they are scanned.
	writeModule(t, mc, "example.com/docsgpl", "v1.0.0", map[string]string{"LICENSE": mit, "docs/LICENSE": gpl})
	// Licenses under other names and places.
	writeModule(t, mc, "example.com/reuse", "v1.0.0", map[string]string{"LICENSE": mit, "LICENSES/GPL-3.0-or-later.txt": gpl})
	writeModule(t, mc, "example.com/copying3", "v1.0.0", map[string]string{"LICENSE": mit, "COPYING3": gpl})
	writeModule(t, mc, "example.com/noticegpl", "v1.0.0", map[string]string{"LICENSE": apache, "NOTICE": gpl})
	// Restrictions bolted onto a recognised license (T-1402 review).
	writeModule(t, mc, "example.com/mitnc", "v1.0.0", map[string]string{"LICENSE": mit + "\nThe Software may not be used for commercial purposes without a separate license.\n"})
	writeModule(t, mc, "example.com/commonsclause", "v1.0.0", map[string]string{"LICENSE": apache + "\n\"Commons Clause\" License Condition v1.0\n\nThe Software is provided to you by the Licensor under the License, as defined below, subject to the following condition.\n\nWithout limiting other conditions in the License, the grant of rights under the License will not include, and the License does not grant to you, the right to Sell the Software.\n"})
	// The round-2 review's rider: 115 characters and no trigger word but
	// "commercial"; and one without it at all, caught by the length limit.
	writeModule(t, mc, "example.com/paidrider", "v1.0.0", map[string]string{"LICENSE": mit + "\nAny use by a company requires a separate written agreement and fee from the author, renewed every year.\n"})
	writeModule(t, mc, "example.com/personaluse", "v1.0.0", map[string]string{"LICENSE": mit + "\nPersonal use only.\n"})
	// A non-allowed license in a NOTICE file fails like one in LICENSE.
	writeModule(t, mc, "example.com/noticeart", "v1.0.0", map[string]string{"LICENSE": mit, "NOTICE": fixture(t, "Artistic.txt")})
	// Many short "(c) <year> ..." lines cannot carry a rider past the cap.
	writeModule(t, mc, "example.com/manycopyright", "v1.0.0", map[string]string{"LICENSE": strings.Repeat("(c) 2024 Example. Each copy you make must be reported to the author within days.\n", 12) + "\n" + mit})
	// Round 3: riders inside a template's wildcard span, wrapped phrases.
	apacheNC := strings.Replace(apache, "Copyright [yyyy] [name of copyright owner]", "Copyright 2020 Foo, Inc. Free for non-commercial use only.", 1)
	if apacheNC == apache {
		t.Fatal("Apache fixture has no appendix copyright line to fill in")
	}
	writeModule(t, mc, "example.com/apachenc", "v1.0.0", map[string]string{"LICENSE": apacheNC})
	writeModule(t, mc, "example.com/apacheheader", "v1.0.0", map[string]string{"LICENSE": "Copyright 2024 Acme\n\nLicensed under the Apache License, Version 2.0 (the \"License\");\nyou may not use this for commercial purposes except in compliance with the License.\nYou may obtain a copy of the License at\n\n    http://www.apache.org/licenses/LICENSE-2.0\n\nUnless required by applicable law or agreed to in writing, software\ndistributed under the License is distributed on an \"AS IS\" BASIS,\nWITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.\nSee the License for the specific language governing permissions and\nlimitations under the License.\n"})
	writeModule(t, mc, "example.com/wrappedgpl", "v1.0.0", map[string]string{"LICENSE": apache + "\nPortions of this software are licensed under the GNU General\nPublic License version 3.\n"})
	writeModule(t, mc, "example.com/wrappedpersonal", "v1.0.0", map[string]string{"LICENSE": mit + "\nFor personal\nuse only.\n"})
	writeModule(t, mc, "example.com/spacedpersonal", "v1.0.0", map[string]string{"LICENSE": mit + "\nFor personal  use only.\n"})
	// A restriction on a copyright line is still read.
	writeModule(t, mc, "example.com/copyrightnc", "v1.0.0", map[string]string{"LICENSE": "Copyright (c) 2024 Example. Not for commercial use.\n\n" + mit})
	writeModule(t, mc, "example.com/longcopyright", "v1.0.0", map[string]string{"LICENSE": "Copyright (c) 2024 Example; " + strings.Repeat("you must also pay the authors a fee for each copy you distribute and ", 4) + "\n\n" + mit})
	writeModule(t, mc, "example.com/gplportion", "v1.0.0", map[string]string{"LICENSE": apache + "\nPortions of this software are licensed under the GNU General Public License v3, see https://www.gnu.org/licenses/gpl-3.0.html\n"})
	writeModule(t, mc, "example.com/spdxtag", "v1.0.0", map[string]string{"LICENSE": mit + "\nSPDX-License-Identifier: MIT OR GPL-2.0-or-later\n"})
	writeModule(t, mc, "example.com/big", "v1.0.0", map[string]string{"LICENSE": strings.Repeat(mit, (maxFileSize/len(mit))+1)})
	// Pins: a review or ignore line lapses when the file changes, and an
	// ignored file is still checked for denied licenses.
	writeModule(t, mc, "example.com/changed", "v1.0.0", map[string]string{"COPYRIGHT": "All rights reserved. No redistribution.\n"})
	writeModule(t, mc, "example.com/ignoredgpl", "v1.0.0", map[string]string{"LICENSE": gpl})
	writeModule(t, mc, "example.com/stale", "v1.0.0", map[string]string{"LICENSE": mit})
	// A reviewed file admits what the review names, nothing more.
	writeModule(t, mc, "example.com/reviewed", "v1.0.0", map[string]string{"LICENSE": custom, "font/LICENSE": mit})
	writeModule(t, mc, "example.com/reviewedgpl", "v1.0.0", map[string]string{"LICENSE": mit + "\n\n" + gpl})
	writeModule(t, mc, "example.com/ignored", "v1.0.0", map[string]string{"LICENSE": mit, "assets/LICENSE.md": custom})
	// Replacement: the replacement's source is what ships and is read.
	writeModule(t, mc, "example.com/repl", "v1.1.0", map[string]string{"LICENSE": mit})
	writeModule(t, mc, "example.com/repl", "v1.0.0", map[string]string{"LICENSE": gpl})

	pol := mustPolicy(t, `
unlicensed example.com/knownnone https://example.com/issues/1
unlicensed example.com/nowlicensed https://example.com/issues/2
unlicensed example.com/ignoredgpl https://example.com/issues/3
license-file example.com/reviewed LICENSE `+sha(custom)+` MIT A person read it.
license-file example.com/reviewedgpl LICENSE `+sha(mit+"\n\n"+gpl)+` MIT Reviewed, yet the GPL template still matches.
license-file example.com/changed COPYRIGHT `+sha("Copyright 2011 Example. Use is governed by the BSD-style license in LICENSE.\n")+` BSD-3-Clause Points at LICENSE.
ignore-file example.com/ignored assets/LICENSE.md `+sha(custom)+` Logo trademark policy.
ignore-file example.com/ignoredgpl LICENSE `+sha(gpl)+` Trying to hide a GPL license.
ignore-file example.com/stale gone/LICENSE `+sha(custom)+` The file this pinned is gone.
`)
	repl := dep("example.com/repl", "v1.0.0")
	repl.Replace = dep("example.com/repl", "v1.1.0")
	local := dep("example.com/local", "v0.0.0")
	local.Replace = dep("/src/local", "(devel)")
	self := dep("github.com/X4Applegate/caddyui/caddymodules/guardedtransport", "v0.0.0")
	self.Replace = dep("/src/caddymodules/guardedtransport", "(devel)")
	info := &debug.BuildInfo{GoVersion: "go1.27.5", Deps: []*debug.Module{
		dep("example.com/mit", "v1.0.0"), dep("github.com/ex/mpl", "v1.2.3"), dep("example.com/apache", "v2.0.0"),
		dep("example.com/gpl", "v1.0.0"), dep("example.com/agpl", "v1.0.0"), dep("example.com/lgpl", "v1.0.0"),
		dep("example.com/busl", "v1.0.0"), dep("example.com/sspl", "v1.0.0"), dep("example.com/custom", "v1.0.0"),
		dep("example.com/mitplus", "v1.0.0"),
		dep("example.com/none", "v1.0.0"), dep("example.com/knownnone", "v1.0.0"), dep("example.com/nowlicensed", "v1.0.0"),
		dep("example.com/nested", "v1.0.0"), dep("example.com/nestedgpl", "v1.0.0"), dep("example.com/reviewed", "v1.0.0"), dep("example.com/reviewedgpl", "v1.0.0"),
		dep("example.com/ignored", "v1.0.0"), repl, local, self, dep("example.com/missing", "v9.9.9"),
		dep("example.com/docsgpl", "v1.0.0"), dep("example.com/reuse", "v1.0.0"), dep("example.com/copying3", "v1.0.0"),
		dep("example.com/noticegpl", "v1.0.0"), dep("example.com/mitnc", "v1.0.0"), dep("example.com/commonsclause", "v1.0.0"),
		dep("example.com/gplportion", "v1.0.0"), dep("example.com/copyrightnc", "v1.0.0"),
		dep("example.com/apachenc", "v1.0.0"), dep("example.com/apacheheader", "v1.0.0"), dep("example.com/wrappedgpl", "v1.0.0"),
		dep("example.com/wrappedpersonal", "v1.0.0"), dep("example.com/spacedpersonal", "v1.0.0"),
		dep("example.com/paidrider", "v1.0.0"), dep("example.com/personaluse", "v1.0.0"), dep("example.com/noticeart", "v1.0.0"), dep("example.com/manycopyright", "v1.0.0"), dep("example.com/longcopyright", "v1.0.0"), dep("example.com/spdxtag", "v1.0.0"), dep("example.com/big", "v1.0.0"),
		dep("example.com/changed", "v1.0.0"), dep("example.com/ignoredgpl", "v1.0.0"), dep("example.com/stale", "v1.0.0"),
	}}
	mods := Collect(info, mc, "github.com/X4Applegate/caddyui", pol)
	probs := Problems(mods)

	wantLicenses := map[string]string{
		"example.com/mit":       "MIT",
		"github.com/ex/mpl":     "MPL-2.0",
		"example.com/apache":    "Apache-2.0",
		"example.com/knownnone": "",
		"example.com/nested":    "MIT",
		"example.com/reviewed":  "MIT",
		"example.com/ignored":   "MIT",
		"example.com/repl":      "MIT",
	}
	for path, want := range wantLicenses {
		m := find(mods, path)
		if m == nil {
			t.Fatalf("%s missing from the collected modules", path)
		}
		if got := strings.Join(m.Licenses, ", "); got != want {
			t.Errorf("%s licenses = %q, want %q", path, got, want)
		}
		if p := problemsFor(probs, path); len(p) != 0 {
			t.Errorf("%s: unexpected problems %q", path, p)
		}
	}

	wantProblem := map[string]string{
		"example.com/gpl":             "GPL (copyleft)",
		"example.com/agpl":            "AGPL (network copyleft)",
		"example.com/lgpl":            "LGPL (copyleft)",
		"example.com/busl":            "BUSL (source-available",
		"example.com/sspl":            "SSPL (source-available",
		"example.com/custom":          "no known license recognised",
		"example.com/mitplus":         "characters are not part of a known license (MIT)",
		"example.com/docsgpl":         "docs/LICENSE: GPL-3.0",
		"example.com/reuse":           "LICENSES/GPL-3.0-or-later.txt: GPL-3.0",
		"example.com/copying3":        "COPYING3: GPL-3.0",
		"example.com/noticegpl":       "NOTICE: GPL-3.0",
		"example.com/mitnc":           `mentions "commercial"`,
		"example.com/paidrider":       "characters are not part of a known license (MIT)",
		"example.com/personaluse":     `mentions "personal use"`,
		"example.com/noticeart":       "NOTICE: Artistic",
		"example.com/manycopyright":   "characters are not part of a known license (MIT)",
		"example.com/commonsclause":   "CommonsClause is Commons Clause",
		"example.com/gplportion":      `mentions "gnu general public", "gnu org licenses"`,
		"example.com/copyrightnc":     `mentions "commercial"`,
		"example.com/apachenc":        `mentions "commercial"`,
		"example.com/apacheheader":    `mentions "commercial"`,
		"example.com/wrappedgpl":      `mentions "gnu general public"`,
		"example.com/wrappedpersonal": `mentions "personal use"`,
		"example.com/spacedpersonal":  `mentions "personal use"`,
		"example.com/longcopyright":   "characters are not part of a known license (MIT)",
		"example.com/spdxtag":         "GPL-2.0-or-later is GPL (copyleft)",
		"example.com/big":             "larger than 1048576 bytes",
		"example.com/changed":         "changed since policy.txt's review (sha256 now ",
		"example.com/ignoredgpl":      "LICENSE: GPL-3.0 is GPL (copyleft)",
		"example.com/stale":           "policy.txt ignores gone/LICENSE, which this version does not have",
		"example.com/none":            "not on the known-unlicensed list",
		"example.com/nowlicensed":     "now ships a license (MIT)",
		"example.com/nestedgpl":       "internal/vendored/LICENSE: GPL-3.0 is GPL (copyleft)",
		"example.com/reviewedgpl":     "GPL (copyleft)",
		"example.com/local":           "replaced by local directory /src/local",
		"example.com/missing":         "source not found in the module cache",
	}
	for path, want := range wantProblem {
		got := strings.Join(problemsFor(probs, path), "\n")
		if !strings.Contains(got, want) {
			t.Errorf("%s: problems %q do not mention %q", path, got, want)
		}
	}
	// The nested GPL in a linked package directory fails (nestedgpl, above);
	// the ones in testdata, vendor, node_modules, hidden and underscore directories were
	// skipped, so example.com/nested is clean.
	if m := find(mods, "github.com/X4Applegate/caddyui/caddymodules/guardedtransport"); m == nil || !m.Self || len(problemsFor(probs, m.Path)) != 0 {
		t.Errorf("CaddyUI's own module should be marked Self with no problems: %+v", m)
	}
	if m := find(mods, "example.com/repl"); m.Dir != moduleDir(mc, "example.com/repl", "v1.1.0") {
		t.Errorf("replaced module read from %s, want the replacement's directory", m.Dir)
	}

	// Render only the clean modules and check the sections.
	var clean []*Module
	for path := range wantLicenses {
		clean = append(clean, find(mods, path))
	}
	clean = append(clean, find(mods, self.Path))
	clean = Collect(&debug.BuildInfo{Deps: depsOf(clean)}, mc, "github.com/X4Applegate/caddyui", pol)
	if p := Problems(clean); len(p) != 0 {
		t.Fatalf("clean set has problems: %q", p)
	}
	golic := GoLicense{Version: "go1.27.5", License: "Go license text\n", Patents: "Go patents text\n"}
	var a, b bytes.Buffer
	if err := Render(&a, "prog", golic, clean, "extra line\n"); err != nil {
		t.Fatal(err)
	}
	if err := Render(&b, "prog", golic, clean, "extra line\n"); err != nil {
		t.Fatal(err)
	}
	if a.String() != b.String() {
		t.Error("Render is not deterministic")
	}
	out := a.String()
	for _, want := range []string{
		"THIRD-PARTY SOFTWARE NOTICES for prog",
		"8 third-party modules, plus the Go standard library (go1.27.5, BSD-3-Clause).",
		"Modules without a published license",
		"example.com/knownnone v1.0.0\n      no license published upstream; requested in https://example.com/issues/1",
		"Source code for MPL-2.0 modules",
		"github.com/ex/mpl v1.2.3\n      https://github.com/ex/mpl/tree/v1.2.3\n      https://proxy.golang.org/github.com/ex/mpl/@v/v1.2.3.zip",
		"example.com/repl v1.0.0 => v1.1.0",
		"part of CaddyUI (see LICENSE and NOTICE)",
		"Other files in this image\n-------------------------\nextra line\n",
		"Go standard library and runtime (go1.27.5)\nLicense: BSD-3-Clause\n\n--- LICENSE ---\nGo license text\n\n--- PATENTS ---\nGo patents text\n",
		"--- NOTICE ---\nExample notice line\n",
		"(Read by a person: MIT. A person read it.)",
		"--- assets/LICENSE.md ---",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("notices missing %q", want)
		}
	}
	if strings.Count(out, "Permission is hereby granted") < 4 {
		t.Error("MIT license texts are not reproduced")
	}
	// Only the MPL module is in the MPL source section.
	sec := out[strings.Index(out, "Source code for MPL-2.0 modules"):strings.Index(out, "Other files in this image")]
	if strings.Contains(sec, "example.com/") {
		t.Errorf("non-MPL module in the MPL source section:\n%s", sec)
	}
}

func depsOf(mods []*Module) []*debug.Module {
	var out []*debug.Module
	for _, m := range mods {
		d := dep(m.Path, m.Version)
		if m.ReplacePath != "" {
			d.Replace = dep(m.ReplacePath, m.ReplaceVersion)
		}
		out = append(out, d)
	}
	return out
}

// TestCopyrightStatementScope: only the statement itself ("Copyright 2024
// Acme, Inc. All rights reserved.") is exempt from the unrecognised-text
// count; a sentence after it on the same line counts (review round 3).
func TestCopyrightStatementScope(t *testing.T) {
	mit := fixture(t, "MIT.txt")
	note := "\nBundles helper code from another repository.\n"
	// After the MIT text, outside its match (a leading copyright line would
	// fall in the template's own copyright wildcard).
	_, plain, _ := classify(mit + "\nCopyright (c) 2024 Acme, Inc. All rights reserved.\n" + note)
	_, rider, _ := classify(mit + "\nCopyright (c) 2024 Acme. Use of this software requires a separate written agreement with Acme.\n" + note)
	if plain > maxUnmatched {
		t.Errorf("a plain copyright statement plus a short note counted %d > %d", plain, maxUnmatched)
	}
	if rider <= maxUnmatched {
		t.Errorf("a rider after the copyright statement was exempt: %d <= %d", rider, maxUnmatched)
	}
	for line, want := range map[string]string{
		"Copyright (c) 2024 Acme, Inc. All rights reserved.\n": "Copyright (c) 2024 Acme, Inc. All rights reserved.",
		"Copyright 2016 The Go Authors.\n":                     "Copyright 2016 The Go Authors.\n",
		"Copyright (c) 2024 Acme. Use requires a fee.\n":       "Copyright (c) 2024 Acme.",
	} {
		if got := line[:copyrightStatementEnd(line)]; got != want {
			t.Errorf("copyrightStatementEnd(%q) keeps %q, want %q", line, got, want)
		}
	}
}

func TestReviewAdmitsOnlyNamedLicense(t *testing.T) {
	mc := t.TempDir()
	wtfpl := "DO WHAT THE FUCK YOU WANT TO PUBLIC LICENSE\nVersion 2, December 2004\n\nCopyright (C) 2004 Sam Hocevar <sam@hocevar.net>\n\nEveryone is permitted to copy and distribute verbatim or modified\ncopies of this license document, and changing it is allowed as long\nas the name is changed.\n\nDO WHAT THE FUCK YOU WANT TO PUBLIC LICENSE\nTERMS AND CONDITIONS FOR COPYING, DISTRIBUTION AND MODIFICATION\n\n0. You just DO WHAT THE FUCK YOU WANT TO.\n"
	writeModule(t, mc, "example.com/a", "v1.0.0", map[string]string{"LICENSE": wtfpl})
	deps := []*debug.Module{dep("example.com/a", "v1.0.0")}

	// WTFPL is permissive but not on the global list: it needs a review.
	mods := Collect(&debug.BuildInfo{Deps: deps}, mc, "", mustPolicy(t, ""))
	if p := strings.Join(Problems(mods), "\n"); !strings.Contains(p, "WTFPL is not on the allowed list") {
		t.Fatalf("unreviewed WTFPL not reported: %q", p)
	}
	mods = Collect(&debug.BuildInfo{Deps: deps}, mc, "", mustPolicy(t, "license-file example.com/a LICENSE "+sha(wtfpl)+" WTFPL read by a person"))
	if p := Problems(mods); len(p) != 0 {
		t.Fatalf("reviewed WTFPL still reported: %q", p)
	}
	if got := strings.Join(mods[0].Licenses, ","); got != "WTFPL" {
		t.Errorf("label = %s, want WTFPL", got)
	}
	// A review naming a different license does not admit WTFPL.
	mods = Collect(&debug.BuildInfo{Deps: deps}, mc, "", mustPolicy(t, "license-file example.com/a LICENSE "+sha(wtfpl)+" MIT names the wrong license"))
	if p := Problems(mods); len(p) == 0 {
		t.Error("a review naming MIT admitted WTFPL")
	}
	// A review pinned to other text lapses, and says what the new pin is.
	mods = Collect(&debug.BuildInfo{Deps: deps}, mc, "", mustPolicy(t, "license-file example.com/a LICENSE "+sha(wtfpl+"x")+" WTFPL read an older version"))
	if p := strings.Join(Problems(mods), "\n"); !strings.Contains(p, "changed since policy.txt's review") || !strings.Contains(p, strings.TrimPrefix(sha(wtfpl), "sha256:")) {
		t.Errorf("stale review not reported with the new sha256: %q", p)
	}

	// A license that is neither allowed nor review-admissible (Artistic)
	// fails, and no policy line can name it.
	art := fixture(t, "Artistic.txt")
	writeModule(t, mc, "example.com/b", "v1.0.0", map[string]string{"LICENSE": art})
	b := []*debug.Module{dep("example.com/b", "v1.0.0")}
	mods = Collect(&debug.BuildInfo{Deps: b}, mc, "", mustPolicy(t, ""))
	if p := strings.Join(Problems(mods), "\n"); !strings.Contains(p, "is not on the allowed list") {
		t.Fatalf("Artistic license not reported: %q", p)
	}
	id := mods[0].Files[0].IDs[0]
	if _, err := ParsePolicy("license-file example.com/b LICENSE " + sha(art) + " " + id + " read by a person"); err == nil {
		t.Errorf("a review admitted %s", id)
	}
}

// TestRunOnOwnBinary runs the command end to end on this test binary, whose
// build info lists github.com/google/licensecheck, using the real module
// cache and GOROOT.
func TestRunOnOwnBinary(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go not on PATH")
	}
	out := filepath.Join(t.TempDir(), "THIRD_PARTY_NOTICES")
	var stderr bytes.Buffer
	if err := run([]string{"-binary", exe, "-name", "selftest", "-o", out}, &bytes.Buffer{}, &stderr); err != nil {
		t.Fatalf("run: %v\n%s", err, stderr.String())
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{
		"THIRD-PARTY SOFTWARE NOTICES for selftest",
		"github.com/google/licensecheck v0.3.1\n      BSD-3-Clause",
		"Go standard library and runtime (go1.",
		"Redistribution and use in source and binary forms",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("output missing %q", want)
		}
	}

	// A failed check writes nothing: an empty module cache means no source.
	out2 := filepath.Join(t.TempDir(), "THIRD_PARTY_NOTICES")
	err = run([]string{"-binary", exe, "-modcache", t.TempDir(), "-o", out2}, &bytes.Buffer{}, &bytes.Buffer{})
	if !errors.Is(err, ErrProblems) {
		t.Fatalf("run with an empty module cache: err = %v, want ErrProblems", err)
	}
	if _, err := os.Stat(out2); !os.IsNotExist(err) {
		t.Errorf("a failed check wrote %s", out2)
	}
}
