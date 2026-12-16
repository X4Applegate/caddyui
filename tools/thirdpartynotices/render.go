package main

import (
	"fmt"
	"io"
	"sort"
	"strings"
)

// GoLicense is the Go standard library and runtime, which every Go binary
// links. Its texts come from GOROOT.
type GoLicense struct {
	Version string // e.g. go1.27.5
	License string // GOROOT/LICENSE
	Patents string // GOROOT/PATENTS, optional
}

const rule = "================================================================================"

// Render writes THIRD_PARTY_NOTICES. The output depends only on its inputs
// (no dates, no host paths), so two builds of the same source match byte for
// byte and the image gate's size diff stays quiet on a rebuild.
func Render(w io.Writer, program string, golic GoLicense, mods []*Module, extra string) error {
	var b strings.Builder
	p := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }

	var third []*Module
	var self []*Module
	for _, m := range mods {
		if m.Self {
			self = append(self, m)
		} else {
			third = append(third, m)
		}
	}

	p("THIRD-PARTY SOFTWARE NOTICES for %s\n%s\n\n", program, rule)
	p("This file lists the third-party code linked into the %s binary, with each\n", program)
	p("license text. It is generated at build time from the module list embedded in\n")
	p("the shipped binary (the list `go version -m` prints), so it names exactly what\n")
	p("ships. CaddyUI's own license is in LICENSE and NOTICE next to this file.\n\n")
	p("The source code of every module below, at the exact version listed, is\n")
	p("available from the Go module proxy: https://proxy.golang.org/<module>/@v/<version>.zip\n\n")

	// Summary by license.
	counts := map[string]int{}
	for _, m := range third {
		counts[licenseLabel(m)]++
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if counts[keys[i]] != counts[keys[j]] {
			return counts[keys[i]] > counts[keys[j]]
		}
		return keys[i] < keys[j]
	})
	p("Summary\n-------\n")
	p("%d third-party modules, plus the Go standard library (%s, BSD-3-Clause).\n", len(third), golic.Version)
	for _, k := range keys {
		p("  %4d  %s\n", counts[k], k)
	}
	p("\n")

	p("Modules\n-------\n")
	for _, m := range third {
		p("  %s\n      %s\n", m.Display(), licenseLabel(m))
	}
	for _, m := range self {
		p("  %s\n      part of CaddyUI (see LICENSE and NOTICE)\n", m.Display())
	}
	p("\n")

	if un := filter(third, func(m *Module) bool { return m.Unlicensed != nil && len(m.Licenses) == 0 }); len(un) > 0 {
		p("Modules without a published license\n-----------------------------------\n")
		p("These modules publish no license upstream. A license has been requested:\n")
		for _, m := range un {
			p("  %s\n      no license published upstream; requested in %s\n", m.Display(), m.Unlicensed.IssueURL)
		}
		p("\n")
	}

	if mpl := filter(third, func(m *Module) bool { return contains(m.Licenses, "MPL-2.0") }); len(mpl) > 0 {
		p("Source code for MPL-2.0 modules\n-------------------------------\n")
		p("These modules are licensed under the Mozilla Public License 2.0. Their source\n")
		p("code, at the exact version in this build, is available at:\n")
		for _, m := range mpl {
			p("  %s\n", m.Display())
			if u := RepoURL(m.SourcePath(), m.SourceVersion()); u != "" {
				p("      %s\n", u)
			}
			p("      %s\n", ProxyZipURL(m.SourcePath(), m.SourceVersion()))
		}
		p("\n")
	}

	if strings.TrimSpace(extra) != "" {
		p("Other files in this image\n-------------------------\n%s\n", ensureNL(extra))
	}

	p("License texts\n-------------\n\n")
	p("%s\nGo standard library and runtime (%s)\nLicense: BSD-3-Clause\n\n", rule, golic.Version)
	p("--- LICENSE ---\n%s", ensureNL(golic.License))
	if golic.Patents != "" {
		p("\n--- PATENTS ---\n%s", ensureNL(golic.Patents))
	}
	p("\n")
	for _, m := range third {
		if len(m.Files) == 0 {
			continue
		}
		p("%s\n%s\nLicense: %s\n\n", rule, m.Display(), licenseLabel(m))
		for _, f := range m.Files {
			p("--- %s ---\n", f.Name)
			switch {
			case f.TooBig:
				continue
			case f.Reviewed != nil:
				p("(Read by a person: %s. %s)\n", strings.Join(f.Reviewed.IDs, ", "), f.Reviewed.Reason)
			case f.Ignored != nil:
				p("(Not about linked code: %s)\n", f.Ignored.Reason)
			}
			p("%s\n", ensureNL(f.Text))
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func licenseLabel(m *Module) string {
	if len(m.Licenses) == 0 {
		if m.Unlicensed != nil {
			return "no license published upstream"
		}
		return "unknown"
	}
	return strings.Join(m.Licenses, ", ")
}

func filter(mods []*Module, keep func(*Module) bool) []*Module {
	var out []*Module
	for _, m := range mods {
		if keep(m) {
			out = append(out, m)
		}
	}
	return out
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func ensureNL(s string) string {
	s = strings.TrimRight(s, "\n")
	return s + "\n"
}
