package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sort"
	"strings"

	"github.com/google/licensecheck"
)

// Module is one third-party module linked into the binary, with the license
// files read from its source in the module cache.
type Module struct {
	Path    string // module path as required by the build
	Version string // version as required by the build
	// ReplacePath/ReplaceVersion are set when the build replaced the module
	// (xcaddy --replace, or a replace directive). The replacement is what
	// ships, so it is what the license texts are read from.
	ReplacePath    string
	ReplaceVersion string

	Self bool   // part of CaddyUI itself: covered by LICENSE/NOTICE
	Dir  string // source directory the files were read from

	Files      []LicenseFile
	Licenses   []string // SPDX ids, sorted, unique (after any override)
	Unlicensed *UnlicensedEntry
	Problems   []string
}

// SourcePath and SourceVersion name the code that actually ships.
func (m *Module) SourcePath() string {
	if m.ReplacePath != "" {
		return m.ReplacePath
	}
	return m.Path
}

func (m *Module) SourceVersion() string {
	if m.ReplacePath != "" {
		return m.ReplaceVersion
	}
	return m.Version
}

// Display is "path version", or "path version => replacement" when replaced.
func (m *Module) Display() string {
	s := m.Path + " " + m.Version
	if m.ReplacePath != "" {
		r := m.ReplaceVersion
		if m.ReplacePath != m.Path {
			r = strings.TrimSpace(m.ReplacePath + " " + m.ReplaceVersion)
		}
		s += " => " + r
	}
	return s
}

// LicenseFile is one license, notice or patents file inside a module.
type LicenseFile struct {
	Name     string // path relative to the module root, slash-separated
	Kind     string // "license", "notice" or "patents"
	Text     string
	IDs      []string      // SPDX ids the classifier found (license files only)
	Coverage float64       // percent of the text the classifier matched
	Reviewed *FileOverride // a human's reading of this file, from policy.txt
	Ignored  string        // why policy.txt excludes this file from the check
}

// minCoverage is how much of a license file the classifier must recognise.
// Below it, the file carries text that is not a known license (an extra
// condition, a custom license), so a human has to read it and record the
// verdict as a `license-file` line in policy.txt.
const minCoverage = 75

// allowed is the license policy: permissive licenses plus MPL-2.0, whose
// file-level copyleft is met by pointing recipients at the exact source (the
// "Source code for MPL-2.0 modules" section). Anything else fails, including
// a license file the classifier cannot read at all.
var allowed = map[string]bool{
	"0BSD":                 true,
	"Apache-2.0":           true,
	"BSD-1-Clause":         true,
	"BSD-2-Clause":         true,
	"BSD-2-Clause-FreeBSD": true,
	"BSD-2-Clause-NetBSD":  true,
	"BSD-3-Clause":         true,
	"BSD-3-Clause-Clear":   true,
	"BSL-1.0":              true, // Boost (not BUSL)
	"CC0-1.0":              true,
	"ISC":                  true,
	"MIT":                  true,
	"MIT-0":                true,
	"MPL-2.0":              true,
	"Unlicense":            true,
	"Zlib":                 true,
	// Only reachable through a reviewed `license-file` line: the classifier
	// has no template for a public-domain dedication (SQLite's, for one).
	"LicenseRef-Public-Domain": true,
}

// deniedFamily names the licenses the task singles out (copyleft or
// source-available), so the failure says why rather than just "not allowed".
func deniedFamily(id string) string {
	u := strings.ToUpper(id)
	switch {
	case strings.HasPrefix(u, "AGPL"):
		return "AGPL (network copyleft)"
	case strings.HasPrefix(u, "LGPL"):
		return "LGPL (copyleft)"
	case strings.HasPrefix(u, "GPL"):
		return "GPL (copyleft)"
	case strings.HasPrefix(u, "SSPL"):
		return "SSPL (source-available, not open source)"
	case strings.HasPrefix(u, "BUSL"):
		return "BUSL (source-available, not open source)"
	case strings.HasPrefix(u, "ELASTIC"):
		return "Elastic License (source-available)"
	case strings.HasPrefix(u, "COMMONSCLAUSE"):
		return "Commons Clause (non-commercial restriction)"
	case strings.HasPrefix(u, "POLYFORM"):
		return "PolyForm (non-commercial / restricted)"
	case strings.Contains(u, "-NC"):
		return "non-commercial license"
	}
	return ""
}

// The classifier has no BUSL or Elastic templates, so name them by their
// title. Neither phrase appears in a permissive license.
var keywordLicenses = []struct{ phrase, id string }{
	{"business source license", "BUSL-1.1"},
	{"elastic license", "Elastic-2.0"},
	{"server side public license", "SSPL-1.0"},
}

// skipDirs are never linked into a binary, so license files inside them
// (sample apps, docs, fixtures) say nothing about what ships.
var skipDirs = map[string]bool{
	"testdata": true, "example": true, "examples": true, "_example": true,
	"_examples": true, "doc": true, "docs": true, "node_modules": true,
	"vendor": true,
}

var (
	licenseName = regexp.MustCompile(`^(un)?licen[cs]e([-._].*)?$|^copying([-._].*)?$|^copyright([-._].*)?$|^[a-z0-9]+[-_]licen[cs]e([-._].*)?$`)
	noticeName  = regexp.MustCompile(`^notice([-._].*)?$`)
	patentsName = regexp.MustCompile(`^patents([-._].*)?$`)
	codeExt     = map[string]bool{
		".go": true, ".s": true, ".c": true, ".h": true, ".py": true, ".sh": true,
		".js": true, ".ts": true, ".json": true, ".yaml": true, ".yml": true,
		".html": true, ".tmpl": true, ".tpl": true, ".toml": true, ".mod": true, ".sum": true,
	}
)

// fileKind reports whether a file name is a license, notice or patents file.
func fileKind(name string) string {
	lower := strings.ToLower(name)
	if codeExt[filepath.Ext(lower)] {
		return ""
	}
	switch {
	case licenseName.MatchString(lower):
		return "license"
	case noticeName.MatchString(lower):
		return "notice"
	case patentsName.MatchString(lower):
		return "patents"
	}
	return ""
}

// escapePath applies the module cache's case encoding: an upper-case letter
// becomes "!" plus its lower-case form (golang.org/x/mod/module.EscapePath).
func escapePath(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			b.WriteRune(r + ('a' - 'A'))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// moduleDir is where `go mod download` extracts path@version.
func moduleDir(modcache, path, version string) string {
	return filepath.Join(modcache, filepath.FromSlash(escapePath(path))+"@"+escapePath(version))
}

// ProxyZipURL is the module proxy's archive of exactly this version's source.
func ProxyZipURL(path, version string) string {
	return "https://proxy.golang.org/" + escapePath(path) + "/@v/" + escapePath(version) + ".zip"
}

var pseudoVersion = regexp.MustCompile(`-(?:0\.)?\d{14}-([0-9a-f]{12})(?:\+incompatible)?$`)
var majorSuffix = regexp.MustCompile(`^v[0-9]+$`)

// RepoURL is a browsable link to the exact version on GitHub, for modules at
// a repository root (github.com/owner/repo, optionally /vN). Other layouts
// get "" and rely on the proxy archive, which is always exact.
func RepoURL(path, version string) string {
	parts := strings.Split(path, "/")
	if parts[0] != "github.com" || len(parts) < 3 {
		return ""
	}
	if len(parts) == 4 && !majorSuffix.MatchString(parts[3]) {
		return ""
	}
	if len(parts) > 4 {
		return ""
	}
	ref := strings.TrimSuffix(version, "+incompatible")
	if m := pseudoVersion.FindStringSubmatch(version); m != nil {
		ref = m[1]
	}
	return "https://github.com/" + parts[1] + "/" + parts[2] + "/tree/" + ref
}

// Collect reads every third-party module the binary links (info.Deps, the
// list `go version -m` prints) from the module cache and classifies it.
func Collect(info *debug.BuildInfo, modcache, selfPrefix string, pol *Policy) []*Module {
	var mods []*Module
	for _, d := range info.Deps {
		if d == nil {
			continue
		}
		m := &Module{Path: d.Path, Version: d.Version}
		if d.Replace != nil {
			m.ReplacePath, m.ReplaceVersion = d.Replace.Path, d.Replace.Version
		}
		if selfPrefix != "" && (m.Path == selfPrefix || strings.HasPrefix(m.Path, selfPrefix+"/")) {
			m.Self = true
			mods = append(mods, m)
			continue
		}
		collectModule(m, modcache, pol)
		mods = append(mods, m)
	}
	sort.Slice(mods, func(i, j int) bool { return mods[i].Path < mods[j].Path })
	return mods
}

func collectModule(m *Module, modcache string, pol *Policy) {
	if m.ReplacePath != "" && isLocalReplace(m.ReplacePath, m.ReplaceVersion) {
		m.Problems = append(m.Problems, fmt.Sprintf("replaced by local directory %s: its source is not in the module cache, so its license cannot be read", m.ReplacePath))
		return
	}
	m.Dir = moduleDir(modcache, m.SourcePath(), m.SourceVersion())
	if st, err := os.Stat(m.Dir); err != nil || !st.IsDir() {
		m.Problems = append(m.Problems, fmt.Sprintf("source not found in the module cache at %s (run `go mod download %s@%s`)", m.Dir, m.SourcePath(), m.SourceVersion()))
		m.Dir = ""
		return
	}
	files, err := findFiles(m.Dir)
	if err != nil {
		m.Problems = append(m.Problems, "reading module source: "+err.Error())
		return
	}
	for i := range files {
		files[i].Reviewed = pol.Files[m.Path][files[i].Name]
		files[i].Ignored = pol.Ignore[m.Path][files[i].Name]
	}
	m.Files = files
	m.Unlicensed = pol.Unlicensed[m.Path]
	evaluate(m)
}

// isLocalReplace reports a replacement by a directory rather than a module
// version. Build info records those with the version "(devel)" (or none), and
// a module path never starts with "/" or ".".
func isLocalReplace(path, version string) bool {
	return version == "" || version == "(devel)" ||
		strings.HasPrefix(path, "/") || strings.HasPrefix(path, ".") || filepath.IsAbs(path)
}

func findFiles(root string) ([]LicenseFile, error) {
	var out []LicenseFile
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if p != root && (skipDirs[strings.ToLower(name)] || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		kind := fileKind(name)
		if kind == "" {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		text := strings.ReplaceAll(string(raw), "\r\n", "\n")
		f := LicenseFile{Name: filepath.ToSlash(rel), Kind: kind, Text: text}
		if kind == "license" {
			f.IDs, f.Coverage = classify(text)
		}
		out = append(out, f)
		return nil
	})
	sort.SliceStable(out, func(i, j int) bool {
		// Root files first, then nested ones, each alphabetical.
		di, dj := strings.Count(out[i].Name, "/"), strings.Count(out[j].Name, "/")
		if (di == 0) != (dj == 0) {
			return di == 0
		}
		return out[i].Name < out[j].Name
	})
	return out, err
}

func classify(text string) ([]string, float64) {
	cov := licensecheck.Scan([]byte(text))
	seen := map[string]bool{}
	var ids []string
	for _, m := range cov.Match {
		if !seen[m.ID] {
			seen[m.ID] = true
			ids = append(ids, m.ID)
		}
	}
	lower := strings.ToLower(text)
	for _, k := range keywordLicenses {
		if strings.Contains(lower, k.phrase) && !seen[k.id] {
			seen[k.id] = true
			ids = append(ids, k.id)
		}
	}
	sort.Strings(ids)
	return ids, cov.Percent
}

// evaluate applies the license policy to one module and records problems.
//
// Every license the classifier finds is checked against the policy, even in a
// file a person reviewed. A review can admit a license that is not on the
// global list for that one file (a font under OFL-1.1, a WTFPL helper), but
// only if the review names it, and never a denied family: a GPL component
// added to a reviewed file still fails.
func evaluate(m *Module) {
	ids := map[string]bool{}
	rootLicense := false
	for _, f := range m.Files {
		if f.Kind != "license" || f.Ignored != "" {
			continue
		}
		if !strings.Contains(f.Name, "/") {
			rootLicense = true
		}
		for _, id := range f.IDs {
			if fam := deniedFamily(id); fam != "" {
				m.Problems = append(m.Problems, fmt.Sprintf("%s: %s is %s, which the license policy does not allow", f.Name, id, fam))
			} else if !allowed[id] && (f.Reviewed == nil || !contains(f.Reviewed.IDs, id)) {
				m.Problems = append(m.Problems, fmt.Sprintf("%s: %s is not on the allowed list (permissive licenses and MPL-2.0); if a person has read it and it is permissive, name it on this file's `license-file` line", f.Name, id))
			}
		}
		if f.Reviewed != nil {
			for _, id := range f.Reviewed.IDs {
				ids[id] = true
			}
			continue
		}
		for _, id := range f.IDs {
			ids[id] = true
		}
		if len(f.IDs) == 0 {
			m.Problems = append(m.Problems, fmt.Sprintf("%s: no known license recognised; read it and add a `license-file` line to policy.txt", f.Name))
		} else if f.Coverage < minCoverage {
			m.Problems = append(m.Problems, fmt.Sprintf("%s: only %.0f%% of the text is a known license (%s); read the rest and add a `license-file` line to policy.txt", f.Name, f.Coverage, strings.Join(f.IDs, ", ")))
		}
	}
	if !rootLicense {
		if m.Unlicensed == nil {
			m.Problems = append(m.Problems, "no license file at the module root, and the module is not on the known-unlicensed list in policy.txt")
		}
		return
	}
	for id := range ids {
		m.Licenses = append(m.Licenses, id)
	}
	sort.Strings(m.Licenses)
}

// Problems lists every policy failure across the modules, plus stale policy
// entries for modules this binary links.
func Problems(mods []*Module) []string {
	var out []string
	for _, m := range mods {
		for _, p := range m.Problems {
			out = append(out, m.Display()+": "+p)
		}
		if m.Unlicensed != nil && len(m.Licenses) > 0 {
			out = append(out, fmt.Sprintf("%s: is on the known-unlicensed list but now ships a license (%s); remove its `unlicensed` line from policy.txt", m.Display(), strings.Join(m.Licenses, ", ")))
		}
	}
	return out
}

// ErrProblems is returned when the policy check fails.
var ErrProblems = errors.New("third-party license check failed")
