package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sort"
	"strings"
	"unicode"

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
	Name   string // path relative to the module root, slash-separated
	Kind   string // "license", "notice" or "patents"
	Text   string
	SHA256 string // of Text (line endings normalised), for policy.txt pins
	TooBig bool   // over maxFileSize: not read, always a problem

	IDs       []string // SPDX ids the classifier (or an SPDX tag) found
	Unmatched int      // non-space characters outside any recognised license text
	Flags     []string // phrases that need a person to read the file

	Reviewed *FileOverride // a person's reading of this file, from policy.txt
	Ignored  *IgnoreEntry  // policy.txt excludes this file, with the reason
}

// maxUnmatched is how many non-space characters of a license file may sit
// outside recognised license text (short copyright lines excluded) before a
// person has to read it. An absolute limit, not a percentage: one added
// sentence can change a license, and a percentage lets a long license hide a
// long rider. 100 is just under the largest attribution note in either
// shipped module set (T-1402 review); files above it are reviewed and pinned
// in policy.txt. A shorter rider still has to get past reviewPhrases, which
// read the whole text. Known limits, accepted after review round 3: a rider
// of under 100 characters with none of those words passes, and so does one
// inside a template's wildcard span (the copyright line a license template
// accepts, Apache's "you may not use ..." gap), which the classifier counts as
// matched; reviewPhrases still read those spans. Prose a pattern cannot judge
// is the residual risk, and why every exception in policy.txt is pinned to the
// text a person read.
const maxUnmatched = 100

// maxExemptCopyright caps how many unrecognised characters on copyright
// lines one file may have excluded from maxUnmatched, so a run of "(c) ..."
// lines cannot carry a rider. The largest in either shipped module set is 452.
const maxExemptCopyright = 500

// maxFileSize caps what is read from a module. No real license file comes
// close; a bigger one is refused rather than copied into every image.
const maxFileSize = 1 << 20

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
	// Google's additional patent grant (golang.org/x/*, protobuf). It adds
	// rights and takes none away.
	"GooglePatentsFile": true,
}

// reviewOnly are permissive grants a `license-file` line may name in
// addition to the allowed list. Nothing else can be admitted by a review:
// EPL, CDDL, EUPL, OSL, CC-BY-SA and the rest stay out (T-1402 review).
var reviewOnly = map[string]bool{
	"LicenseRef-Public-Domain": true, // no classifier template (SQLite's dedication)
	"OFL-1.1":                  true, // fonts; bundling with software is allowed
	"Unicode-3.0":              true, // Unicode data tables; no classifier template
	"WTFPL":                    true,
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
	case strings.Contains(u, "-NC") || strings.Contains(u, "NONCOMMERCIAL"):
		return "non-commercial license"
	case strings.HasPrefix(u, "EUPL"), strings.HasPrefix(u, "OSL"), strings.HasPrefix(u, "RPL"),
		strings.HasPrefix(u, "CPAL"), strings.HasPrefix(u, "SLEEPYCAT"), strings.HasPrefix(u, "MS-RL"),
		strings.Contains(u, "-SA-"):
		return "copyleft"
	}
	return ""
}

// The classifier has no BUSL or Elastic templates, so name them by their
// title. A title is a license, so these are denied outright.
var keywordLicenses = []struct{ phrase, id string }{
	{"business source license", "BUSL-1.1"},
	{"elastic license", "Elastic-2.0"},
	{"server side public license", "SSPL-1.0"},
	{"commons clause", "CommonsClause"},
}

// reviewPhrases mark text a person must read even when the classifier
// recognises the license around it: a restriction added to a permissive
// license, or a mention of copyleft code bundled inside. A hash-pinned
// `license-file` review clears them; nothing clears a classifier match.
var reviewPhrases = []string{
	"commercial", // covers non-commercial, noncommercial, commercial use/purpose
	"personal use", "paid licen", "evaluation", "not for production",
	"gnu general public", "gnu lesser general public", "gnu library general public",
	"gnu affero", "gnu org licenses", "polyform", "field of use",
}

// standardWording is the exact text, in normalised form (see normalise), in
// which a license's own standard text uses a review phrase. A phrase hit is
// let through only when it sits inside a match of that license AND inside one
// of these exact wordings; the same word anywhere else in the match (a
// template's wildcard span such as Apache's copyright line) is still flagged.
// Measured over both shipped module sets (T-1402).
var standardWording = map[string][]string{
	"Apache-2.0": {"and all other commercial damages or losses"},
	"MPL-2.0": {
		"and all other commercial damages or losses",
		"either the gnu general public license version 2 0",
		"the gnu lesser general public license version 2 1",
		"the gnu affero general public license version 3 0",
	},
	"CC0-1.0": {
		"including without limitation commercial purposes",
		"including without limitation commercial advertising or promotional purposes",
	},
	"Unlicense": {"for any purpose commercial or non commercial"},
}

// normalise lower-cases ASCII letters and turns every run of other ASCII
// characters that are not letters or digits (spaces, line breaks, hyphens,
// punctuation, the asterisks some license files frame text with) into one
// space, so a phrase wrapped across lines or written "non-commercial" is still
// found. Non-ASCII bytes are kept. off[i] is the input offset of output byte i.
func normalise(text string) (string, []int) {
	out := make([]byte, 0, len(text))
	off := make([]int, 0, len(text))
	space := true
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c >= 'A' && c <= 'Z':
			c += 'a' - 'A'
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c >= 0x80:
		default:
			if !space {
				out = append(out, ' ')
				off = append(off, i)
				space = true
			}
			continue
		}
		out = append(out, c)
		off = append(off, i)
		space = false
	}
	return string(out), off
}

// inStandardWording reports whether the phrase at norm[idx:] is part of one
// of license id's standard wordings, and that whole wording lies inside a
// match of id.
func inStandardWording(norm string, off []int, matchID []string, idx int, phrase, id string) bool {
	for _, w := range standardWording[id] {
		for p := 0; ; {
			j := strings.Index(w[p:], phrase)
			if j < 0 {
				break
			}
			start := idx - (p + j)
			p += j + 1
			end := start + len(w) - 1
			if start < 0 || end >= len(norm) || norm[start:end+1] != w {
				continue
			}
			if matchID[off[start]] == id && matchID[off[end]] == id {
				return true
			}
		}
	}
	return false
}

var spdxTag = regexp.MustCompile(`(?i)spdx-license-identifier:\s*([^\n]+)`)

// skipDirs are directories the go command never builds from (testdata, and
// vendor inside a module) plus node_modules. Directories starting with "." or
// "_" are skipped too, for the same reason. doc/, docs/ and examples/ are NOT
// skipped: they can hold linked packages (T-1402 review).
var skipDirs = map[string]bool{"testdata": true, "vendor": true, "node_modules": true}

var (
	licenseName = regexp.MustCompile(`^(un)?licen[cs]e([-._].*)?$|^copying.*$|^copyright([-._].*)?$|^[a-z0-9]+[-_]licen[cs]e([-._].*)?$|^((a|l)?gpl|mpl|apache|mit|bsd|eupl|cddl|epl)([-._]?v?[0-9][0-9.]*)?([-._].*)?\.(txt|md)$`)
	noticeName  = regexp.MustCompile(`^notice([-._].*)?$`)
	patentsName = regexp.MustCompile(`^patents([-._].*)?$`)
	codeExt     = map[string]bool{
		".go": true, ".s": true, ".c": true, ".h": true, ".py": true, ".sh": true,
		".js": true, ".ts": true, ".json": true, ".yaml": true, ".yml": true,
		".html": true, ".tmpl": true, ".tpl": true, ".toml": true, ".mod": true, ".sum": true,
	}
)

// fileKind reports whether a file is a license, notice or patents file. Any
// non-code file inside a LICENSES/ directory (the REUSE layout) is a license.
func fileKind(rel string) string {
	name := filepath.Base(rel)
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
	// REUSE keeps license texts in LICENSES/ (upper case, by the spec). A
	// lower-case licenses/ is often data, like licensecheck's own templates.
	for _, dir := range strings.Split(filepath.ToSlash(filepath.Dir(rel)), "/") {
		if dir == "LICENSES" {
			return "license"
		}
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
	present := map[string]bool{}
	for i := range files {
		files[i].Reviewed = pol.Files[m.Path][files[i].Name]
		files[i].Ignored = pol.Ignore[m.Path][files[i].Name]
		present[files[i].Name] = true
	}
	// A policy line for a file this version no longer has is stale: say so
	// rather than let it wait for a file of that name to reappear.
	for name := range pol.Files[m.Path] {
		if !present[name] {
			m.Problems = append(m.Problems, fmt.Sprintf("policy.txt reviews %s, which this version does not have; remove or update the line", name))
		}
	}
	for name := range pol.Ignore[m.Path] {
		if !present[name] {
			m.Problems = append(m.Problems, fmt.Sprintf("policy.txt ignores %s, which this version does not have; remove or update the line", name))
		}
	}
	sort.Strings(m.Problems)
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
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		kind := fileKind(rel)
		if kind == "" {
			return nil
		}
		f := LicenseFile{Name: filepath.ToSlash(rel), Kind: kind}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Size() > maxFileSize {
			f.TooBig = true
			out = append(out, f)
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		f.Text = strings.ReplaceAll(string(raw), "\r\n", "\n")
		sum := sha256.Sum256([]byte(f.Text))
		f.SHA256 = hex.EncodeToString(sum[:])
		f.IDs, f.Unmatched, f.Flags = classify(f.Text)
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

// maxCopyrightLine is the longest copyright line exempt from maxUnmatched.
const maxCopyrightLine = 100

var yearRE = regexp.MustCompile(`\b(19|20)\d\d\b`)
var sentenceBreak = regexp.MustCompile(`\.\s+[A-Z]`)
var rightsReserved = regexp.MustCompile(`(?i)^\s*all rights reserved\.?`)

// copyrightStatementEnd returns how much of a copyright line is the statement
// itself: up to the end of its first sentence ("Copyright 2024 Acme, Inc."),
// plus a following "All rights reserved." Anything after that is ordinary
// text and counts toward maxUnmatched (T-1402 review round 3).
func copyrightStatementEnd(line string) int {
	end := len(line)
	from := 0
	if m := yearRE.FindStringIndex(line); m != nil {
		from = m[1] // a sentence cannot end before the year
	}
	if loc := sentenceBreak.FindStringIndex(line[from:]); loc != nil {
		end = from + loc[0] + 1
		if rr := rightsReserved.FindStringIndex(line[end:]); rr != nil {
			end += rr[1]
		}
	}
	return end
}

// copyrightLine is a line shaped like a copyright statement: it starts with
// "Copyright", "(c)" or "©" and names a year. Rule lines (----) count too.
var copyrightLine = regexp.MustCompile(`(?i)^\s*(copyright\b|\(c\)|©).*\b(19|20)\d\d\b|^\s*[-=#*_~]+\s*$`)

// classify returns the license ids found in text (classifier matches, SPDX
// tags and license titles), how many non-space characters lie outside the
// recognised license text, and the review phrases present.
func classify(text string) (ids []string, unmatched int, flags []string) {
	cov := licensecheck.Scan([]byte(text))
	seen := map[string]bool{}
	add := func(id string) {
		if id != "" && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	covered := make([]bool, len(text))
	matchID := make([]string, len(text))
	for _, m := range cov.Match {
		add(m.ID)
		for i := m.Start; i < m.End && i < len(text); i++ {
			if i >= 0 {
				covered[i] = true
				matchID[i] = m.ID
			}
		}
	}
	lower := strings.ToLower(text)
	for _, k := range keywordLicenses {
		if strings.Contains(lower, k.phrase) {
			add(k.id)
		}
	}
	for _, m := range spdxTag.FindAllStringSubmatch(text, -1) {
		for _, tok := range strings.FieldsFunc(m[1], func(r rune) bool { return r == ' ' || r == '(' || r == ')' || r == '\t' }) {
			switch strings.ToUpper(tok) {
			case "OR", "AND", "WITH":
				continue
			}
			add(tok)
		}
	}
	// Count what the classifier did not account for, line by line. A
	// copyright line is exempt only while it looks like one (starts with
	// Copyright/(c)/©, names a year, is short) and only up to
	// maxExemptCopyright characters per file, so a sentence cannot hide
	// behind "(c)".
	off, exempted := 0, 0
	for _, line := range strings.SplitAfter(text, "\n") {
		exemptEnd := 0 // bytes of this line that may be exempt
		if copyrightLine.MatchString(line) && len(strings.TrimSpace(line)) <= maxCopyrightLine {
			exemptEnd = copyrightStatementEnd(line)
		}
		for i, r := range line {
			if covered[off+i] || unicode.IsSpace(r) || unicode.IsPunct(r) {
				continue
			}
			if i < exemptEnd && exempted < maxExemptCopyright {
				exempted++
				continue
			}
			unmatched++
		}
		off += len(line)
	}
	// Review phrases are looked for in the whole text, normalised so line
	// breaks, double spaces and hyphens do not hide them, including inside a
	// recognised license: the classifier's templates have wildcard spans (a
	// copyright holder, a "you may not use ..." gap) that can carry any words.
	// A hit is let through only inside the license's own standard wording.
	norm, noff := normalise(text)
	for _, ph := range reviewPhrases {
		for i := 0; ; {
			j := strings.Index(norm[i:], ph)
			if j < 0 {
				break
			}
			k := i + j
			i = k + 1
			if id := matchID[noff[k]]; id != "" && inStandardWording(norm, noff, matchID, k, ph, id) {
				continue
			}
			flags = append(flags, ph)
			break
		}
	}
	sort.Strings(ids)
	return ids, unmatched, flags
}

// evaluate applies the license policy to one module and records problems.
//
// Every license the classifier finds is checked in every file, reviewed or
// ignored ones included: a review can admit only the permissive ids it names
// (allowed, or reviewOnly), and nothing admits a denied family, so a GPL text
// added to a reviewed or ignored file still fails. A review or ignore line is
// pinned to the file's sha256, so it lapses when the file changes.
func evaluate(m *Module) {
	ids := map[string]bool{}
	rootLicense := false
	for _, f := range m.Files {
		if f.TooBig {
			m.Problems = append(m.Problems, fmt.Sprintf("%s: larger than %d bytes; not read", f.Name, maxFileSize))
			continue
		}
		pinned := ""
		switch {
		case f.Reviewed != nil:
			pinned = f.Reviewed.SHA256
		case f.Ignored != nil:
			pinned = f.Ignored.SHA256
		}
		stale := pinned != "" && pinned != f.SHA256
		if stale {
			m.Problems = append(m.Problems, fmt.Sprintf("%s: changed since policy.txt's review (sha256 now %s); read it again and update the line", f.Name, f.SHA256))
		}
		reviewed := f.Reviewed != nil && !stale

		for _, id := range f.IDs {
			if fam := deniedFamily(id); fam != "" {
				m.Problems = append(m.Problems, fmt.Sprintf("%s: %s is %s, which the license policy does not allow", f.Name, id, fam))
			} else if f.Ignored == nil && !allowed[id] && !(reviewed && contains(f.Reviewed.IDs, id)) {
				m.Problems = append(m.Problems, fmt.Sprintf("%s: %s is not on the allowed list (permissive licenses and MPL-2.0); if a person has read it and it is permissive, review the file in policy.txt (sha256 %s)", f.Name, id, f.SHA256))
			}
		}
		if f.Ignored != nil {
			continue
		}
		if len(f.Flags) > 0 && !reviewed {
			quoted := make([]string, len(f.Flags))
			for i, fl := range f.Flags {
				quoted[i] = `"` + fl + `"`
			}
			m.Problems = append(m.Problems, fmt.Sprintf("%s: mentions %s; a person has to read it and review it in policy.txt (sha256 %s)", f.Name, strings.Join(quoted, ", "), f.SHA256))
		}
		if f.Kind != "license" {
			continue
		}
		if !strings.Contains(f.Name, "/") {
			rootLicense = true
		}
		if reviewed {
			for _, id := range f.Reviewed.IDs {
				ids[id] = true
			}
			continue
		}
		for _, id := range f.IDs {
			ids[id] = true
		}
		if len(f.IDs) == 0 {
			m.Problems = append(m.Problems, fmt.Sprintf("%s: no known license recognised; read it and review it in policy.txt (sha256 %s)", f.Name, f.SHA256))
		} else if f.Unmatched > maxUnmatched {
			m.Problems = append(m.Problems, fmt.Sprintf("%s: %d characters are not part of a known license (%s); read them and review the file in policy.txt (sha256 %s)", f.Name, f.Unmatched, strings.Join(f.IDs, ", "), f.SHA256))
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
