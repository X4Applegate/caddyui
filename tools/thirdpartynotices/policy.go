package main

import (
	_ "embed"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

//go:embed policy.txt
var defaultPolicy string

// Policy holds the reviewed exceptions to the automatic license check.
type Policy struct {
	Unlicensed map[string]*UnlicensedEntry
	Files      map[string]map[string]*FileOverride // module path -> file -> review
	Ignore     map[string]map[string]*IgnoreEntry  // module path -> file -> reason
}

// UnlicensedEntry is a module that publishes no license upstream. It ships
// only because a license has been requested, and the notice says where.
type UnlicensedEntry struct {
	Path     string
	IssueURL string
}

// FileOverride records a person's reading of one license file: text the
// classifier cannot fully recognise (an aggregated third-party list, a
// public-domain dedication), a phrase that needs reading, or a permissive
// grant outside the allowed list. It is pinned to the file's sha256 and lapses
// when the file changes. The ids it names are what the notices show for the
// file and must be allowed or reviewOnly; a denied family can never be named,
// and the classifier's own findings in the file are still checked.
type FileOverride struct {
	SHA256 string
	IDs    []string
	Reason string
}

// IgnoreEntry excludes one file (for code that is never linked: a logo's
// terms, a prebuilt Windows DLL's license). Pinned to the file's sha256, and
// the file is still checked for denied licenses.
type IgnoreEntry struct {
	SHA256 string
	Reason string
}

var sha256Field = regexp.MustCompile(`^sha256:([0-9a-f]{64})$`)

// ParsePolicy reads policy.txt. Unknown directives, malformed lines, and
// reviews naming a license outside allowed/reviewOnly are errors, so a typo
// cannot quietly widen the policy.
func ParsePolicy(text string) (*Policy, error) {
	p := &Policy{
		Unlicensed: map[string]*UnlicensedEntry{},
		Files:      map[string]map[string]*FileOverride{},
		Ignore:     map[string]map[string]*IgnoreEntry{},
	}
	seen := map[string]bool{}
	for i, line := range strings.Split(text, "\n") {
		n := i + 1
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		switch f[0] {
		case "unlicensed":
			if len(f) != 3 {
				return nil, fmt.Errorf("policy line %d: want `unlicensed <module> <issue-url>`", n)
			}
			u, err := url.Parse(f[2])
			if err != nil || u.Scheme != "https" || u.Host == "" {
				return nil, fmt.Errorf("policy line %d: %q is not an https URL", n, f[2])
			}
			if _, dup := p.Unlicensed[f[1]]; dup {
				return nil, fmt.Errorf("policy line %d: %s listed twice", n, f[1])
			}
			p.Unlicensed[f[1]] = &UnlicensedEntry{Path: f[1], IssueURL: f[2]}
		case "license-file", "ignore-file":
			want := 5
			usage := "`license-file <module> <file> sha256:<hex> <SPDX>[,<SPDX>...] <reason>`"
			if f[0] == "ignore-file" {
				want, usage = 4, "`ignore-file <module> <file> sha256:<hex> <reason>`"
			}
			if len(f) < want+1 {
				return nil, fmt.Errorf("policy line %d: want %s", n, usage)
			}
			sum := sha256Field.FindStringSubmatch(f[3])
			if sum == nil {
				return nil, fmt.Errorf("policy line %d: %q is not sha256:<64 lower-case hex>; the line must pin the text that was read", n, f[3])
			}
			key := f[1] + "\x00" + f[2]
			if seen[key] {
				return nil, fmt.Errorf("policy line %d: %s %s listed twice", n, f[1], f[2])
			}
			seen[key] = true
			if f[0] == "ignore-file" {
				if p.Ignore[f[1]] == nil {
					p.Ignore[f[1]] = map[string]*IgnoreEntry{}
				}
				p.Ignore[f[1]][f[2]] = &IgnoreEntry{SHA256: sum[1], Reason: strings.Join(f[4:], " ")}
				continue
			}
			ids := strings.Split(f[4], ",")
			for _, id := range ids {
				if fam := deniedFamily(id); fam != "" {
					return nil, fmt.Errorf("policy line %d: %s is %s; a review cannot admit it", n, id, fam)
				}
				if !allowed[id] && !reviewOnly[id] {
					return nil, fmt.Errorf("policy line %d: %q is neither allowed nor review-admissible (%s); a review cannot admit it", n, id, reviewOnlyList())
				}
			}
			if p.Files[f[1]] == nil {
				p.Files[f[1]] = map[string]*FileOverride{}
			}
			p.Files[f[1]][f[2]] = &FileOverride{SHA256: sum[1], IDs: ids, Reason: strings.Join(f[5:], " ")}
		default:
			return nil, fmt.Errorf("policy line %d: unknown directive %q", n, f[0])
		}
	}
	return p, nil
}

func reviewOnlyList() string {
	var ids []string
	for id := range reviewOnly {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return "allowed list plus " + strings.Join(ids, ", ")
}
