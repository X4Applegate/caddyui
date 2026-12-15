package main

import (
	_ "embed"
	"fmt"
	"net/url"
	"strings"
)

//go:embed policy.txt
var defaultPolicy string

// Policy holds the reviewed exceptions to the automatic license check.
type Policy struct {
	Unlicensed map[string]*UnlicensedEntry
	Files      map[string]map[string]*FileOverride // module path -> file -> review
	Ignore     map[string]map[string]string        // module path -> file -> reason
}

// UnlicensedEntry is a module that publishes no license upstream. It ships
// only because a license has been requested, and the notice says where.
type UnlicensedEntry struct {
	Path     string
	IssueURL string
}

// FileOverride records a person's reading of one license file: text the
// classifier cannot fully recognise (an aggregated third-party list, a
// public-domain dedication), or a permissive license that is not on the
// global list. The ids it names are what the notices show for the file, and
// are admitted for that file only. A denied family (GPL, AGPL, LGPL, SSPL,
// BUSL, ...) can never be named.
type FileOverride struct {
	IDs    []string
	Reason string
}

// ParsePolicy reads policy.txt. Unknown directives, malformed lines, and
// overrides naming a non-allowed license are errors, so a typo cannot quietly
// widen the policy.
func ParsePolicy(text string) (*Policy, error) {
	p := &Policy{
		Unlicensed: map[string]*UnlicensedEntry{},
		Files:      map[string]map[string]*FileOverride{},
		Ignore:     map[string]map[string]string{},
	}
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
		case "license-file":
			if len(f) < 5 {
				return nil, fmt.Errorf("policy line %d: want `license-file <module> <file> <SPDX>[,<SPDX>...] <reason>`", n)
			}
			ids := strings.Split(f[3], ",")
			for _, id := range ids {
				if fam := deniedFamily(id); fam != "" {
					return nil, fmt.Errorf("policy line %d: %s is %s; a review cannot admit it", n, id, fam)
				}
				if id == "" {
					return nil, fmt.Errorf("policy line %d: empty license id", n)
				}
			}
			if p.Files[f[1]] == nil {
				p.Files[f[1]] = map[string]*FileOverride{}
			}
			if _, dup := p.Files[f[1]][f[2]]; dup {
				return nil, fmt.Errorf("policy line %d: %s %s listed twice", n, f[1], f[2])
			}
			p.Files[f[1]][f[2]] = &FileOverride{IDs: ids, Reason: strings.Join(f[4:], " ")}
		case "ignore-file":
			if len(f) < 4 {
				return nil, fmt.Errorf("policy line %d: want `ignore-file <module> <file> <reason>`", n)
			}
			if p.Ignore[f[1]] == nil {
				p.Ignore[f[1]] = map[string]string{}
			}
			p.Ignore[f[1]][f[2]] = strings.Join(f[3:], " ")
		default:
			return nil, fmt.Errorf("policy line %d: unknown directive %q", n, f[0])
		}
	}
	return p, nil
}
