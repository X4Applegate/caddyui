// SPDX-License-Identifier: Apache-2.0

package caddy

import "strings"

// CaddyfileHostMatchers returns the host matchers and expressions of the
// named matchers in a Caddyfile fragment such as a proxy host's Advanced
// config (T-1137), for the administrator's save-time host-name check:
//
//   - hostSets: the values of each host matcher as Caddy builds it. All
//     `host` lines of one `@name { ... }` block (or of one `not { ... }`
//     block inside it) are one matcher, as Caddy merges repeated lines of
//     one matcher; `@name host a b` and `not host a b` are one each.
//   - exprs: each `expression ...` (its arguments joined by a space, as
//     Caddy does) and each `@name <one quoted token>` shorthand.
//
// Only what is written in src is read: snippets it imports are not
// followed (the save preview still loads them when Caddy is reachable).
// ok is false when src does not lex; the caller leaves it to the other
// checks.
func CaddyfileHostMatchers(src string) (hostSets [][]string, exprs []string, ok bool) {
	toks, err := lexCaddyfile(src)
	if err != nil {
		return nil, nil, false
	}
	open := func(i int) bool { return i < len(toks) && toks[i].text == "{" && !toks[i].quoted }
	closing := func(i int) bool { return i < len(toks) && toks[i].text == "}" && !toks[i].quoted }
	// line returns the tokens from i to the end of its line.
	line := func(i int) []cfToken {
		j := i + 1
		for j < len(toks) && !cfIsNewLine(toks, j) {
			j++
		}
		return toks[i:j]
	}
	texts := func(ts []cfToken) []string {
		out := make([]string, 0, len(ts))
		for _, t := range ts {
			out = append(out, t.text)
		}
		return out
	}
	// one handles a single matcher line (`host a b`, `expression x`,
	// `not host a`), adding host values to *cur.
	var block func(i int) int
	one := func(ts []cfToken, cur *[]string) {
		if len(ts) == 0 || (ts[len(ts)-1].text == "{" && !ts[len(ts)-1].quoted) {
			return // a block form: left to Caddy
		}
		switch ts[0].text {
		case "host":
			*cur = append(*cur, texts(ts[1:])...)
		case "expression":
			if len(ts) > 1 {
				exprs = append(exprs, strings.Join(texts(ts[1:]), " "))
			}
		case "not":
			if len(ts) > 1 && ts[1].text != "{" {
				var set []string
				switch ts[1].text {
				case "host":
					set = texts(ts[2:])
				case "expression":
					if len(ts) > 2 {
						exprs = append(exprs, strings.Join(texts(ts[2:]), " "))
					}
				}
				if len(set) > 0 {
					hostSets = append(hostSets, set)
				}
			}
		}
	}
	// block reads a matcher block whose `{` is at i and returns the index
	// just past its `}`.
	block = func(i int) int {
		var cur []string
		for i++; i < len(toks) && !closing(i); {
			ts := line(i)
			if len(ts) >= 2 && ts[0].text == "not" && open(i+1) {
				i = block(i + 1)
				continue
			}
			// a line that opens some other block: skip it whole
			if open(i + len(ts) - 1) {
				i = cfSkipBlock(toks, i+len(ts)-1)
				continue
			}
			one(ts, &cur)
			i += len(ts)
		}
		if len(cur) > 0 {
			hostSets = append(hostSets, cur)
		}
		return i + 1
	}
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		if t.quoted || !strings.HasPrefix(t.text, "@") || len(t.text) < 2 || !cfIsNewLine(toks, i) {
			continue
		}
		ts := line(i)
		switch {
		case len(ts) == 2 && open(i+1):
			i = block(i+1) - 1
		case len(ts) == 2 && ts[1].quoted:
			exprs = append(exprs, ts[1].text)
			i++
		case len(ts) >= 2:
			var cur []string
			one(ts[1:], &cur)
			if len(cur) > 0 {
				hostSets = append(hostSets, cur)
			}
			i += len(ts) - 1
		}
	}
	return hostSets, exprs, true
}

// cfSkipBlock returns the index just past the `}` that balances the `{` at i.
func cfSkipBlock(toks []cfToken, i int) int {
	depth := 0
	for ; i < len(toks); i++ {
		if toks[i].quoted {
			continue
		}
		switch toks[i].text {
		case "{":
			depth++
		case "}":
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return i
}
