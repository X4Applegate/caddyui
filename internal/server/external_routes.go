// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// Only the route lists replaced by applyRoutes, applyPlainHTTPServer and
// applyRawListenServers are at risk. Other HTTP servers belong to their owners.
type routeInventory map[string][]routeMark

type routeMark struct {
	Hosts string
	Sum   string
}

type routeChange struct {
	Listener string
	Hosts    string
	Kind     string
}

var routeLabel = regexp.MustCompile(`^[a-zA-Z0-9._:*-]{1,253}$`)

func inventoryRoutes(cfg map[string]any) (routeInventory, error) {
	apps, _ := cfg["apps"].(map[string]any)
	httpApp, _ := apps["http"].(map[string]any)
	servers, _ := httpApp["servers"].(map[string]any)
	out := routeInventory{}
	for name, value := range servers {
		if name != "srv0" && name != "caddyui_http" && !strings.HasPrefix(name, rawListenServerPrefix) {
			continue
		}
		srv, _ := value.(map[string]any)
		// The builder uses typed slices too. Normalize them to the same JSON
		// representation as a GET from Caddy, without changing either config.
		raw, err := json.Marshal(srv["routes"])
		if err != nil {
			return nil, err
		}
		var routes []map[string]any
		if err := json.Unmarshal(raw, &routes); err != nil {
			return nil, err
		}
		if !routeLabel.MatchString(name) {
			name = fmt.Sprintf("%s%x", rawListenServerPrefix, sha256.Sum256([]byte(name)))
		}
		for _, route := range routes {
			hosts := slices.DeleteFunc(hostsFromRoute(route), func(h string) bool { return !routeLabel.MatchString(h) })
			slices.Sort(hosts)
			// Hash the full route, including nested handlers. Store no header,
			// URL, request path, upstream credentials or response body.
			b, err := json.Marshal(route)
			if err != nil {
				return nil, err
			}
			out[name] = append(out[name], routeMark{strings.Join(slices.Compact(hosts), ", "), fmt.Sprintf("%x", sha256.Sum256(b))})
		}
	}
	return out, nil
}

// Group by matcher for display only. Preserve order and multiplicity when
// comparing: more than one route may match a host, or have no host at all.
func routeDifferences(written, live routeInventory) []routeChange {
	listeners := routeInventory{}
	maps.Copy(listeners, written)
	maps.Copy(listeners, live)
	var changes []routeChange
	for _, name := range slices.Sorted(maps.Keys(listeners)) {
		before, after := written[name], live[name]
		if slices.Equal(before, after) {
			continue
		}
		type pair struct{ old, new []string }
		groups := map[string]pair{}
		for _, m := range before {
			g := groups[m.Hosts]
			g.old = append(g.old, m.Sum)
			groups[m.Hosts] = g
		}
		for _, m := range after {
			g := groups[m.Hosts]
			g.new = append(g.new, m.Sum)
			groups[m.Hosts] = g
		}
		start := len(changes)
		for _, host := range slices.Sorted(maps.Keys(groups)) {
			g := groups[host]
			kind := "changed"
			switch {
			case slices.Equal(g.old, g.new):
				continue
			case len(g.old) == 0:
				kind = "added"
			case len(g.new) == 0:
				kind = "removed"
			}
			changes = append(changes, routeChange{name, host, kind})
		}
		if len(changes) == start {
			changes = append(changes, routeChange{name, "", "reordered"})
		}
	}
	return changes
}
