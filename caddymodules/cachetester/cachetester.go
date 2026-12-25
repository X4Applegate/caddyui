// SPDX-License-Identifier: Apache-2.0

// Package cachetester adds CaddyUI's experimental HTTP cache (issue #304) to
// a Caddy build: the Souin cache handler together with the Otter storage.
//
// The two belong together. cache-handler falls back to a storage without any
// size limit when the storage named in its config is not compiled in, and only
// logs an error. Importing both here makes that impossible, and the global
// option below lets CaddyUI ask a running Caddy for exactly this module.
//
// It is for testing, not for production, and it is only in the
// applegater/caddyui-caddy:cache-tester image. See docs/cache-tester.md.
package cachetester

import (
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"

	_ "github.com/caddyserver/cache-handler"
	_ "github.com/darkweak/storages/otter/caddy"
)

// Option is the global Caddyfile option that shows this module is present.
// It takes no arguments and configures nothing.
const Option = "caddyui_cache_tester"

func init() {
	httpcaddyfile.RegisterGlobalOption(Option, func(d *caddyfile.Dispenser, _ any) (any, error) {
		d.Next() // the option name
		if d.NextArg() || d.NextBlock(0) {
			return nil, d.ArgErr()
		}
		return nil, nil
	})
}
