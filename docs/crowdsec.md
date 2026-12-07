# CrowdSec and AppSec

CaddyUI drives the [caddy-crowdsec-bouncer](https://github.com/hslatman/caddy-crowdsec-bouncer)
modules that `applegater/caddyui-caddy` ships with (v0.15.1: the `crowdsec` app, the
`http.handlers.crowdsec` IP-blocking handler and the `http.handlers.appsec` handler).

## Server level: Settings → Integrations → CrowdSec bouncer

- **Enable CrowdSec bouncer** and pick the Caddy servers it applies to. Every route on those
  servers then gets the `crowdsec` handler first: an IP with an active CrowdSec decision is
  refused (403) before the route does anything else.
- **Excluded hosts / Excluded paths** leave whole hostnames, or matching paths on every route,
  out of IP blocking.
- **AppSec** (issue #183) connects the same CrowdSec installation's
  [AppSec component](https://docs.crowdsec.net/docs/appsec/intro), a WAF that inspects each
  request (path, headers, body) with CrowdSec's virtual-patching rules and, if you install them,
  the OWASP Core Rule Set:
  - **AppSec URL**: the component's listen address, often `http://crowdsec:7422/`. Empty means
    AppSec is off. It authenticates with the bouncer API key above. CaddyUI refuses a URL that
    reaches a Caddy admin API (any server's admin address and port, or a loopback address on an
    admin port or on Caddy's default `2019`), a link-local or cloud metadata address, a numeric
    host that is not a standard dotted-quad IP address (`2130706433`, `127.1`, `0177.0.0.1`,
    `0x7f000001`), and the admin API paths `/load`, `/config`, `/adapt`, `/stop` and `/id`: the
    bouncer POSTs each inspected request's body to this URL.
  - **Request body sent to AppSec (KiB)**: from 1 to 102400 (100 MiB), default 10240 (10 MiB).
    AppSec inspects this much of a request body; the rest still reaches the upstream, uninspected.
    The bouncer holds this much of every request with a body on an AppSec route in Caddy's memory
    while it waits for the answer, and it runs before the route's own request body limit, so keep
    it as low as your uploads allow. A value outside the range saved by an earlier build is
    clamped when the config is built.
  - **AppSec timeout**: how long to wait for an answer, such as `2s`. Empty uses the bouncer's
    default (2s).
  - **Let requests through when AppSec is unavailable**: off by default, as in the bouncer. When
    AppSec cannot be reached or answers with an error, the request fails.

  Saving checks, through Caddy's `/adapt` (nothing is applied), that each selected Caddy has
  `http.handlers.appsec` and the AppSec options used. A bouncer older than v0.15 is refused there
  instead of breaking the next sync.

  > **Warning:** Caddy sends every request on an AppSec route to the AppSec URL with its body,
  > cookies and `Authorization` header. Over plain `http://` that traffic is readable on the way.
  > Keep `http://` for a CrowdSec on the same host or a private Docker network. When CrowdSec runs
  > on another host, use `https://` or a private link such as WireGuard.
  >
  > The AppSec component is shared by every account whose routes opt in. With fail-open off (the
  > default), requests on those routes are refused while it is unavailable.

## Per route: proxy hosts, redirections, Advanced routes

Each of the three forms has a **CrowdSec** card (design by
[@Thibault-MTZ](https://github.com/Thibault-MTZ)). On a proxy host it is under
*Security & Performance*; on a redirection, under *Access Control & Maintenance*; on an Advanced
route, under *Options*. Both boxes are unchecked by default, so existing routes keep the
server's CrowdSec policy and nothing is sent to AppSec:

- **Exclude this route from CrowdSec IP blocking**: the route gets no `crowdsec` handler. Its
  HTTP→HTTPS redirect on port 80, when Force SSL is on, is left out too. Other routes are not
  affected, including another route on the same hostname with a different path.
- **Enable AppSec inspection**: the route gets the `appsec` handler, after the `crowdsec`
  handler and before everything the route does (authentication, headers, the proxy or the
  redirect). Nothing happens until CrowdSec is enabled for the server and an AppSec URL is set.
  The form says so. With Force SSL on, the HTTP→HTTPS redirect on port 80 is not inspected;
  the HTTPS request it leads to is.

The server-level excluded hosts and paths apply to IP blocking only. A route that opts in to
AppSec is inspected on every path.

Generated handler order for a route with both boxes in their non-default state, and the default:

```json
{"match": [{"host": ["app.example.com"]}], "handle": [{"handler": "appsec"}, {"handler": "reverse_proxy", "...": "..."}]}
{"match": [{"host": ["app.example.com"]}], "handle": [{"handler": "crowdsec"}, {"handler": "reverse_proxy", "...": "..."}]}
```

### Who can change what

| | Administrator | Other accounts (user role) |
| --- | --- | --- |
| Exclude from CrowdSec IP blocking | yes | no: the box is shown disabled, and the server ignores a submitted value and keeps what is stored. A save that changes which requests the route answers removes the exclusion (see below) |
| Enable AppSec inspection | yes | yes, on their own routes (it only adds a check) |

Excluding a route undoes protection an administrator turned on, so only an administrator sets
it. The server enforces this: the model's normal save never writes the column, and only an
administrator's form save, or an administrator's clone, does. A copy made by "Also deploy to" or
a fleet sync takes the value from the stored source row, never from the request. The sync reads
each row's choices from the database and applies them to the route object it built for that
row. Nothing inside a route's JSON can select them, so an Advanced route cannot claim to be
excluded.

An exclusion covers the requests the route answered when an administrator set it. When a
non-admin saves the route with other domains, another path matcher, other Advanced routes (JSON
or Caddyfile text) or another listen address, in the form or through the REST API, the exclusion
is removed and CrowdSec protects the route again. The form warns about this beforehand, and the
page after the save says it happened. The API answer has `"crowdsec_exclusion_removed": true`. A
non-admin's clone of an excluded route is protected, and its page says so too. An administrator's
saves and clones keep the exclusion.

On port 80, the HTTP→HTTPS redirect of an excluded Force SSL row is left without the `crowdsec`
handler only when no protected row answers for the same host name, or for a wildcard covering it.
The redirect matches the host name only, so an excluded `/status` route must not take the
redirect of the rest of the site with it. A host name with `*` anywhere but its first label
(`x.*.example.com`) is treated as overlapping every other name, so its redirect keeps `crowdsec`.

A non-admin's own Advanced route may still contain `crowdsec` or `appsec` handlers. CaddyUI did
not refuse them before this change and does not now. They only add checks and cannot remove the
`crowdsec` handler CaddyUI puts in front of the route. If the server has no CrowdSec app
configured, Caddy refuses the config and the sync leaves that route out, as it does for any
route Caddy refuses.

The REST API returns `crowdsec_skip` and `appsec_enabled` read-only for each row. A new row
created through the API, a JSON import or a Caddyfile import starts with both off.

### Finer control inside one Advanced route

The two boxes apply to a whole row. An administrator who needs a split inside one Advanced route
can use the bouncer's own Caddyfile directives there, inside a `route` block, since they have no
default directive order:

```caddyfile
# Advanced route with "Exclude this route from CrowdSec IP blocking" ticked:
# protect everything except the webhook path, and inspect /api with AppSec.
app.example.com {
	@guarded not path /webhooks/*
	route @guarded {
		crowdsec
	}
	route /api/* {
		appsec
	}
	reverse_proxy app:8080
}
```

The `crowdsec` app itself (LAPI, key, AppSec URL) still comes from Settings; the directives only
place the handlers.

## Not in this version

- **Path or method exceptions for AppSec** (for example, skip inspection of a large upload
  endpoint, or of `PUT`) are not configured in CaddyUI. They belong in the AppSec configuration of
  CrowdSec (an `appsec-config` with `on_match` / `pre_eval` hooks), where they apply to every
  bouncer. The request body limit above also keeps large uploads from being buffered whole.
- The REST API does not set the two options yet. Use the forms.
