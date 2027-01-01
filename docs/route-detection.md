# Review HTTP route changes

If another tool writes to Caddy, open **Import from Caddy** (`/import`) as an
administrator before syncing. The report compares live HTTP routes with the
last configuration CaddyUI successfully applied to the selected server.
Opening the page only reads the configuration. **A sync can still replace
these changes.**

## Reading the report

- Each server gets its own reference when Caddy first accepts a full
  configuration from CaddyUI. Previews, syncs, rollbacks and snapshot
  restores update it. Changing the admin endpoint starts a fresh comparison.
- A live report groups additions, removals and edits by listener and host.
  It also detects changes in route order. A changed hostname can appear as a
  removal and an addition.
- A dashboard warning links to the live report. Repeated observations of the
  same change share one notification through the configured channels.
- An edit can happen between health checks. CaddyUI also checks the
  configuration it replaces, including before a preview. When the routes
  match again, the dashboard links to the last dated report. Only the most
  recent report is kept.

The report stores labels and fingerprints. It cannot restore a route.
The existing import button still imports all eligible entries from the
**live** configuration. Review the list before using it.

## Scope and limits

Detection covers the route lists CaddyUI writes in `srv0`, `caddyui_http`
and `caddyui_listen_*`. It skips external servers and other configuration
sections. It cannot identify which tool made a change.

The regular 30-second health check reuses its existing response. If the
response is incomplete, invalid or larger than 1 MiB, the check skips the
comparison. The import page and sync use full reads. A change that disappears
before any read can go unnoticed.

The configuration preview masks known sensitive fields. Treat the full
preview as private, especially if you use custom Caddy modules.
