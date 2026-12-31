# Changelog

All notable changes to **Caddy UI** are documented here.  
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/) · Versioning follows [Semantic Versioning](https://semver.org/).

---

## [Unreleased]

## [2.80.2] - 2027-01-01 - Security: Coraza WAF and certificate modules in the Caddy image

Security release for **`applegater/caddyui-caddy`**. **Update that image if you use the WAF** (a middleware profile with the WAF on), or if you added an `acme_server` yourself. The CaddyUI app has no change of its own. No database change and no change to generated Caddy config; Caddy stays at 2.11.9 and the other plugins keep their versions. Rollback: `applegater/caddyui-caddy:v2.80.1`.

**Read this before you update if you use the WAF.** You can make the changes now: the new settings also work on the image you run today.

- **Requests with more than 1000 values or more than 100 files are now refused with 400** when the WAF is set to block. It counts form fields, query arguments and every single value in a JSON body, so 600 rows with 4 columns are too many. If your app sends that much, add these lines under **Custom directives** in the middleware profile:

  ```
  SecArgumentsLimit 5000
  SecUploadFileLimit 500
  ```

- **If you set `tx.allowed_methods` or `tx.allowed_http_versions` yourself, put each entry between pipes.** With the old format, the new OWASP rules answer 403 to every request.

  ```
  old: setvar:'tx.allowed_methods=GET HEAD POST OPTIONS'
  new: setvar:'tx.allowed_methods=|GET| |HEAD| |POST| |OPTIONS|'
  new: setvar:'tx.allowed_http_versions=|HTTP/1.1| |HTTP/2| |HTTP/2.0|'
  ```

- **If you wrote rules with `REQUEST_URI`:** the address is now decoded once. A rule that looks for `/a%20b` no longer matches; look for `/a b`, or use `REQUEST_URI_RAW` for the address as it was sent.
- **If you wrote rules with `@rx`:** `^` and `$` now mean the start and end of the whole value, not of each line. Put `(?m)` in front of the pattern for the old meaning.
- With the Core Rule Set off, a request with an unusual charset (for example `windows-1251` or `utf-16`) or with two `Content-Type` headers is now refused as well. With it on, those charsets were already refused.

### Security

- **Coraza 3.9.0** (from 3.8.1), with coraza-caddy 2.7.1. 116 published advisories cover 3.8.1: 5 high, 110 medium, 1 low. The high ones let a request use too much CPU or memory; most of the others let a crafted request get past a rule. None has a CVE number, so Trivy and other scanners show nothing. They only matter where the WAF is on.
- **OWASP Core Rule Set 4.32.0** (from 4.25.0). 14 published advisories cover 4.25.0, 1 of them critical: a crafted request could get past the SQL injection rules of paranoia level 2.
- **smallstep/certificates 0.31.0.** Fixes 8 advisories, 2 of them critical, most of them in its ACME server and SCEP code. Caddy uses the ACME part only for `acme_server`, which CaddyUI never turns on by itself, and has no SCEP.
- Fixed versions of six more modules: regexp2 2.19.0, go-urlpattern 1.2.1, pkcs7 0.3.0, grpc-gateway 2.35.0, go-openapi/validate 1.2.3 and go-openapi/swag/yamlutils 0.31.0. None is known to be reachable with a configuration that CaddyUI writes.

### Changed

- **The weekly advisory check reads every page.** GitHub returns at most 100 advisories at a time, and the check stopped after the first page, so some of the Coraza ones were missing. It also looks up the OWASP rule set where its advisories are published, and compares a replaced module by the version that is really in the image.

## [2.80.1] - 2026-12-30 - Saves survive a dropped Caddy connection

Patch release. No database change and no change to generated Caddy config. `applegater/caddyui-caddy` is rebuilt with the same Caddy, plugins and plugin versions, and with the current Alpine packages; it fixes nothing that `:v2.79.0-p1` doesn't already fix, so there is no hurry to update it. The `:cache-tester` image is not rebuilt. Rollback: `applegater/caddyui:v2.80.0`.

### Changed

- **French translation completed.** The proxy host, redirection, certificate and middleware profile forms, including the HTTP cache options, and the webhook settings are now in French. Thanks @Thibault-MTZ. (#320)
- Go dependencies: golang.org/x/crypto 0.62.0, AWS SDK for Go v2 1.51.1 (Route 53 1.76.1, credentials 1.22.2), cel-go 0.33.5. (#321)
- The two Caddy plugin modules in this repository now list the fixed versions of their dependencies. This clears the Dependabot alerts from December 25 to 30. The published images already used the fixed versions. (#318, #325)

### Fixed

- **A save no longer fails when Caddy drops the connection.** After every config change Caddy restarts its admin API, and it can drop a request that arrives at that moment. The save then failed with `EOF` or `connection reset by peer`, although nothing was wrong. CaddyUI now reads the config back and sends the change once more. If someone changed Caddy outside CaddyUI in between, a save stops with the usual message and keeps their change (this needs Caddy's ETag, which a proxy in front of the admin API can remove). Thanks @Thibault-MTZ for noticing it. (#322)

## [2.80.0] - 2026-12-25 - Experimental HTTP cache for testers

Feature release. **The cache is off by default and for testing only.** `applegater/caddyui-caddy` keeps its modules; use `:stable` or `:v2.79.0-p1`, which carries five Alpine (busybox) security fixes from the same day. The cache is only in the separate `:cache-tester` image. Four columns are added to `middleware_profiles` on first start (SQLite and MariaDB). No change to generated Caddy config while the cache is off. Rollback: `applegater/caddyui:v2.79.0`; it ignores the new columns, and the cache is off again after the next sync.

### Added

- **Experimental HTTP cache, for testers.** A middleware profile can keep static files (CSS, JavaScript, images, fonts) in Caddy's memory for every proxy host that uses it. **Do not use it in production:** the cache library still has known bugs. It is off by default and needs a separate Caddy image, `applegater/caddyui-caddy:cache-tester`; the normal image does not contain the cache, and CaddyUI refuses a cache profile on it. Only `GET` and `HEAD` requests without a cookie or `Authorization` header use the cache, only files the upstream marks cacheable are stored, every host has its own part of the cache, and memory use is limited. Hosts of non-admin accounts and hosts with client certificates never use it. **Turn the cache off in CaddyUI before you change back to the normal Caddy image**, or Caddy does not start. How to test: [docs/cache-tester.md](docs/cache-tester.md). Thanks @csc-EricWu. (#304, #310)

### Changed

- **Saving a proxy host with a middleware profile also checks the servers it is deployed to.** If one of them has no Coraza WAF module (or cannot run the experimental cache), the save is refused and names that server. Before, that server refused its whole config afterwards. (#310)

## [2.79.0] - 2026-12-24 - Saves no longer overwrite outside changes, translatable forms

Feature release. **CaddyUI only:** `applegater/caddyui-caddy` is unchanged and stays at v2.78.1. No schema change. Generated Caddy config changes only when a stale certificate policy is removed (see Fixed). **Before upgrading**, read the note about `tls internal` sites under Fixed. Rollback: `applegater/caddyui:v2.78.4`; it does not bring removed policies back.

### Added

- **The proxy host, redirection, certificate and middleware profile forms can be translated.** 1,204 new texts, all translated into Simplified Chinese. The other languages show English for them until they are translated. Thanks @csc-EricWu. (#306)

### Changed

- **A save no longer overwrites a change made in Caddy at the same time.** CaddyUI now sends each server's ETag with its writes, so Caddy refuses one that is based on an old config. The save or sync then stops, tells you the live config changed outside CaddyUI, keeps a snapshot, writes an Activity Log entry (`sync_config_conflict`) and sends a notification. Nothing is retried automatically: look at the change, then save or sync again. Changes made before the save are still replaced, as before. Without an ETag (a proxy in front of the admin API that removes or changes it), saves work as before, without this protection. In the REST API such a conflict answers `409` with `"saved": true`. Thanks @Thibault-MTZ. (#314, #293)

### Fixed

- **A domain that leaves an internal-CA host gets a public certificate again.** CaddyUI now remembers which domains it put into its own internal-CA and DNS-01 certificate policies on each server, and a sync removes those no host needs any more, including after the last internal-CA host is deleted. Policies from a Caddyfile import, from a running Caddy you adopted, or added by hand are kept. Each cleanup is listed in the Activity Log (`sync_tls_policy_cleanup`). **After upgrading**, the first sync also cleans up domains already stuck: an internal-CA policy for a proxy host with Internal CA off is removed, and the domain gets a public certificate. If you imported such a site with `tls internal` and want to keep its internal certificate, turn on Internal CA for that host before upgrading. Thanks @csc-EricWu. (#308, fixes #307)
- **Saving a host on an external (read-only) server no longer writes to its Caddy.** The check before a save loaded the config there. (#314)
- **After Caddy refused a non-admin's route, a failed sync could put a server's old config back on the default server instead.** It now goes back to the server it came from. Thanks @Thibault-MTZ. (#314)
- **Proxy host form on translated pages.** In languages other than English, Simple mode did not hide the section links. They now follow Simple and Advanced mode in every language, and a link opens its section every time. The field search works on Proxy Hosts → Defaults. Thanks @csc-EricWu. (#306)

## [2.78.4] - 2026-12-23 - Time zone sign-in fix, Port check fix, desktop scrollbar fix

Patch release. **CaddyUI only:** `applegater/caddyui-caddy` is unchanged and stays at v2.78.1. No schema change and no change to generated Caddy config. Rollback: `applegater/caddyui:v2.78.3`.

### Fixed

- **Sign-in and the server list work in every time zone.** With `TZ` set to a zone whose name is a four-digit offset (Asia/Colombo, Asia/Kathmandu, Asia/Tehran, Asia/Kabul, Pacific/Chatham), SQLite installs could not read sessions back, so nobody could sign in, and the server list failed after the first health check. These times are now stored in UTC. On the first start, the unreadable times are cleared: the last-contact time comes back with the next health check. MariaDB was not affected; in one of these zones, start v2.78.4 once on SQLite before copying the database to MariaDB. Thanks @ShuklaCS for the report. (#316)
- **False "Port: unreachable".** When Caddy has no upstream entry for a host, the Port dot now only opens a TCP connection to the upstream instead of sending HTTP requests to the bare address. Virtual hosts that close a request for an unknown Host, and https upstreams with a self-signed certificate, no longer show red. The App dot still checks HTTP. Thanks @ShuklaCS. (#303)
- **No second scrollbar on desktop.** Expanding Tags & notes on a long proxy host or redirection form, or picking a server type on the new-server page, no longer adds a second scrollbar and blank space below the page. Mobile is unchanged. Thanks @csc-EricWu. (#312)

### Changed

- Go dependencies: golang.org/x/net 0.65.0, golang.org/x/crypto 0.61.0, AWS SDK for Go v2 1.49.1 (Route 53 1.74.0, credentials 1.21.11). (#311)

## [2.78.3] - 2026-12-20 - Complete Russian and Simplified Chinese, CJK table fix

Patch release. **CaddyUI only:** `applegater/caddyui-caddy` is unchanged and stays at v2.78.1. No schema change and no change to generated Caddy config. Rollback: `applegater/caddyui:v2.78.2`.

### Added

- **Russian: the whole interface catalog is translated** (1,756 new strings). Thanks @tkkost. (#300)
- **Simplified Chinese: the whole interface catalog is translated** (1,754 new strings). Technical names such as DNS and provider names stay in English. Thanks @csc-EricWu. (#302)

### Fixed

- **Proxy host and redirection tables in Simplified Chinese.** The Owner, Status and Actions columns no longer squeeze to one character per line; short cells stay on one line, and the Source column still wraps. Thanks @csc-EricWu. (#305)

## [2.78.2] - 2026-12-20 - Security: client certificate CA files are admin-only

Security release for installs with non-admin accounts (see Security). **CaddyUI only:** `applegater/caddyui-caddy` is unchanged and stays at v2.78.1. One column is added to `proxy_hosts` on first start (SQLite and MariaDB): on hosts owned by an administrator or by no one, the client certificate CA files in use are approved as they are, so those hosts are not affected. **After upgrading**, a host owned by a non-admin account that uses client certificate CA files is not deployed until an administrator approves its files on the host's edit page (**Approve these CA files**); the Activity Log names each such host (`tenant_route_skipped`). Rollback: `applegater/caddyui:v2.78.1`. It ignores the new column, and non-admin accounts can then set CA files again.

### Security

- **Only an administrator sets the trusted CA files of client certificate authentication (mTLS).** Since v2.64.0 a proxy host's *Trusted CA certificate files* (`client_auth_ca_files`) are paths Caddy reads from its own filesystem when it loads the config, but non-admin accounts could set them to any path. A non-admin account could use that to find out whether files exist inside the Caddy container, or name a device or very large file that Caddy reads in full, which can exhaust its memory. File contents were never shown. Now a non-admin account's save (form, REST API, JSON import and every other path that creates or edits a proxy host) is refused unless the list is the one an administrator set for that host, or the one in **Proxy Hosts → Defaults**. Turning client certificate authentication off is still allowed, and the form shows the list read-only to non-admin accounts. A host owned by a non-admin account whose CA files no administrator approved, including one saved by an earlier version, is not deployed (rather than deployed without client certificate checks), is left out of the Caddyfile export, and is named once in the Activity Log (`tenant_route_skipped`). An administrator approves the list by ticking **Approve these CA files** on the host's edit page, by changing the list, or by sending it in a REST update; an administrator's save that changes something else leaves it unapproved. A non-admin account's Caddyfile text (an Advanced route, a proxy host's Advanced config, a pasted Caddyfile) may also no longer use `trusted_ca_cert_file` or `trusted_leaf_cert_file`, which Caddy reads while it adapts the text. Hosts owned by administrators are not affected. Affects installs with non-admin accounts on **v2.64.0 through v2.78.1**. Thanks to Ugur Celik (@ucsurf) for the report. ([GHSA-7r49-7hqm-pjx9](https://github.com/X4Applegate/caddyui/security/advisories/GHSA-7r49-7hqm-pjx9), T-1437)

## [2.78.1] - 2026-12-15 - License notices, no reload on an unchanged sync

Patch release: no schema change and no new setting. Both images are rebuilt: `applegater/caddyui` and `applegater/caddyui-caddy` now carry their license files. The caddyui-caddy image is built from the same Caddy version and module set as v2.76.3; only the license files are new. Generated Caddy config changes only in the order of four lists, so a sync with nothing to change no longer reloads Caddy. Rollback: `applegater/caddyui:v2.78.0` and `applegater/caddyui-caddy:v2.76.3`.

### Added
- **License notices ship with every image and release archive.** `applegater/caddyui` and `applegater/caddyui-caddy` now carry `LICENSE`, `NOTICE` and `THIRD_PARTY_NOTICES` in `/usr/share/licenses/caddyui/`, and the release archives add `NOTICE` and `THIRD_PARTY_NOTICES` next to `LICENSE`. `THIRD_PARTY_NOTICES` is generated at build time from the module list inside the binary that ships, so it cannot drift from it: every linked Go module with its license text (and any NOTICE file), the Go standard library, where to get the exact source of the MPL-2.0 modules, and the three Caddy plugin modules that publish no license upstream, each with the issue asking for one (caddy-dns/digitalocean#19, caddy-dns/namecheap#22, hslatman/ipstore#11). The CaddyUI image also names the Alpine CA bundle and time zone data it copies. The generator (`tools/thirdpartynotices`) enforces the license policy: a build, release or CI run fails when a linked module has no license and is not on the reviewed list, or when a GPL, AGPL, LGPL, SSPL, BUSL or other non-permissive license appears; MPL-2.0 is allowed. CI checks both binaries on every pull request. (T-1402)

### Changed
- **README and Docker Hub pages say CaddyUI is a community project.** "CaddyUI is a community project built for Caddy. It isn't made by the Caddy team. Caddy® is a registered trademark of Stack Holdings GmbH." (T-1402)

### Fixed
- **A sync with nothing to change no longer reloads Caddy.** Caddy skips the reload when the config it is sent is byte-identical to the running one, but four lists in CaddyUI's config came out in a different order on every sync: `automatic_https.skip_certificates` (hosts with a custom certificate, or covered by a managed wildcard), `logs.skip_hosts` (hosts with access logging off), the DNS-01 automation policies when more than one DNS provider, credential profile or Route 53 zone is in use, and a redirection host's list of response headers to remove. So every hourly auto-sync was a full Caddy reload, and two snapshots of the same config never compared equal. The lists are now sorted, so the same database always produces the same config. The contents of the lists are unchanged. `applegater/caddyui-caddy` is not affected. (T-1404)

## [2.78.0] - 2026-12-15 - Discord and Slack webhooks, snapshot fix

Minor release: a new setting, **Settings → Notifications → Webhook format** (default Auto; webhooks to any URL other than Discord or Slack get the same JSON as before). **CaddyUI only:** `applegater/caddyui-caddy` is unchanged and stays at v2.76.3. No schema change and no change to generated Caddy config. Rollback: `applegater/caddyui:v2.77.0`. It ignores the new setting, so a Discord or Slack webhook goes back to receiving CaddyUI's own JSON, which those services reject.

### Added
- **Notification webhooks in Discord and Slack format.** **Settings → Notifications** has a new **Webhook format** choice: Auto (the default), Generic JSON, Discord or Slack. On Auto, a Discord webhook URL (`https://discord.com/api/webhooks/…`, also `discordapp.com`) gets a Discord embed with the alert title, the message, a colour for its severity and the time, and a Slack incoming webhook (`https://hooks.slack.com/services/…`) gets a Slack message. Every other URL keeps CaddyUI's own JSON, byte for byte, so existing webhooks see no change. Pick Slack by hand for Slack-compatible receivers such as Mattermost. Every notification uses the chosen format: certificate expiry, live-certificate expiry, upstream down/recovered, proxy host created/updated/deleted and the test button. The webhook secret (`X-Signature-256`) is sent with the Generic format only. Text from an alert can't ping `@everyone` or `<!channel>` and can't render as a link. Thanks @AlexTryHarder. (#294)

### Changed
- **The "Send test webhook" button tells you what went wrong.** It sends the test in the chosen format and only reports success for a 2xx answer. On failure it shows the HTTP status instead of "Sent! HTTP 400", and for Discord and Slack also their error text, for example `Cannot send an empty message`. A Generic receiver's response text goes to the log only, so the button can't be used to read an internal service's replies. The test is now signed like a real notification when a secret is set and the format is Generic. Webhook deliveries time out after 15 seconds, and a failed delivery is logged with its status and the receiver's answer, never with the webhook URL's token. (#294)
- **Russian:** the LAN/WAN client filter on the Analytics pages and its data-retention hints are now translated. Thanks @tkkost. (#291)
- **Dependencies:** Go module updates from Dependabot: `aws-sdk-go-v2` 1.48.2 → 1.49.0 (with `credentials` 1.21.7 and `service/route53` 1.73.3), `coreos/go-oidc/v3` 3.21.0 → 3.22.0 and `modernc.org/sqlite` 1.63.0 → 1.64.0. go-oidc 3.22 also accepts ID tokens signed with ML-DSA (ML-DSA-44/65/87, RFC 9964) when the identity provider advertises them, and reads ID tokens in compact form only, as OpenID Connect requires; sign-in with RSA, ECDSA and EdDSA providers is unchanged. The SQLite driver update brings faster row scanning and opt-in features CaddyUI does not use; stored data and query results are unchanged. Tested on SQLite and MariaDB 11.4. `applegater/caddyui-caddy` is not affected. (#292)

### Fixed
- **The automatic snapshot of a save now holds the config from before the save, including changes made outside CaddyUI.** Before saving a proxy host, redirection, Advanced route, certificate, Layer4 proxy or middleware-profile default, CaddyUI checks the new config by loading it into Caddy (Caddy ignores `validate_only`), and that load replaces the live config. The save's own sync then took its "auto: before sync" snapshot from the live config it found, which was already the checked one, so routes added through the Caddy API were missing from the snapshot. The check now remembers the live config it replaced, and the save's sync snapshots that instead. It is used only while the live config is still exactly what the check loaded; if anything changed it in between, the sync snapshots the live config as before. Still one automatic snapshot per save, the **Automatic snapshots** setting and the 20-snapshot limit apply as before, and on a fleet each server keeps its own. The post-apply checks' automatic rollback now also goes back to the config from before the save, not to the checked one. A manual **Sync** was not affected. A save still replaces routes CaddyUI does not manage; detecting external changes before a sync is a separate feature. Thanks @Thibault-MTZ for the report and reproduction. (#293)

## [2.77.0] - 2026-12-15 - Retired strip-header columns removed

Minor release with a **schema change**: two unused columns are removed from `proxy_hosts` on first start. **CaddyUI only:** `applegater/caddyui-caddy` is unchanged and stays at v2.76.3. No setting change and no change to generated Caddy config. Back up the database before upgrading as usual. Rollback: `applegater/caddyui:v2.76.4` — it re-adds the two columns (empty) on start, and the merged values stay in `strip_req_headers` / `strip_resp_headers`, so nothing is lost.

### Removed
- **The retired duplicate "strip headers" columns.** v2.68.7 (#167, #173) made `strip_req_headers` / `strip_resp_headers` the only "Strip request/response headers" fields and merged the duplicate `strip_request_headers` / `strip_response_headers` columns into them. This release finishes that work. On first start, any value still left in a duplicate column (a database last opened by v2.68.6 or earlier) is merged into the canonical column, header names deduplicated and nothing dropped. Then the duplicate column is removed. This works on SQLite and MariaDB, and the SQLite → MariaDB copy merges the values the same way. If a merge fails, the column and its data are kept and the failure is logged. The old form names `strip_request_headers` / `strip_response_headers` are no longer read. Post `strip_req_headers` / `strip_resp_headers` instead. A host JSON export from an older release still imports correctly: its old `StripRequestHeaders` / `StripResponseHeaders` keys are merged in. The global **Settings → Globally stripped response headers** setting is unchanged. (T-0554)

## [2.76.4] - 2026-12-13 - Arabic translation

Patch release. **CaddyUI only:** `applegater/caddyui-caddy` is unchanged and stays at v2.76.3. No schema change and no change to generated Caddy config. Rollback: `applegater/caddyui:v2.76.3`.

### Added
- **Arabic (العربية).** The interface can now be shown in Arabic: pick it under **Profile → Language**, or it is chosen automatically for browsers set to Arabic. It covers the navigation, the top bar, the Dashboard, Profile, the sign-in page and the General, DNS propagation and Security settings; anything not translated yet falls back to English. The page layout is still left to right. Thanks @A-AL-ANAZI. (#290)

## [2.76.3] - 2026-12-11 - Security: Go 1.27.5 and x/net v0.64.0

Security patch release for **both images**. `applegater/caddyui` and `applegater/caddyui-caddy` are now built with Go 1.27.5 and golang.org/x/net v0.64.0 (x/crypto v0.60.0 follows). No schema change, no setting change and no change to generated Caddy config; the Caddy module set and `caddy list-modules` are unchanged apart from x/net. All six fixes are denial-of-service or connection-pooling bugs; none is known to be exploited. Rollback: `applegater/caddyui:v2.76.2` and `applegater/caddyui-caddy:v2.74.4`.

### Security
- GO-2026-7037 (CVE-2026-97048): a crafted multipart media type could make the server allocate too much memory. Applies to both images.
- GO-2026-7038 (CVE-2026-97050): crafted JSON could make `encoding/json` use too much memory. Applies to both images.
- GO-2026-7039 (CVE-2026-97049): crafted multipart headers could hold memory longer than needed. Applies to both images.
- GO-2026-7049 (CVE-2026-97053): HTTP/2 connections through an HTTPS proxy could be reused for the wrong destination. Applies to both images.
- GO-2026-7051 (CVE-2026-97044): crafted international domain names (IDNA) could use too much CPU (fixed in x/net v0.64.0). Applies to both images.
- GO-2026-7052 (CVE-2026-97047): crafted trailers through `httputil.ReverseProxy` could use too much CPU. Applies to both images.

### Changed
- **`applegater/caddyui-caddy`: the build refuses a builder image older than Go 1.27.5.** `caddy:2.11.9-builder` is a moving tag, so a cached older copy could otherwise ship the old toolchain silently. The `x/net/http2` pin moves to v0.64.0. (T-1265, #289)

## [2.76.2] - 2026-12-10 - French translation complete

Patch release. **CaddyUI only:** `applegater/caddyui-caddy` is unchanged and stays at v2.74.4. No schema change and no change to generated Caddy config. Rollback: `applegater/caddyui:v2.76.1`.

### Changed
- **French now covers every string in the interface.** The DNS step of **Publish a service** (record target, CNAME validation messages and the DNS summary on the review step) and the Certificates propagation-hint docs link are now translated, so nothing in the French UI falls back to English. Thanks @Thibault-MTZ. (#288)

## [2.76.1] - 2026-12-09 - Live Traffic status badge fix

Patch release. **CaddyUI only:** `applegater/caddyui-caddy` is unchanged and stays at v2.74.4. No schema change and no change to generated Caddy config. Rollback: `applegater/caddyui:v2.76.0`.

### Fixed
- **Live Traffic shows one status badge again.** The connection badge could show two labels at once (for example "Live" next to "Disconnected"). It now has a single label whose colour and text always change together. (#286, #287)

### Added
- **Live Traffic: Paused state.** While the stream is paused the badge turns amber and reads **Paused** ("En pause" in French); a stream error no longer overwrites it. Resume reconnects and shows Live again, or Disconnected if the reconnect fails. (#286, #287)

## [2.76.0] - 2026-12-09 - Namecheap TXT cleanup, Publish-flow DNS fixes, French catalog complete

Minor release. **CaddyUI only:** `applegater/caddyui-caddy` is unchanged and stays at v2.74.4. No schema change. Generated Caddy config changes only for Namecheap DNS-01 policies (new `challenges.dns.ttl: "60s"`). Rollback: `applegater/caddyui:v2.75.1`.

### Changed
- **DNS record target field follows the record type.** On the proxy host form, the **Publish a service** flow, redirections and Advanced routes, choosing record type **A** now shows the server's public IP read-only instead of a host name field that was ignored (an A record always points at Settings → DNS → public IP). For **CNAME** the field is labelled **CNAME target (host name)**, and an IP address or malformed name is flagged next to the field as you type, before you can continue. The server-side check is unchanged and remains the authority. (#277)
- **Publish a service: a DNS error returns to the DNS step.** When the server refuses a record type or CNAME target, the flow reopens step 3 and focuses the field, with the message right under it, instead of starting again at step 1. The full editor scrolls to the field too. (#277)
- **French:** the rest of the French catalog (142 strings: SSO link/unlink, the OIDC email-verification policy, bulk SSO unlink, API docs and more) is translated. Only the 16 new Publish-flow DNS strings from this release still show in English. Thanks to @Thibault-MTZ (#276).

### Added
- **Publish a service: DNS record summary on the review step.** "Review and deploy" now lists the record type, the record names, what it points at (server IP or CNAME target), the DNS provider and zone, and whether a public record will be created. (#277)

### Fixed

- **Namecheap DNS-01 no longer leaves `_acme-challenge` TXT records behind.** Namecheap DNS-01 policies now set Caddy's `challenges.dns.ttl` to `60s`. With no TTL, Caddy asked for TTL 0, Namecheap stored its 1800 s default, and libdns/namecheap v1.0.0 (which matches deletes on name, type, value **and** TTL) never found the record to remove, so one TXT record stayed behind after every issuance and renewal. Other providers' generated config is unchanged. Records left by earlier versions are harmless and can be deleted by hand in Namecheap (Docs → Namecheap DNS). (#277)

## [2.75.1] - 2026-12-08 - Hint for the DNS-01 propagation timeout

Patch release. **CaddyUI only:** `applegater/caddyui-caddy` is unchanged and stays at v2.74.4. No schema change and no change to generated Caddy config. Rollback: `applegater/caddyui:v2.75.0`.

### Added
- **Hint for a DNS-01 propagation timeout.** When Caddy logs `timed out waiting for record to fully propagate`, the Certificates page (managed certificates and the auto-managed domains list, desktop and mobile) and the per-server status on a managed certificate's page now show a hint under the error: raise the DNS-01 propagation timeout, naming the DNS provider when CaddyUI knows it. Administrators get a link straight to that provider's propagation override on Settings → DNS (or to the global setting when the provider is unknown), which opens the collapsed override. Other users see the hint and the Setup guide link only. (#278)

## [2.75.0] - 2026-12-08 - Namecheap DNS fixed, DNS-01 propagation wait settings

Minor release. **CaddyUI only:** `applegater/caddyui-caddy` is unchanged and stays at v2.74.4. No schema change; the new propagation settings are optional and blank by default, so generated Caddy config is unchanged until you set them. Rollback: `applegater/caddyui:v2.74.5`.

### Added
- **DNS-01 propagation wait (`propagation_delay` / `propagation_timeout`).** Settings → DNS has a new **ACME DNS-01 propagation wait** next to the ACME DNS-01 resolvers: how long Caddy waits before checking that the challenge TXT record has propagated (delay, 0s–30m), and how long it keeps checking (timeout, 10s–1h, or `-1` to skip the check). Each DNS provider card has a **DNS-01 propagation override**, so a slow provider such as Namecheap can get, for example, a 1m delay and a 10m timeout without slowing every other zone. The value is written into every DNS-01 automation policy CaddyUI generates. Blank fields keep Caddy's defaults (0 and 2m) and add nothing to the config, so existing installs are unchanged. Values are checked when saved (Go durations such as `30s`, `1m`, `10m`; bare numbers are refused), and only administrators can change them. (#278)
- **Setup guide: "DNS-01 certificates" section.** It explains which hosts renew through DNS-01 and which through Caddy's default HTTP-01/TLS-ALPN-01 policy, how to fix "timed out waiting for record to fully propagate", and that CaddyUI rebuilds its DNS-01 policies on every sync, so hand edits to those policies in `autosave.json` are overwritten and a host's Advanced config cannot change them. (#278)

### Fixed
- **Namecheap managed DNS works.** Every Namecheap call (zone list, connection test, record create/delete) failed with "xml: DomainDNSSetHostsResult>IsSuccess chain not valid with attr flag" because of an invalid response tag added in v2.3.0, so the Zone / Domain dropdown never loaded. Responses now parse, and a setHosts answer of `IsSuccess="false"` is reported as an error. (#277)
- **Namecheap record writes keep the rest of the zone.** Namecheap replaces every record on a domain at once, so CaddyUI now echoes each existing record exactly as Namecheap reported it (TXT and CAA quoting, URL/URL301/FRAME redirects, TTLs, MX preferences) and never sends `EmailType`, which keeps the domain's mail settings as they are. A domain that isn't on Namecheap's nameservers is refused with a clear message instead of being written. API calls are now POSTs, so the API key no longer appears in a request URL, and zone lists past 100 domains are paged. (#277)
- **"Create public DNS records" stays unticked.** With DNS credentials selected but no zone saved, unticking the box on a proxy host, redirection or Advanced route was lost on save and the box came back ticked. The choice is now kept. (#277)

### Changed
- **Dashboard:** the "Managed DNS is incomplete" warning names the affected resources (up to three, then "and N more") and its Review DNS button opens the first one, instead of only the proxy-hosts list. (#277)

## [2.74.5] - 2026-12-07 - Fleet log-target warning only when no logs arrive

Patch release. **CaddyUI only:** `applegater/caddyui-caddy` is unchanged and stays at v2.74.4. No schema change and no setting change. Rollback: `applegater/caddyui:v2.74.4`.

### Fixed
- **Caddy fleet:** the warning "this node can't reach its log target" showed for nodes whose access logs were arriving fine (for example the Primary node). It now shows only when CaddyUI has received nothing from that node: no open log-ingest connection and no log lines from its admin IP or server ID in the last 15 minutes. (T-1205, #275)

### Changed
- **Weekly Caddy image refresh:** the govulncheck result for the built image now feeds the private refresh verdict, and the build-and-scan step has a timeout. CI only; no image change. (T-1200, #274)

## [2.74.4] - 2026-12-07 - Caddy image plugin updates and a quieter weekly pin watch

Patch release. **Both images:** `applegater/caddyui-caddy` is rebuilt (first change since v2.69.12) and `applegater/caddyui` gets one indirect dependency bump. Caddy stays at 2.11.9 and the list of Caddy modules is unchanged. No schema change and no setting change. Rollback: `applegater/caddyui:v2.74.3` and `applegater/caddyui-caddy:v2.69.12`.

### Changed
- **Caddy image: CrowdSec library 1.8.1 → 1.8.3.** This clears GHSA-g9hc-g4w6-4mfx (low; TLS checks turned off in CrowdSec's Splunk notification plugin). That plugin is not built into this image, so the image was not affected. The update stops the weekly image check from listing it. It also updates some indirect dependencies (AWS SDK config/credentials, Prometheus `common`, and the new `pandatix/go-abnf`, which Prometheus uses for its OpenMetrics parser). The CrowdSec bouncer, WAF, rate limiting and h2c proxying were tested on the old and new image and behave the same. (T-1196, #272)
- **Caddy image: `go-openapi/jsonpointer` and `go-openapi/validate` 1.0.3 → 1.0.4** (bug fixes only, with patch updates to related go-openapi modules). Kept at upstream's latest. (T-1196, #272)
- **CaddyUI: `klauspost/compress` 1.19.2 → 1.20.5** (indirect). The MySQL driver 1.11.0 from v2.74.3 brought in 1.19.2, which is in the range of GHSA-fpmh-frq8-7rj8 (zstd crash). Only the driver's tests use that package, and the CaddyUI binary does not include it. The update removes the warning. (T-1196)
- **The weekly Caddy image check no longer opens the same issue every week.** Two advisories that were reviewed and found not to apply to this image (chi CVE-2026-122132, which is in chi's `middleware` package; this image does not include it. AWS CVE-2026-89090, which is in the AWS SDK's `eventstream` package; this image does not include that either. See #212) now carry an accept note next to their pin in `Dockerfile.caddy` (`# pin-watch: accept`). An accepted advisory still shows in the report as `accepted` but does not open the issue. It counts again by itself if the pin changes, if the advisory's affected versions change, or (when no fix existed) if upstream releases a new version. The check also no longer matches CaddyUI's own advisories against the in-repo Caddy module, and it follows GitHub's redirect for a renamed dependency repository instead of reporting that module as not checked. (T-1196, #272)
- **The weekly Caddy image refresh no longer opens or comments on GitHub issues.** When something needs a look, the run writes its reasons to the job summary and to a `caddy-refresh-verdict` artifact (`needs_human`, reasons, run id), and the maintainer's own task tracker picks it up. The workflow no longer has `issues: write`. The manual-run test input is now `alert_test`. (T-1196)

## [2.74.3] - 2026-12-07 - French catalog and dependency updates

Patch release. **CaddyUI only:** `applegater/caddyui-caddy` is unchanged and stays at v2.69.12. No schema change and no setting change. Rollback: `applegater/caddyui:v2.74.2`.

### Changed
- **French:** the French catalog is filled in for the onboarding page and more of the UI. Text added in v2.70–v2.74 that has no French yet still shows in English. Thanks to @Thibault-MTZ (#258).
- **Dependencies:** Go module updates from Dependabot: `cel.dev/cel-go` 0.32.0 → 0.33.4, `go-sql-driver/mysql` 1.10.2 → 1.11.0, `aws-sdk-go-v2` 1.48.0 → 1.48.2 (with `credentials` 1.21.5 and `service/route53` 1.73.2). No change in behaviour: CaddyUI only uses CEL's parser, and mysql's new options are off by default. MariaDB 11.4, the version CaddyUI is tested with, is supported. `applegater/caddyui-caddy` is not affected. (#267)

### Fixed
- **Getting Started:** the progress banner counted against a fixed 4 steps, so it could never reach 100% now that 3 foundations are required. It now uses the real required count, and its remaining English text is translatable. Thanks to @Thibault-MTZ (#258).

## [2.74.2] - 2026-12-07 - Body-copying snippets withheld from non-admins

Patch release (security hardening). **CaddyUI only:** `applegater/caddyui-caddy` is unchanged and stays at v2.69.12. No schema change and no setting change. Rollback: `applegater/caddyui:v2.74.1`.

### Security

- **Shared snippets that copy a request or response body are no longer offered to non-admin users.** An administrator's snippet that uses `{http.request.body}`, `{http.request.body_base64}` or log_append's `http.response.body` is now withheld from non-admins, like snippets that read the environment or files, and so is any snippet that imports it, or one where the importer's arguments complete an `{http.…}` placeholder name (such as `{http.request.{args[0]}}`). A non-admin could already not type these placeholders directly (T-1045); importing an admin snippet was a way around that. No effect on installs without non-admin accounts. (T-1105, #244)

## [2.74.1] - 2026-12-07 - Password resets in the Activity Log

Patch release. **CaddyUI only:** `applegater/caddyui-caddy` is unchanged and stays at v2.69.12. No schema change and no setting change. Rollback: `applegater/caddyui:v2.74.0`.

### Changed

- **Password resets now show in the Activity Log.** Every forgot-password request adds a `password_reset_request` row with the client IP (trusted-proxy aware): "reset link mailed" for a known account, "no matching account" for an unknown address (the typed value is capped in length). Setting a new password from a reset link adds a `password_reset` row. (T-1186)
- **The forgot-password form answers in the same time for known and unknown addresses.** Storing the reset token and sending the mail now happen in the background (at most 4 at a time) instead of during the request. Before, a known address answered noticeably slower, which showed whether an account existed. (T-1186)

## [2.74.0] - 2026-12-07 - Bulk unlink of stale SSO links

Small feature release. **CaddyUI only:** `applegater/caddyui-caddy` is unchanged and stays at v2.69.12. No schema change and no setting change. Rollback: `applegater/caddyui:v2.73.0`.

### Added

- **Users: administrators can unlink SSO accounts in bulk.** A new **Bulk unlink SSO** page on the Users screen lists accounts whose SSO link came from another issuer than the one now configured, or was made from an unverified email address. The administrator sees the count and the list before confirming; only the accounts shown, and only if their link is unchanged since, are unlinked. Each unlink writes its own Activity Log entry. There is no "unlink all": the other-issuer filter is refused while no issuer is configured. Unlinked users sign in with their password or link again on next SSO sign-in. Admin-only and CSRF-protected. (T-1163, follow-up to #158 / #260, #269)

### Changed

- **CrowdSec: the server's excluded-hosts list no longer exempts a non-admin's Advanced route.** CaddyUI decided whether a route skips the CrowdSec handler by matching the server's **excluded hosts** against the host names in the route's JSON. A non-administrator writes their own Advanced route JSON, so naming an excluded host took their whole route out of IP blocking. A non-administrator's Advanced routes now always get the CrowdSec handler, whatever hosts their JSON names. **Behaviour change on upgrade:** a tenant's Advanced route that relied on the excluded-hosts list to skip CrowdSec is checked by CrowdSec again. To keep it out, an administrator ticks that route's own **Exclude this route from CrowdSec IP blocking** option (added in v2.70.0, #183). Administrator-owned Advanced routes and the proxy and redirect routes CaddyUI builds follow the excluded-hosts list as before. (#266)

### Fixed
- A new proxy host is now checked against Caddy with the middleware profile it is saved with (picked on the form, or the default profile on API create). Before, the new host had no ID yet, so the check ran without its profile and a profile Caddy refuses could still be saved. Editing a host likewise checks the profile picked on the form instead of the stored one. (T-1181, #268)

## [2.73.0] - 2026-12-07 - Proxy host saves never overwrite a concurrent edit

Small feature release. **CaddyUI only:** `applegater/caddyui-caddy` is unchanged and stays at v2.69.12. One new database column (`proxy_hosts.row_version`, default 0) is added on start (SQLite and MariaDB); existing rows are unaffected. Rollback: `applegater/caddyui:v2.72.1` (the extra column is ignored by older versions).

### Changed

- **A proxy host save no longer silently overwrites someone else's edit.** Every proxy host now carries an edit counter. A save (edit form, API, on/off and maintenance switches, bulk actions, apply defaults, fleet sync) only writes the row if nobody changed it since it was read. On the edit form a clash returns **409** and shows the form again with your typed values and the message that the host was changed by someone else, so reload it first. If old DNS records were already removed when a late clash is detected, the host is flagged with a DNS problem and its records are recreated on its next save. (T-1168, #265)
- **API: proxy hosts expose `row_version`.** `GET` returns it; `PUT /api/v1/proxy-hosts/{id}` accepts an optional `row_version` and answers **409** if the host was edited since. Clients that don't send it keep working as before. (T-1168, #265)
- **API: proxy host update bodies are capped at 1 MiB.** Larger requests get **413**. (T-1168, #265)

## [2.72.1] - 2026-12-07 - Security: password reset mails only the account's own address

Security release. It fixes an account takeover through the forgot-password form on MariaDB installs (see Security). SQLite installs are not affected, but upgrading is still recommended. Nothing else changes from v2.72.0: no schema change, no setting change, and `applegater/caddyui-caddy` is unchanged since v2.69.12, so keep the current `:stable` image.

### Security

- **A password reset link is only mailed to the account's own address.** The forgot-password form looked the account up with the database's comparison rules, then mailed the link to the address that had been typed. On MariaDB, whose `utf8mb4_unicode_ci` collation folds case, accents and character width, a request for `admin@exämple.com` found the account `admin@example.com` and mailed its reset link to `admin@exämple.com`: anyone who registered such a look-alike domain could take over any account without signing in. The submitted address must now equal the account's stored address exactly, and the link always goes to the stored address. SQLite installs were not affected. Affects MariaDB installs on **v2.19.0 through v2.72.0**.

### Changed

- **CI runs the MariaDB server tests.** The MariaDB job now also runs the `internal/server` tests that need a real MariaDB (names ending in `MariaDB`), so collation-dependent account lookups are tested against MariaDB on every pull request.

## [2.72.0] - 2026-12-07 - CNAME default for redirections and Advanced routes

Small feature release: redirections and Advanced routes now follow a server's **Settings → DNS** record default (A or CNAME), like proxy hosts since v2.70.0 (#179, #264). **CaddyUI only:** `applegater/caddyui-caddy` is unchanged and stays at v2.69.12. Five new database columns are added on start (SQLite and MariaDB) and default to empty, so existing rows keep their A records. Rollback: `applegater/caddyui:v2.71.0`.

### Changed

- **Redirections and Advanced routes follow the server's DNS record default, like proxy hosts.** Until now only proxy hosts used a server's **Settings → DNS** default (A at the public IP, or a CNAME to a DDNS name). Redirections and Advanced routes always wrote A records, and on a CNAME-only server (no public IP) they got no managed record at all. They now get the same record type and CNAME target as proxy hosts, through the same code: the same per-row override (an administrator sets type and target; anyone else picks the type only where the server allows it, never the target), the same apex rules (an inherited CNAME at a zone apex falls back to A where the provider can't flatten it, Cloudflare can), the same refusal while a name holds a record CaddyUI didn't create, and the same lifecycle (switching A ↔ CNAME deletes only the row's own records, a refused edit deletes nothing, a record that can't be removed stays on the row and is retried, a change of the server default re-points the rows that inherit it, an IP change leaves CNAMEs alone). Problems show on the form, on the Advanced-route deploying page, under **Settings → DNS** and in the Activity Log. Existing rows keep their A records exactly as they are; new database columns are added on start (SQLite and MariaDB). Clones, imports and fleet copies carry none of it. (#179)
- **Redirections' managed A records now follow a server IP change**, as proxy hosts' and Advanced routes' always did. (#179)

## [2.71.0] - 2026-12-07 - Default middleware profile

Small feature release: the proxy host defaults page (v2.70.0, #209) can now pick a default middleware profile for new hosts and for **Apply defaults** (T-1162). **CaddyUI only:** `applegater/caddyui-caddy` is unchanged and stays at v2.69.12. No database schema change; nothing changes until an administrator picks a default profile. Rollback: `applegater/caddyui:v2.70.0`.

### Added

- **Default middleware profile** (T-1162, refs #209, #263). The defaults page also picks a middleware profile that new hosts start with: the create form and the guided workflow preselect it, and `POST /api/v1/proxy-hosts` attaches it when the request has no `middleware_profile_id` (unless `"apply_defaults": false`) and lists `middleware_profile_id` in `defaults_applied`. Imports do not use it. Saving checks that the profile exists; a default profile deleted later counts as none everywhere, and the defaults page says so. **Apply defaults** includes it like any other default: the preview shows the old and new profile by name, you can untick it, and the confirmation is invalidated when the default profile is changed or edited after the preview. Caddy checks each host with the new profile applied. A host whose server's Caddy lacks the Coraza module is skipped with the reason when the profile turns the WAF on, and the rest of the batch is applied. The Activity Log names the profile change. Middleware profiles are global and any account can already attach one on the host form, so non-admin accounts' hosts get the default on the same terms: the profile must exist, and the WAF check must pass.

## [2.70.0] - 2026-12-06 - Proxy host defaults, Entra ID sign-in, CNAME records, per-route CrowdSec and AppSec

Feature release covering four GitHub issues: proxy host defaults (#209), an SSO email-verification policy with identity linking for Microsoft Entra ID (#158), managed CNAME records for a DDNS host name (#179), and per-route CrowdSec exclusion and AppSec inspection (#183, design by @Thibault-MTZ). It also fixes two SSO sign-in weaknesses in earlier releases (see Security). **CaddyUI only:** `Dockerfile.caddy` and `caddymodules/` are unchanged, so `applegater/caddyui-caddy` stays at v2.69.12, which already has the CrowdSec AppSec handler. New database columns are added on start (SQLite and MariaDB), and every new setting starts off or at the previous behaviour. Read **Changed** and the SSO upgrade note before upgrading: API creates now take the proxy host defaults, OIDC log lines carry the verification policy, and SSO users whose provider email is not plain ASCII must sign in with their password. Rollback: `applegater/caddyui:v2.69.12`.

### Security

- **SSO no longer matches an account by a look-alike email address.** Accounts were looked up with the database's own comparison and Go's `strings.ToLower`. On MariaDB, whose `utf8mb4_unicode_ci` collation folds case, accents and character width and ignores trailing spaces, an ID token for `admin@exämple.com`, `ádmin@example.com` or `ａdmin@example.com` signed in to `admin@example.com`. On every backend, `strings.ToLower` turned `İ` (U+0130) into `i` and the Kelvin sign into `k`, so an address spelled with them reached the plain-ASCII account. If an identity provider reported such a look-alike address as verified, its owner could sign in to the other person's account, under the default `email_verified` policy too. SSO now accepts only email addresses made of printable ASCII, lowercases ASCII letters only, and requires the account's stored address to equal the token's byte for byte. Affects every release with SSO, **v2.52.0 through v2.69.12**; the accent, width and trailing-space variants affect MariaDB installs only. (#158)
- **SSO refuses an ID token whose claim names differ only by letter case.** The token library decodes claims with Go's `encoding/json`, which matches names case-insensitively, folds Unicode (`ſub` with U+017F is `sub`), and lets a later duplicate win. A token carrying `EMAIL` or `Email_Verified` next to `email` and `email_verified` could replace the standard claim with one the provider fills from other data. A token in which any claim that CaddyUI or the token library reads (`sub`, `email`, `email_verified`, `name`, `iss`, `aud`, `nonce`, …, and a configured verification claim) appears twice, or with only a case difference, is now refused, and those claims are read by their exact name. Affects **v2.52.0 through v2.69.12** for `email` and `email_verified`. (#158)

### Added

- **Single sign-on accounts are linked to the provider's identity, not just an email address.** The first successful SSO sign-in links the account to the provider's issuer and subject (`sub`), and from then on the account signs in only as that identity. When a linked person's email changes at the provider, the account follows their `sub`: they still get into their own account (the CaddyUI email is not changed), and the new address is checked against **Allowed email domains** as before. Another identity that presents a linked account's email is refused (`login_fail_sso` in the Activity Log), even when the provider says the email is verified. Existing accounts start unlinked and are linked on their next SSO sign-in. For an account with TOTP, the link is made only after the code is accepted, and only in the browser that completed single sign-on: the TOTP page shows which identity will be linked. If the code is entered in another browser, for example by someone who was sent a `/login/totp` link, that person is signed in without linking. **Users → Edit** shows the link: the issuer, the subject, the Microsoft Entra ID object and tenant IDs when present, and what established the email when the link was made. Links made from an unverified email are marked. An administrator can unlink an account, and unlinks are recorded in the Activity Log. Linking is refused while the database's unique index on the link is missing, so one identity can never be linked to two accounts. (#158)
- **Configurable SSO email-verification policy, strict by default.** Under **Settings → Security → Single sign-on → Email verification policy**: (#158)
  - **Require `email_verified: true`** is the default and decides exactly as earlier releases did, apart from the two security fixes above.
  - **Treat a named claim as verification**: the administrator names a claim and the value it must have, instead of `email_verified`. A JSON string matches when it equals the value. A JSON boolean matches only the value `true`, so `true` accepts `true` and `"true"`. Numbers, arrays, objects, `null` and a missing claim never match. The value cannot be `false`. Standard identity claims (OpenID Connect Core §5.1 apart from `email_verified`, the ID-token claims, `upn`, `unique_name`, `oid`, `tid`, `groups`, `roles`) and Entra's `xms_edov` cannot be chosen, in any letter case.
  - **Trust this provider's email for existing accounts only** is for providers such as Microsoft Entra ID that never send `email_verified`. An existing, unlinked, non-administrator account can be signed in to without it, and is linked on that sign-in. **Administrator accounts, including pending administrator invitations, are never matched this way**: administrators keep signing in with their password. Creating an account still needs `email_verified: true`. The page warns that anyone who can make the provider report a not-yet-linked account's email can sign in as it. It also warns that they can lock that account out of two-factor sign-in for 15 minutes by entering wrong codes, and recommends having everyone sign in through SSO once so their accounts are linked. For Entra, it says to source the `email` claim from `user.mail`, to restrict who can invite guest (B2B) users (by default members can invite guests, and the inviter types the guest's address), and that `xms_edov` alone does not prove mailbox ownership.

  **Switching back to the default policy does not unlink accounts linked under "existing accounts only".** Those links are marked "Linked from an unverified email" under **Users**: review them, and unlink any you are unsure of.

  Every policy change is written to the Activity Log with the old and new policy (`sso_policy_update`). Links appear there as CaddyUI's own entries (`sso_link`, visible to administrators only, because the detail names the policy).
- **Managed DNS can write CNAME records that point at a DDNS host name.**
  - **Server default:** under **Settings → DNS**, every Caddy server now has a default record type for its proxy hosts.
    - **A** points each host's name at the server's public IP, as before, and stays the default.
    - **CNAME** points each name at a host name instead, for example `home.example.com`, which an external DDNS client keeps current. A CNAME-only server needs no public IP.
  - **Per host:** a proxy host can override the record type, and an administrator can set a different CNAME target for one host.
  - **Lifecycle:** CaddyUI creates, re-points and removes the CNAME with the proxy host.
    - Switching a host between A and CNAME removes the old managed record and writes the new one.
    - Changing a server's type or target re-points the records of the hosts that inherit it. Each host's outcome goes to the Activity log.
    - A host that can't be re-pointed keeps its records and is listed under Settings → DNS with a **Retry re-point** button.
    - A public-IP change leaves CNAMEs alone.
  - **Ownership:** unchanged. CaddyUI deletes only records it created, and it never writes a CNAME next to a record it doesn't recognise; such a save is refused, naming the record types found.
  - **Validation:** the target must be a real host name. IP addresses and the host's own name are refused.
  - **Zone apex:**
    - Every provider can write CNAMEs below the zone apex.
    - At the apex, a host that follows the CNAME default gets an A record at the server's IP, and the form says so. An explicit apex CNAME is refused, except on Cloudflare, which flattens it.
    - Even on Cloudflare, an apex CNAME isn't written next to the apex's MX/TXT records.
  - **Proxied:** Cloudflare's Proxied/DNS-only setting applies to CNAMEs too.
  - **DNS-01:** issuance is unaffected, because its TXT records live at `_acme-challenge.<name>`.
  - **Non-admin accounts:**
    - They never choose a target.
    - They may pick A or CNAME for their own hosts only where an administrator allows it per server, judged by the host's own server.
    - They can't put a managed record at a name other hosts use as their CNAME target.
    - The server enforces all of this, so forged form fields and imported host files are ignored.
  - **Upgrade:** existing installs keep their A records exactly as they are.
  - (#179)
- **Managed DNS problems are visible and retried.**
  - When a DNS record can't be created or removed, the host keeps the record IDs CaddyUI still owns, instead of forgetting them.
  - The problem is shown on the proxy-host form and the deploying page, logged in the Activity log, and retried on the next save.
  - (#179)
- **Per-route CrowdSec options on proxy hosts, redirections and Advanced routes** (#183, design by @Thibault-MTZ). A new CrowdSec card on each form has two boxes, both unchecked by default, so every existing route keeps the server's CrowdSec policy and nothing changes on upgrade. **Exclude this route from CrowdSec IP blocking** leaves that one route, and its HTTP→HTTPS redirect, without the `crowdsec` handler. Other routes on the same hostname are not affected. **Enable AppSec inspection** sends the route's requests to CrowdSec's AppSec component, after the IP check and before the proxy or redirect. Only an administrator can exclude a route: for other accounts the box is shown disabled and the server ignores a submitted value. A non-admin's save that changes which requests the route answers (domains, path, Advanced routes, listen address), in the form or the API, removes the exclusion, and a non-admin's clone is protected; the page says so. On port 80, an excluded Force SSL row's redirect goes without CrowdSec only when no protected row uses the same host name. The sync reads the choices from the database, never from the route's JSON, so an Advanced route cannot mark itself as excluded. Any account may enable AppSec on its own routes. See [docs/crowdsec.md](docs/crowdsec.md), which also shows how to split one Advanced route with the bouncer's `crowdsec` / `appsec` Caddyfile directives.
- **AppSec settings next to the CrowdSec bouncer settings** (#183): AppSec URL, request body sent to AppSec (1 KiB to 100 MiB, default 10 MiB; the rest still reaches the upstream), timeout, and fail-open (off by default, as in the bouncer). An AppSec URL that reaches a Caddy admin API, a link-local or metadata address, a numeric host that is not a standard dotted-quad IP (`2130706433`, `127.1`, `0x7f000001`), or an admin API path (`/load`, `/config`, `/adapt`, `/stop`, `/id`) is refused. Saving checks through `/adapt` that each selected Caddy has `http.handlers.appsec`. `applegater/caddyui-caddy` already does (caddy-crowdsec-bouncer v0.15.1), so no Caddy image change is needed. With no AppSec URL set, the pushed `crowdsec` app is the same as before. Path and method exceptions for AppSec stay in CrowdSec's own AppSec configuration.
- The REST API returns `crowdsec_skip` and `appsec_enabled` for proxy hosts, redirections and Advanced routes (read-only) (#183).
- **Proxy host defaults** (#209). Under **Proxy Hosts → Defaults** (admin-only), set the values a new proxy host starts with once instead of on every host: HSTS and the other security headers, robots.txt and bot blocking, compression, Force SSL, HTTP/2, timeouts, buffers, access lists, custom headers, health checks and the rest of the proxy host form. The page is the proxy host form itself without the fields that name one host (domains, upstreams, path routing, certificate, managed DNS, owner, deployment targets), credentials (Basic Auth, API key, upstream credentials, cookie secret), maintenance mode, tags and notes, the Advanced config, and the per-route CrowdSec exclusion (#183); those are never defaults. Per-route AppSec inspection can be a default. Every account sees the defaults on its new-host form, so a URL default with a user name or password (`user:pass@`) is refused, and the page warns against tokens in forward auth URLs and credentials in custom or health check headers. Only the fields you change from a new host's built-in starting values are stored, in one settings row as versioned JSON. A stored field a later or earlier release does not know is ignored and listed on the page, and nothing fails.
  - **New hosts** created from the form or the guided workflow are pre-filled from the defaults, for every account. A non-admin account's buffer and rate limit values are lowered to its limits, and everything else is checked by the same non-admin rules as a value the account typed: a default those rules refuse (say, forward auth to a loopback address) blocks that account's save until it is changed, so defaults are no way around them. The REST API change is under **Changed** below. Imports (JSON, Caddyfile, Caddy), clones, fleet copies and hosts the AI assistant creates do not take the defaults: they carry a complete configuration of their own.
  - **Existing hosts never change when the defaults do.** Select hosts on the list and choose **Apply defaults**: a preview shows, per host, each field that would change from its current value to the default, which hosts already match, and which would be skipped and why. You can untick defaults to apply only some of them. Nothing is saved until you confirm. The confirmation applies exactly the preview you saw: if a previewed default's value or a selected host changed in between, nothing is applied and the new preview is shown. Each host is checked as its owner's save would be (a customer's host is held to the non-admin rules), and Caddy must accept the result; a host that fails is skipped with the reason, and the others are applied. When Caddy refuses the batch, CaddyUI finds the hosts it refuses by splitting the batch in halves (about log2(n)+1 checks per refused host) and makes at most 24 checks per apply; hosts not cleared by then are skipped with a hint to apply to fewer hosts at a time. A host is re-read just before it is saved and only the previewed fields change on it; a host edited while the apply was running is skipped and keeps the edit. Every applied or skipped host and a summary line are recorded in the Activity Log. Hosts on other servers are skipped; apply defaults from each server.
  - Upgrade: nothing changes until an administrator saves defaults. With none set, the create form, the API and every existing host behave exactly as in 2.69.12. No database schema change.

### Fixed

- **Cloning a proxy host or a redirection no longer shares the source's DNS records.** The copy carried the source's record IDs, so deleting or renaming the copy deleted the source's live record. This affected proxy hosts in v2.10.0–v2.69.12 and redirections in v2.12.2–v2.69.12.
  - A copy now starts without records.
  - A one-time migration makes copies made earlier forget the IDs they share with their source. The lowest row keeps them, and nothing is deleted at the provider. GoDaddy and Gandi record IDs name a whole record set, so for those providers a row keeps a shared ID when the set is at one of its own names, as with a fleet copy on another server.
  - (#179)
- **A refused edit no longer deletes DNS records first.** A proxy-host edit (v2.42.1–v2.69.12) or an Advanced-route edit turned away by the config preview had already removed the managed records. For Advanced routes this dates from v2.42.1–v2.69.12; the delete had come before the checks since v2.5.6. The records are now removed only after every check has passed. (#179)
- **GoDaddy and Gandi: CaddyUI no longer deletes a record set that also holds someone else's value.** Their record IDs name a whole type+name set, so a set is now deleted only when it holds nothing but CaddyUI's value, and is otherwise kept and reported. (#179)
- **Hetzner, DigitalOcean and GoDaddy record lookups read the whole zone.** Before, only the first page was read, so a record on a later page went unseen. A zone too large to check completely is now refused instead. (#179)
- **An IP change no longer drops a host's managed DNS when the new record can't be created.** Before, the provider and zone were cleared, so the host silently stopped being managed. They now stay, and the problem is stored, shown and logged, so a save or **Retry re-point** restores the record. A background DNS job also no longer overwrites a host that was saved while it ran. (#179)
- **With a DNS zone allow-list, a zone ID must match the allowed zone name it is paired with.** A crafted request could pair an allowed zone's name with an excluded zone's ID, to read that zone's records in the pre-flight check or to write a record into it on save. Both are now refused (allow-list since v2.4.7). (#179)
- **Namecheap: two managed-DNS changes at once no longer lose one.** Namecheap rewrites the whole zone on every change; provider calls now run one at a time per zone, and background DNS jobs one at a time. (#179)
- **The deploying page's "still verifying" link no longer wraps the domain in quotes.** (#179)

### Changed

- **Every OIDC sign-in log line now ends with the verification policy in effect**, for example `[verification policy: email_verified]`. Values taken from the ID token (email, subject, groups) are quoted with `%q`, so a newline in a claim cannot start a forged log line. (#158)
- The verified-email text on **Settings → Security** and in the README now names the policies that Microsoft Entra ID can use, and that SSO email addresses must be plain ASCII. **Allowed email domains** now says it applies under every policy and to linked accounts. The stale Chinese translation of the verified-email text was removed, so English is shown until it is translated again. (#158)
- **`POST /api/v1/proxy-hosts` fills omitted fields from the proxy host defaults** (#209), once an administrator has set any. A field the request sends, even `false`, `0` or `""`, keeps the request's value; send `"apply_defaults": false` to create the host from the request alone, as before. The `201` response lists the filled fields in `defaults_applied`, by the API's own JSON keys (for example `security_headers_enabled`; a field the API does not accept is listed by its name in the JSON export, for example `RobotsTxtDisallowAll`). When defaults filled fields, any validation error of that request also names them and the opt-out. Updates (`PUT`) never apply defaults. With no defaults set, requests and responses are unchanged, except that a create body over 1 MiB is now refused with `413` (a proxy host is a few KB).

Upgrading (SSO, #158): existing accounts start unlinked, and the policy starts as the default. A user whose email at the identity provider is not plain ASCII (an internationalised address) can no longer sign in through SSO, even if their account is already linked; they keep signing in with their password. A downgrade to an earlier release ignores the policy (back to `email_verified`) and the links, so a linked account is matched by email again until you upgrade. If you change the issuer URL, every account linked to the old provider is refused until an administrator unlinks it under **Users → Edit**.

## [2.69.12] - 2026-12-06 - Health checks skip the per-account in-flight limit

Bug-fix release. **`applegater/caddyui-caddy` is rebuilt** (the `caddyui_guarded` module in `caddymodules/` changed). Update **the Caddy image first, then CaddyUI**. The Go module set and the Caddy module list are identical to 2.69.11. Rollback: `applegater/caddyui:v2.69.11` + `applegater/caddyui-caddy:v2.69.11`.

### Fixed

- **Active health checks no longer count against the per-account in-flight limit.** In 2.69.11 an account at its limit also got the `503` on its own active health checks, so with `503` among the unhealthy statuses its upstreams were marked down until load dropped, which could cause a flapping outage. Health checks now skip the limit. Caddy's HTTP server attaches per-request context to every request it handles; health checks don't have that context, and a client cannot add it. Needs a `caddyui-caddy` image built from this release. [[T-1156]]

## [2.69.11] - 2026-12-05 - Per-account in-flight request limit

Security release. **`applegater/caddyui-caddy` is rebuilt** (the `caddyui_guarded` module in `caddymodules/` changed). Update **the Caddy image first, then CaddyUI**: a Caddy image older than 2.69.11 refuses a config that carries the new `owner_key`/`max_inflight` fields. The Go module set and the Caddy module list are identical to 2.69.10. Rollback: `applegater/caddyui:v2.69.10` + `applegater/caddyui-caddy:v2.69.10` (roll CaddyUI back first).

### Security

- **One account can no longer run unlimited requests at once.** Earlier releases bound each request's memory but not how many requests a non-admin account could have open, so one account could still push Caddy toward its memory limit. Every `caddyui_guarded` transport CaddyUI emits now carries the account (`owner_key`) and a limit (`max_inflight`, default 128). All routes and sites of one account share one counter in the Caddy process, and the counter survives config reloads. A request counts until its response is finished, so slow streams and websockets keep their slot. Above the limit Caddy answers `503` with `Retry-After: 1` at once, without contacting the upstream and without queueing. Other accounts and admin routes are not affected. Set `CADDYUI_TENANT_MAX_INFLIGHT` on the CaddyUI container to change the limit, or set it to `0` to turn it off. A tenant cannot set these fields itself: CaddyUI rewrites them on every sync. Measured on Caddy 2.11.9 with 200 requests held by an upstream that stalls after a 960 KB header: 258 MB peak before, 70 MB with a limit of 16. Limits: this needs a `caddyui-caddy` image built from this release, and it applies only on servers with **Use the guarded transport** on. It counts `reverse_proxy` requests, not static files or other handlers. Active health checks through the transport count too. [[T-1143]]

### Fixed

- **Login limiter and admin IP allowlist read the visitor IP like Caddy's strict mode.** With two or more trusted proxies in a row, the visitor IP is now the right-most `X-Forwarded-For` entry outside `trusted_proxies` (only when the TCP peer is trusted). The captcha `remoteip` hint uses the same address instead of the client-chosen left-most entry. [[T-1136]] (#253)
- **The administrator's save-time host-name check reads more matchers:** `host()` with string arguments in expression matchers of Advanced routes, and `host` / `not host` / `expression` / backtick named matchers in a proxy host's Advanced config. Imported snippets and `host()` with non-literal arguments are still left to the save preview. [[T-1137]] (#254)
- **Websocket half-close works through the in-flight counter** (found in review): an upgraded connection keeps `CloseWrite`, so one side finishing no longer cuts off data still coming from the other. [[T-1153]]

## [2.69.10] - 2026-12-05 - CrowdSec bouncer v0.15.1: lowercase decision scopes enforced

Security release. **`applegater/caddyui-caddy` is rebuilt** (`Dockerfile.caddy` changed). The CaddyUI image is unchanged apart from its version; update the Caddy image and recreate the Caddy containers.

### Security

- **The CrowdSec bouncer now blocks decisions whose scope is written in lowercase (`ip`, `range`).** caddy-crowdsec-bouncer v0.15.0 matched the scope exactly against `Ip` and `Range`. A decision with any other spelling was logged as `unhandled scope` and ignored, so the address was **not blocked**. Some sources send lowercase scopes, for example the CrowdSec Console blocklist integration endpoint (upstream issue hslatman/caddy-crowdsec-bouncer#156). v0.15.1 normalises the scope before storing or deleting a decision (#157). Measured in streaming mode against a LAPI that returns `ip` and `range` decisions: the 2.69.9 image answered 200 to both banned clients, and the 2.69.10 image answers 403. Decisions spelled `Ip`/`Range`, which a local CrowdSec LAPI sends, were already enforced and behave the same. [[T-1112]]
- **`golang.org/x/crypto` floor raised from v0.59.0 to v0.60.0.** This is a hygiene pin only. Neither version has an OSV advisory, and the vulnerable `openpgp` packages are not compiled in. [[T-1112]]

No other Go module changes (`go version -m` against 2.69.9 differs only in these two), and the Caddy module list is unchanged apart from the bouncer version. Rollback: `applegater/caddyui-caddy:v2.69.9`.

## [2.69.9] - 2026-12-05 - Non-admin per-request memory: response header and HTTP/2 window

Security release. **`applegater/caddyui-caddy` is rebuilt**: the `caddyui_guarded` transport module (`caddymodules/guardedtransport`) changed, and its HTTP/2 limit below only takes effect with the 2.69.9 Caddy image. Update both images.

### Security

- **A non-admin account's upstream can no longer make each request hold about 10 MB of Caddy's memory with a large response header, or 4 MB over HTTP/2.** Two per-request costs set by Go rather than by any limit above:
  - **Response header.** When `max_response_header_size` is not set (the usual case), Go and Caddy read up to 10 MB of an upstream's response header. An upstream that sends 9 MB of header and then stalls keeps the request, and its header buffer, open with no time limit. Measured on Caddy 2.11.9 in a 1 GB memory limit: 48 such requests took Caddy to 980 MB. Every `reverse_proxy` of a non-admin account is now deployed with `max_response_header_size` 1 MB and, when it sets none, `response_header_timeout` 2 minutes. The same 48 requests got a 502 at once (180 MB peak, mostly socket buffers); 48 requests held with a 960 KB header and a stalled upstream peaked at 157 MB. The form's **Max Upstream Response Header** and the Advanced setting now allow at most 1 MB (10 MB in 2.69.7). A **Response Header Timeout** or **Upstream Timeout** you set replaces the 2 minutes.
  - **HTTP/2 to the upstream** (h2c, or an HTTPS upstream, where Caddy offers HTTP/2 by default). Go's HTTP/2 client lets the upstream send up to 4 MB per request before Caddy's client reads it, and keeps that in memory for a client that reads slowly; Caddy has no setting for it. The `caddyui_guarded` transport, which CaddyUI uses for non-admin routes, now allows 256 KB per request. Measured with 64 slow clients of a 64 MB response over h2c: Caddy's memory 318 MB before, 76 MB after (61 MB over HTTP/1.1). gRPC and other HTTP/2 upstreams keep working; a single response from a distant upstream may be slower, as at most 256 KB is in flight at a time. This needs a `caddyui-caddy` image built from this release. On a server whose **Use the guarded transport** switch is off, or whose Caddy lacks the module, HTTP/2 upstreams keep Go's 4 MB.

  These limits bound memory per request, not per account: one request can still hold more than 1 MB (the header buffer grows to about twice its limit, and the 1 MB request and response buffers and the HTTP/2 window come on top), and the kernel's socket buffers for slow clients and upstreams are counted outside them. An account can still make many requests at once (capped per account since [[T-1143]]). See [Tenant hosts: kernel socket memory and the HTTP/2 window](docs/tenant-hosts-memory.md) for container memory headroom, optional `tcp_wmem`/`tcp_rmem` limits, and why to keep the guarded transport on.
  **Upgrade note:** a stored proxy host, Advanced config or Advanced route with `max_response_header_size` over 1 MB is deployed with 1 MB rather than held, and recorded in the Activity Log as `tenant_route_altered`; saving it again asks for 1 MB or less. Administrators are not restricted. [[T-1124]]

## [2.69.8] - 2026-12-05 - X-Real-IP is opt-in; REST preview fixes; local_address fixes

Security release. `applegater/caddyui-caddy` is not rebuilt: `Dockerfile.caddy` did not change, so keep the 2.69.6 Caddy image. **Behaviour change:** see the first Security item before you upgrade an install that sits behind a proxy which sets only `X-Real-IP`.

### Security

- **CaddyUI no longer trusts `X-Real-IP` from a trusted proxy unless you switch it on.** Before, a request from a trusted proxy (for example the Caddy container on the same Docker network) that carried an `X-Real-IP` header was taken at its word. Caddy passes that header through from the client unless a site sets `header_up X-Real-IP {remote_host}`, so anyone who could reach the CaddyUI site could set it. They could pick the IP that the login rate limit, the lockout, the audit log and the IP allowlist saw, and change it on every try to get round the rate limit. CaddyUI now uses the right-most `X-Forwarded-For` entry, which Caddy sets itself, and falls back to the connecting address. **Behaviour change / upgrade note:** if your proxy in front of CaddyUI sets only `X-Real-IP` and not `X-Forwarded-For`, every client now shows as that proxy's address. Either make the proxy send `X-Forwarded-For`, or make it overwrite `X-Real-IP` (`header_up X-Real-IP {remote_host}` in Caddy) and turn on **Settings → Security → Trust X-Real-IP**. The setting has no effect for requests from untrusted peers. [[T-1119]] ([#240](https://github.com/X4Applegate/caddyui/pull/240))

### Fixed

- **REST API saves and enable toggles of a non-admin's proxy host or redirect are now tried on Caddy first.** As the forms do, and as the Advanced-route API does since T-1079, `POST`/`PUT /api/v1/proxy-hosts`, `POST`/`PUT /api/v1/redirection-hosts` and the `/toggle` endpoints (when switching a row on) load the change into Caddy before storing it, and answer 400 when Caddy refuses it instead of 2xx for a row the sync then leaves out. Switching a row off and an administrator's API calls are not checked this way, as before. [[T-1103]]
- **The Advanced-route REST enable toggle and the proxy-host maintenance toggle are now tried on Caddy first for non-admins.** `POST /api/v1/raw-routes/{id}/toggle` (when switching a route on) and `POST /api/v1/proxy-hosts/{id}/maintenance` (either direction, for an enabled host, when the flag changes) answer 400 when Caddy refuses the result, and the row is left as it was, instead of 200 for a row the sync then leaves out. Administrators' calls are not checked this way, as before. [[T-1115]]
- **`local_address` fixes.** `"local_address": null` in an Advanced route's transport is now treated as unset; a non-admin's Advanced route that is held at sync no longer has its `local_address` host names looked up; and an administrator's Advanced route saved with no `local_address` entries now clears the stored state. [[T-1114]] ([#245](https://github.com/X4Applegate/caddyui/pull/245))
- **Correction to the 2.69.7 notes.** The two items above about REST API saves and toggles being tried on Caddy first (T-1103, T-1115) were listed under 2.69.7, but they were merged after v2.69.7 was tagged. They ship in 2.69.8.

## [2.69.7] - 2026-12-05 - Non-admin hardening round 2, open-redirect fixes, local_address in Advanced routes

Security release. `applegater/caddyui-caddy` is rebuilt only if `Dockerfile.caddy` changed since 2.69.6; it did not, so keep the 2.69.6 Caddy image (it carries the OTLP exporter fixes). Most Security items affect only installs with **non-admin accounts**. Two do not: the trailing-slash open redirects (proxy hosts with Trailing slash set to Add or Remove) and the per-host rate-limit cap. Read the upgrade notes under Changed and Fixed before upgrading an install with non-admin accounts: some stored settings are now clamped or held at sync.

### Security

- **Open redirect in the proxy-host "Trailing slash: Add" redirect, in every release from v2.9.61 to v2.69.6.** The redirect copied the raw request path into `Location`, so `https://your-host//evil.example` answered `301 Location: //evil.example/` and the browser went to `evil.example`. Other forms that escaped the same way: `//134744072` (a number that browsers read as the IP address 8.8.8.8), `/%2F%2Fevil` (`///evil/`), `//evil%E3%80%82com` (a full-width dot that browsers read as `.`, so `evil.com`) and `/%09/evil` (a tab, which browsers drop). Impact: anyone could build a link on your domain that lands on a site of their choosing, which is useful for phishing and for slipping past "only follow links to our domain" checks. Nothing on your server is read or changed. Only proxy hosts with Trailing slash set to Add were affected. The redirect now uses the path as Caddy cleans it (doubled slashes merged, so `//evil` becomes `/evil/` on your own host) and is skipped when the first path segment starts with `\`, a control character or a space. Found in internal review. [[T-1096]]
- **Open redirect in the proxy-host "Trailing slash: Remove" redirect, in v2.69.6.** The 2.69.6 fix for Remove, which used to redirect to literal text, made `/%5Cevil.com/` redirect to `/\evil.com` and `/%09/evil.com/` to `/<tab>/evil.com`, and browsers follow both to `evil.com`. It was found in internal review; 2.69.6 was released before the fix was merged. Remove now follows the same path rules as Add. [[T-1090]]
- For both directions, a path that contains `\`, a control character, `%`, `?` or `#` once decoded is no longer redirected and goes to the upstream unchanged. Redirecting it would have changed which resource the browser asks for (`/a%3Fb/` would have gone to `/a?b`). As before, Add skips paths that contain a dot; that now also covers a dot as the last character. Every case is checked on a real Caddy v2.11.9 by `TestTrailingSlashRedirectStaysOnHostInCaddy`, which resolves each `Location` the way a browser does. [[T-1090]] [[T-1096]]
- **A non-admin's proxy host, redirect or Advanced route is no longer loaded into Caddy as an administrator's row while its save is checked (2.69.0 – 2.69.5).** This affects installs that have non-admin accounts and a Caddy server where the guarded transport is active: the `applegater/caddyui-caddy` image with **Use the guarded transport** on, which is the default. Before a form save, CaddyUI loads the proposed configuration into Caddy to see whether Caddy accepts it. Caddy has no validate-only load, so that configuration is live until the save's own sync replaces it, usually well under a second later, and until the next successful sync when that sync fails. The submitted row had no owner at that point, on create and on edit alike, so it was loaded the way an administrator's row is. Its upstreams were on Caddy's plain transport, without the connect-time check (the DNS-rebinding guard) that refuses loopback, link-local and cloud-metadata addresses and the Caddy admin endpoints. The non-admin checks that run only at sync were skipped too, and so were rate-limit zone namespacing and the account's budgets. The save-time check still ran, but it resolves an upstream name only once, and it allows a name that does not exist. A non-admin who controls an upstream name's DNS could therefore have Caddy connect to an address the save-time check refuses during that window, and read the answer: server-side request forgery. The impact is highest where a Caddy admin API listens on TCP on every interface (`:2019` or `0.0.0.0:2019`, as in older example compose files): there, the whole Caddy configuration could be read or replaced. With the admin API on the unix socket or bound to one address, loopback and link-local targets such as cloud metadata were still reachable. The row is now built as its owner's in the save check: on create, the owner the save stores; on edit, the stored row's owner, or the account an administrator assigns in the form. A security advisory will be published with this release. [[T-1079]]
- **A non-admin route can no longer read a whole request or response body into Caddy's memory through a body placeholder.** `{http.request.body}` and `{http.request.body_base64}` read the entire request body into Caddy's memory. There is no size limit unless a `request_body` handler with `max_size` ran first, and a route's matchers run before any of its handlers. A non-admin route could use them in an `expression` (also written as `ph(req, 'http.request.body')`), a header, a response body, a variable, an error or a `log_append` field. Anyone could then send a large POST to that account's host and swell the memory of the shared Caddy. In testing on Caddy 2.11.9, one 200 MiB request to such a route took Caddy from 15 MiB to 731 MiB. One 700 MiB request got a Caddy limited to 1 GiB killed for running out of memory, which stops every site on that server until Caddy restarts. `log_append` with `{http.response.body}` or `{http.response.body_base64}` holds a whole response in memory the same way. These four placeholders are now refused in a non-admin's route wherever Caddy would expand them. **Upgrade note:** stored routes that use one are not deployed, and the Activity Log records them as `tenant_route_skipped`. Remove the placeholder and save the route again. This includes a non-admin's route that gets one from an administrator's middleware profile or shared Caddyfile snippet. The administrator removes it from the profile or snippet: proxy hosts that use it are then deployed again at the next sync, and an Advanced route that imports the snippet once its owner saves it again. Administrators' own routes are not restricted. [[T-1045]]
- **A non-admin account can no longer make Caddy hold unlimited request or response data in memory.** A non-admin account controls both its clients and its upstream, and several proxy settings decide how much of a request, a response or a WebSocket connection Caddy keeps in memory. Measured on Caddy 2.11.9 limited to 1 GB of memory, each of these got Caddy killed, which stops every site on the server: `request_buffers: -1` with one 700 MB request; `response_buffers: -1` with one 700 MB response; an `intercept` handler, which keeps a whole matching response in memory with no size limit, with one 700 MB response; a `stream_buffer_size` of 64 MB with 32 WebSocket connections; and a `max_response_header_size` of 1 GB with one 700 MB response header from the account's upstream. A `read_buffer_size` or `write_buffer_size` of 1 TB in the upstream transport stopped Caddy on the first request (`fatal error: runtime: out of memory`), whatever its memory limit, because Caddy allocates both in full for every upstream connection. For non-admin accounts:
  - `request_buffers` and `response_buffers` allow at most 1 MB, and `-1` is refused, in the proxy host form (**Request Body Buffer**, **Response Buffer Size**, **Max Buffer Size**) and anywhere in an Advanced config or Advanced route. Past the limit Caddy streams the rest, so no body is cut short: with 1 MB, the same 700 MB request and response went through while Caddy used about 60 MB. **Buffer Full Response** with no size buffers 1 MB (16 MB for an administrator).
  - `stream_buffer_size` allows at most 64 KB (Caddy's default is 32 KB). The 32 WebSocket connections then used 62 MB.
  - The upstream transport's `read_buffer_size` and `write_buffer_size` allow at most 64 KB each (Caddy's default is 4 KB), and `max_response_header_size` at most 10 MB, which is also what Caddy uses when it is not set: the **Upstream Read Buffer**, **Upstream Write Buffer** and **Max Upstream Response Header** fields, and `transport http { read_buffer … write_buffer … max_response_header … }` in an Advanced config or the same settings in an Advanced route. With 10 MB, the 700 MB header got a 502 while Caddy used about 90 MB.
  - The `intercept` handler is admin-only. A `reverse_proxy`'s own `handle_response`, which streams, is still allowed.
  - **Upgrade note:** a proxy host stored with larger values in these form fields is deployed with the limits (1 MB, 64 KB, 10 MB). A **Request Body Buffer** above 1 MB is deployed as 1 MB: a request whose body is longer than that and arrives without a length (chunked) then reaches the upstream chunked, because Caddy adds a `Content-Length` only when it has buffered the whole body, and an upstream that requires `Content-Length` may refuse it. An Advanced config or Advanced route stored with a larger value, or with `intercept`, is not deployed and is recorded in the Activity Log as `tenant_route_skipped`; lower the value, or remove `intercept`, to deploy it again.

  Administrators are not restricted. [[T-1091]]
- **Behind a trusted proxy, a client can no longer choose its own client IP with `X-Forwarded-For`.** With **Trusted proxy IPs/CIDRs** set and `X-Forwarded-For` among the **Client IP headers** (or no header named: Caddy's default is `X-Forwarded-For`), Caddy took the leftmost address of `X-Forwarded-For`, which is the one the client wrote: a proxy appends the address it saw to whatever the client sent. So the client chose `{http.vars.client_ip}`, which the per-host rate limit counts by (since 2.69.4), IP allow and block lists check, and access logs and analytics record. CaddyUI now also sets Caddy's `trusted_proxies_strict` in that case, so Caddy reads `X-Forwarded-For` from the right and takes the first address that is not a trusted proxy: the one your proxy added. Checked on Caddy 2.11.9: a request from a trusted proxy with `X-Forwarded-For: <any address>, 203.0.113.7` now counts as `203.0.113.7`, and changing the first address no longer escapes the rate limit. A header with one address, such as `CF-Connecting-IP` or `X-Real-IP`, is not affected: with `CF-Connecting-IP, X-Forwarded-For`, a request that has `CF-Connecting-IP` still gets its address. **Upgrade note:** if more than one proxy sits in front of Caddy (for example a CDN and then a load balancer), list all of them under **Trusted proxy IPs/CIDRs**; a proxy that is not listed is now taken for the client. [[T-1093]]

### Changed

- **An Advanced config `reverse_proxy { … }` block now always goes into the host's own reverse_proxy.** Up to 2.69.5 it was merged into the first `reverse_proxy` CaddyUI found in the host's route, at any depth, and that was not always the host's own. Three kinds of host were affected:
  - a host with **Additional Upstream Rules**: the block went into the first rule's proxy, inside that rule's path match;
  - a host with **Forward Auth**: the block went into the proxy that asks the auth service, which runs before the host's own;
  - a host whose Advanced config has its own `reverse_proxy` to an upstream inside a `handle`, `route` or `handle_path` block: the block went into that one.

  Settings such as `flush_interval`, `header_up`, health checks, `lb_*` options and a `transport http { … }` block then applied to the wrong upstream (for Forward Auth, to the auth request). They now apply to the host's own proxy (its Forward host and port), as the Caddyfile export already wrote them. **Upgrade note:** such a host changes at the next sync; check any whose block was meant for the other proxy. The Activity Log also stops labelling such a host's Upstream Local Address as coming "from its Advanced config". [[T-1086]]
- **A transport of another protocol in a proxy host's Advanced config replaces the generated transport.** When the `reverse_proxy { … }` block sets `transport fastcgi` (or any transport other than `http`), it now replaces the `http` transport CaddyUI generates from the host's Upstream settings instead of being merged into it. Merged, the generated `http`-only keys (`tls` for an `https` upstream, keep-alive, HTTP versions, compression, the response header limit, …) ended up under `fastcgi`, and Caddy refused the whole server config (`unknown field`). The Upstream settings that make up the generated transport (timeouts, upstream TLS, Upstream Local Address, keep-alive) therefore do not apply to such a host: set what the other transport supports inside its own block, as the Caddyfile export already does. The proxy host form now says so under Advanced config. **Upgrade note:** a host whose generated transport held only timeouts that `fastcgi` also has (dial, read, write timeout) loaded before and now loses them; add them to its `transport fastcgi` block. An `http` transport in Advanced config still merges key by key. [[T-1082]]
- **The per-host rate limit allows at most 100,000 requests per window, also for administrators.** Since 2.69.4 the limit counts each client IP separately, and Caddy's rate-limit plugin reserves 24 bytes per allowed request for every client IP it sees within the window. Measured on Caddy 2.11.9 with 200 client IPs: 240 KB of Caddy's memory per client IP at 10,000, 2.3 MB at 100,000, and 23 MB at 1,000,000, the form's limit until now (the 200 client IPs took 4.7 GB). **Upgrade note:** a host saved with more than 100,000 is deployed with 100,000 from the next sync, and the form asks for 100,000 or less when you next edit it. Rate limits in an administrator's Advanced config or Advanced route are not changed. Non-admin accounts keep their limit of 10,000. [[T-1091]]
- **An administrator's proxy host, redirect or Advanced route with a host name Caddy refuses is now refused when it is saved.** Caddy refuses the whole configuration of a server when one host matcher has an `xn--` label that does not decode (`xn--zz.example`) or lists one name twice (`a.example` and `A.example`, `bücher.example` and `xn--bcher-kva.example`, or `example.com` and `example.com:8443` in one proxy host or redirect, which is deployed without the port). Non-admin accounts were already refused (2.69.4). For an administrator the save went through, showing Caddy's own error at best, and every later sync of that server failed until the row was fixed. The save now names the value; an Advanced route's host matchers are checked at any depth. Rows already stored are not held or changed: Caddy refuses the sync, as before, until they are edited. Not covered: `host()` in an administrator's `expression` matcher, and host matchers inside a proxy host's Advanced config. [[T-1061]]
- **The test that keeps CaddyUI's list of request-matcher fields in step with Caddy and its plugins now runs in CI.** It reads their source code, and CI never had the plugins' source, so it skipped there and the plugins were checked only on a developer's machine. CI now downloads the versions `Dockerfile.caddy` builds before the tests, and the test fails in CI, rather than skipping, when it cannot read one. [[T-1089]]

### Fixed

- **Trailing slash "Remove" now keeps the query string:** `/a/b/?x=1` redirects to `/a/b?x=1`. [[T-1096]]
- **Trailing slash "Add" put the query string after a `/` with no `?`**: `/a?x=1` redirected to `/a/x=1`. It now redirects to `/a/?x=1`. [[T-1096]]
- **CI now runs the scratch-Caddy end-to-end tests.** The Go job downloads the official Caddy v2.11.9 release, checks its SHA-256 and sets `CADDY_BIN`. Before this, the redirect and placeholder e2e tests skipped silently on CI because it had no caddy binary. With `CI=true` they now fail instead of skipping. [[T-1090]]
- **A non-admin route that Caddy refuses no longer fails a server's syncs for up to 10 minutes.** Since 2.69.4, CaddyUI finds and leaves out the non-admin routes Caddy refuses, but it ran that check pass at most once per server every 10 minutes. A route saved in the meantime through a path that does not try it on Caddy first (the REST API, an enable toggle, a fleet copy) made every sync of that server fail until the next pass. Now, when Caddy refuses a sync, CaddyUI first checks only the non-admin rows that were added or changed since Caddy last accepted that server's configuration, including rows that were held then (for example, an upstream name that answered a blocked address) and are deployed now. The other rows Caddy accepted then stay deployed during this check, so it has no 10-minute limit; an edited row's previous version is out of the live configuration until the check ends. A row enabled or edited while the check runs is not blamed on another row: it is left out of that sync, and the next sync checks it. The full pass, still limited to once every 10 minutes, runs only when this check cannot explain the refusal, for example after a Caddy upgrade. Also, a non-admin's Advanced route created or updated through the REST API is now tried on Caddy first, as the form does, and the API answers 400 when Caddy refuses it; an administrator's API save is not checked this way, as before. No stored rows are affected. [[T-1079]]
- **A non-admin's Advanced route no longer gives way to another account's row that is not deployed itself.** It gave way to another non-admin account's proxy host, redirect or older Advanced route with the same host name even when CaddyUI was holding that row at sync (for its host names, its listen ports or its account's port budget). The name was then served by nobody. [[T-1073]]
- **Correction to the 2.69.4 notes on look-alike names.** They said that between two non-admin accounts, the older row keeps a contested name "while it is deployed". That is true for a row held for its host names or ports. A row that CaddyUI leaves out later in the sync still keeps the name: one that breaks a non-admin rule, is over its account's rate-limit budget, or was refused by Caddy. Neither row is deployed until the older one is fixed or removed. [[T-1080]]
- **A `local_address` in an Advanced route is now checked at sync too.** Every `transport.local_address` on a `reverse_proxy` in an Advanced route (an administrator's or a non-admin's, at any depth) is checked by the rules proxy hosts follow since 2.69.4: a value Caddy accepts, under the `http` transport, and for a host name, one that resolves to an address of the family Caddy needs. Before, a value Caddy refused made it refuse the whole server config. The routes' host names are looked up in the same batch and under the same 4 s deadline as the proxy hosts' names, administrators' first, and a non-admin's count toward the limit of 8 names per account per sync. A value that fails is left out of the deployed route only, so the route's upstream connections use the default source address; the stored route is unchanged and the value is deployed again once it resolves. **Upgrade note:** stored Advanced routes with such a value are deployed without it, not held. The Activity Log records `local_address_skipped` and `local_address_restored` entries that name the Advanced route, for the parts of the route that are deployed (a part a non-admin rule refuses is recorded as `tenant_route_skipped` only). Saving an Advanced route (form, API or Caddyfile import) now refuses such a value with a message, for every account, as saving a proxy host's Advanced config does, and a non-admin's route may name at most 8 such host names; before, Caddy's own refusal of the save preview stopped it. Caddy reads JSON field names without regard to case (`Transport`, `Local_Address`), so the check does too, for proxy hosts' Advanced config as well. This closes the last known limit listed in 2.69.4. [[T-1081]]
- **A proxy host that answers 503 for a while no longer gets a second `local_address_skipped` entry.** While its Advanced config could not be applied, the host lost its saved local-address state, so when the config applied again with the name still not resolving, the same entry was written again. [[T-1085]]
- **Host-name lookups for `local_address` are shared fairly between non-admin accounts.** Four or more accounts whose names never answer could use every lookup worker for the whole 4 s budget, so other accounts' names timed out and their `local_address` was left out for that sync. Non-admin accounts' names are now queued in turn, one name per account each round. While other accounts' names are waiting, no account uses more than its share of the workers; workers no other account needs go to the accounts with names left, so one account's many slow names still use every free worker. Administrators' names are still looked up first. An account's names past its limit of 8 no longer make the same name fail for another account that names it within its own limit; before, a name an account listed as its ninth was left out for every account in that sync. [[T-1087]]
- **Deleting an administrator's account no longer turns its rows into a non-admin's.** Proxy hosts, redirects, Advanced routes and certificates keep their owner when the account is deleted, and CaddyUI reads a row whose owner no longer exists as a non-admin's. So an administrator's rows fell under the non-admin rules and could be held, for example for the account rate-limit budget. Deleting an administrator's account now gives its rows to the administrator who deletes it, and the Activity Log says how many. A non-admin's rows keep their owner and stay under the non-admin rules. **Upgrade note:** rows of an account deleted before this release keep that owner and still count as a non-admin's; an administrator can give them a new owner under the row's owner setting. When CaddyUI cannot read its account list during a sync, no row is held for the rate-limit budget. [[T-1095]]
- **The account rate-limit budget no longer slows down syncs with many rows.** It counted the account's total again for each row it looked at. It now keeps running totals: 1,500 rows sharing zones took 4.2 s under the sync lock, now 9 ms. The rows it holds are the same. [[T-1095]]
- **Shutting down no longer cuts off an automatic retry sync halfway.** CaddyUI's automatic retry for non-admin routes held back on an unanswered module check (2.69.4) could be stopped during the checks that find a refused route, which leave Caddy briefly on a trial config. CaddyUI now waits up to 4 seconds for a running retry when it stops. After such checks, the follow-up sync for routes deployed with unchecked upstream names (2.68.24) now waits only for the routes actually deployed, so it no longer runs one extra sync. [[T-1084]]
- **A save's preview of a row that takes an account over its rate-limit budget now holds that row, as the sync after the save does.** It used to hold one of the account's older rows instead, and because Caddy applies the preview, that row was briefly not served. An edited row keeps its place among the account's rows. [[T-1095]]

### Notes

- **Internationalised names: which spelling an administrator's row owns.** An administrator's row owns a name in the form Caddy serves it: lower-cased and converted to punycode (`Bücher.example` → `xn--bcher-kva.example`). Browsers convert a typed name with the UTS-46 rules, which also compose decomposed letters, map full-width dots and drop some invisible characters. For such spellings, and for upper-case non-ASCII letters in an Advanced route (Caddy converts its names as written), the browser asks for a different `xn--` name, which the row neither serves nor owns. Write internationalised names in their usual composed form, or as `xn--` punycode. [[T-1061]]
- **Known limit: a per-client rate limit is bounded per client address only.** A client that changes its address, which is easy over IPv6, gets a new count, and new memory, for each one. Counting IPv6 clients per /64 network, or capping the number of clients a zone keeps, needs a change to the rate-limit plugin (caddy-ratelimit v0.1.0 has neither). [[T-1091]]

## [2.69.6] - 2026-12-05 - Caddy image: OTLP exporter advisories; release gates; placeholder fixes

Released from crew card T-1110 ahead of the planned combined release. `applegater/caddyui-caddy` is rebuilt (OTLP exporter pins). **Known issue, fixed in 2.69.7:** the trailing-slash "Remove" redirect fixed below could be turned into an open redirect, and the "Add" redirect (since v2.9.61) also could. Upgrade to 2.69.7, or set Trailing slash to "leave as is" on 2.69.6.

### Security

- **Caddy image: the OTLP exporters move past three GitHub-only advisories (T-1101).** Caddy 2.11.9 links the OpenTelemetry OTLP trace, metric and log exporters at v1.46.0 / v0.22.0. Three advisories published 2026-12-03 affect those versions: `GHSA-49pp-h3pg-v763` (invalid UTF-8 in a telemetry value can drop a whole export batch), `GHSA-fjhj-hvgg-j937` (the retry budget can be bypassed when the throttle is saturated, which can block exports) and `GHSA-g3pw-h497-xqr9` (malformed `OTEL_EXPORTER_OTLP_HEADERS` can write credentials into the application log). All three are medium. `Dockerfile.caddy` now pins the six exporters to v1.48.0 (trace and metric) and v0.24.0 (log), the first fixed versions. Their parent module `go.opentelemetry.io/otel/exporters/otlp/otlptrace`, which `GHSA-49pp-h3pg-v763` also names, moves from v1.46.0 to v1.48.0 with them. The advisories are only on GitHub, so OSV, Trivy and the image gate showed nothing before this change and show nothing after it. **Who was exposed:** only installs that use Caddy's `tracing` directive or the `metrics { otlp }` global option; the log exporters are linked but Caddy 2.11.9 never builds one. On a traced route any client can trigger `GHSA-49pp-h3pg-v763` by sending a header with invalid UTF-8, which drops that batch of telemetry (responses are not affected). `GHSA-g3pw-h497-xqr9` needs a malformed `OTEL_EXPORTER_OTLP_HEADERS` value set by the operator. None of the four fleet hosts uses tracing or OTLP metrics (running config read 2026-12-05). The new pins also move these modules: `golang.org/x/net` v0.62.0 → v0.63.0 (its pin is raised to match), `grpc-gateway/v2` v2.30.0 → v2.34.0, `genproto` api and rpc to 2026-12-02, and `golang.org/x/exp` to 2026-11-13. They add two modules: `cenkalti/backoff/v7` and `go.opentelemetry.io/proto/slim/otlp`. `grpc` stays at v1.85.0. The list of Caddy modules (`caddy list-modules`) is unchanged. To check an updated Caddy container, run `docker compose exec caddy caddy build-info | grep otlptracegrpc`; it should show v1.48.0. Remove these pins once a Caddy release requires these exporter versions itself. [[T-1101]]

### Changed

- **Releases refuse to build or publish while `main` has open code-scanning (CodeQL) alerts.** `release-docker.yml` (plan job) and `release-binaries.yml` (a gate job that the build waits for) run `scripts/code-scanning-gate.sh` first. It waits up to 20 minutes for CodeQL to finish analysing the commit being released on `main` in both languages (Go and JavaScript/TypeScript), because at tag time the newest finished analysis is usually of the previous commit, and it refuses the release if that analysis never appears. It then lists every open alert on `main` and fails unless each one is listed in `scripts/code-scanning-acks.txt` with its rule, a reason and an expiry no more than 90 days ahead. The script and the ack file always come from `main`, so re-publishing an older tag runs today's gate rather than failing because the tag has no gate script. `scripts/test-code-scanning-gate.sh` covers this in CI. [[T-1098]]

### Fixed

- **"Add X-Request-Hostname" sent the literal text `{http.request.hostname}`** to the upstream instead of the host name. Broken since v2.10.0; it now sends the request's host (`{http.request.host}`).
- **Trailing slash "Remove" redirected to the literal text `{http.regexp.capture.1}`** instead of the path without its trailing slash. Broken since v2.10.0; it now redirects `/a/b/` to `/a/b` (the query string is not kept, as before).
- **Redirection hosts with "Strip path prefix" redirected to a broken Location** (`{http.request.uri.path.suffix-after.…}{http.request.uri.search}` as literal text). Broken since v2.10.0. The prefix is now removed by a rewrite just before the redirect, whole path segments only (`/old` strips `/old/a` but not `/older`), and the query string is kept: `/old/a?x=1` → `https://new.example.com/a?x=1`.
- A new test checks every `{http.*}` placeholder CaddyUI emits against the placeholders Caddy v2.11.9 knows, so a misspelt placeholder fails the build instead of shipping.
- **Release workflow: the Docker Hub overviews were published by build-only runs, and from the wrong ref.** The "Publish Docker Hub overviews" job in `release-docker.yml` ignored the push switch, so build-only dispatches from a branch (runs 47570833177 and 47571464475) published both Hub pages from that branch. It now runs only for a pushed stable release (`push=true` and `kind=stable`, so re-publishing an older tag or a pre-release leaves the pages alone), and it reads the docs from the released tag rather than the branch the run was started from. `scripts/test-release-overview-push-gate.sh` checks the exact condition in CI. [[T-1100]]

## [2.69.5] - 2026-12-05 - Caddy image rebuilt with the 2.69.4 dependency updates, code-scanning fixes

Patch release. `applegater/caddyui-caddy` is rebuilt as v2.69.5 because `Dockerfile.caddy` changed. CaddyUI itself changes only by the code-scanning fixes under Fixed. This release closes no advisory that was open in the v2.69.0 Caddy image (see Security). To update a Caddy container, pull the image and recreate the container (`docker compose pull caddy && docker compose up -d --force-recreate caddy`, or Re-pull image and recreate in Portainer), then check that `docker compose exec caddy caddy build-info | grep -E 'otel/sdk/log|klauspost/compress'` shows v1.48.0 and v1.20.5 (in Portainer, run `caddy build-info` in the Caddy container's console).

### Security

- **Caddy image: advisory status of the OpenTelemetry, klauspost/compress and x/net updates from 2.69.4 ([#220](https://github.com/X4Applegate/caddyui/pull/220)).** That PR updated `caddymodules/guardedtransport/go.mod` to clear `GO-2026-6974` / `CVE-2026-128085` and `GO-2026-6975` / `CVE-2026-128086` (OpenTelemetry), `GO-2026-6865` / `CVE-2026-116591` (klauspost/compress) and `GO-2026-6860` / `GO-2026-6866` (x/net). The published `applegater/caddyui-caddy` v2.69.0 image already had the fixed versions of all five, through its own pins: OpenTelemetry v1.47.0, klauspost/compress v1.20.4 and x/net v0.62.0. govulncheck had flagged the module's own go.mod, which still listed Caddy's older versions. `govulncheck -mode=binary` reports 0 findings on v2.69.0 and 0 on the new image. As a control, the stock `caddy:2.11.9` binary reports 7, including all five. So this image closes no advisory that was open in v2.69.0. None of the four fleet hosts uses this code: their running Caddy configs (read 2026-12-05) have no `tracing` handler, no metrics or OTLP export, and no `encode` (gzip or zstd). [[T-1094]] [[T-1035]]
  - **Known, not fixed in this release:** three advisories against the OTLP exporters, published 2026-12-03. They are only on GitHub, so OSV, Trivy and the image gate do not show them: `GHSA-49pp-h3pg-v763` (invalid UTF-8, for example in a request's `User-Agent`, makes a whole batch of exported spans fail), `GHSA-fjhj-hvgg-j937` (a very large `Retry-After` from the collector can block exports) and `GHSA-g3pw-h497-xqr9` (a malformed `OTEL_EXPORTER_OTLP_HEADERS` value, credentials included, is written to the log; no fixed version yet). The image still has Caddy 2.11.9's exporters (v1.46.0, and v0.22.0 for logs). These advisories matter only if you configure Caddy's `tracing` handler or OTLP metrics. The fixed exporters (v1.48.0, and v0.24.0 for logs) also move x/net to v0.63.0 and update grpc, so that update will come in a separate release.

### Fixed

- **Code scanning (CodeQL) alerts on `main` cleared.** The error CaddyUI returns when Caddy refuses a config because the `caddyui_guarded` module is missing no longer holds the Caddy admin client (which carries the admin API credentials), only the endpoint name, so no logged error can carry them. Nothing secret was printed before either, because the error text never included the client, but 24 log lines were flagged for it. Also: the LAN / WAN analytics filter is compared before converting an integer, a map size hint no longer adds two lengths, and the "host name could not be resolved" process-log line names the account only (the name stays in the admin-only Activity Log).
- **The Caddy image builds again, and its version pins match what it contains.** Because of the #220 update, the image build now includes OpenTelemetry v1.48.0. The `Dockerfile.caddy` floor for `go.opentelemetry.io/otel/sdk/log` still said v1.47.0, so the v2.69.4 Caddy image build failed at the strict floor check, as intended (no Caddy image was pushed, and `applegater/caddyui-caddy:stable` stayed at v2.69.0; the CaddyUI image v2.69.4 was published as usual). The weekly base-image refresh would have failed for the same reason. The pins now say `otel/sdk/log` v1.48.0 and `klauspost/compress` v1.20.5. Compared with v2.69.0, `go version -m` shows exactly these changes: OpenTelemetry (`otel`, `otel/log`, `otel/metric`, `otel/sdk`, `otel/sdk/log`, `otel/sdk/metric`, `otel/trace`) v1.47.0 → v1.48.0, `go.opentelemetry.io/auto/sdk` v1.2.1 → v1.2.2, and `klauspost/compress` v1.20.4 → v1.20.5. OpenTelemetry v1.48.0 is an upstream minor release with some SDK behaviour changes (semconv v1.45.0 schema URL, `TracerProvider.Shutdown` waits for in-flight span processors), tested with `tracing` in the image comparison below; `auto/sdk` v1.2.2 and `klauspost/compress` v1.20.5 are bug-fix releases. x/net stays at v0.62.0. Caddy is still v2.11.9, `caddy list-modules --versions` and the Alpine packages are unchanged, and `/usr/bin/caddy` keeps `cap_net_bind_service`. Tested old vs new image with identical results: CrowdSec blocks a banned IP (403), Coraza blocks SQL injection, XSS and a JSON-schema violation (403), `rate_limit` answers 429 after the limit, `reverse_proxy` to an h2c upstream works, zstd and gzip responses decompress to the original file, and `tracing` exports spans. [[T-1094]]

## [2.69.4] - 2026-12-05 - Non-admin isolation fixes, per-client rate limits, local_address checked like Caddy

Security release: CaddyUI only. `applegater/caddyui-caddy` is unchanged; keep v2.69.0.

Every Security item below affects only installs that have **non-admin accounts** (user-role accounts or access-group members). An install where every account is an administrator is not exposed to them, but should still upgrade for the Fixed items. If a non-admin account on your install ever had a route or Advanced config containing `retry_match`, rotate the secrets in the Caddy container's environment (the DNS API token first).

### Security

- **A non-admin account could read Caddy's environment and files through a `retry_match` expression, one bit per request (found in internal review).** `reverse_proxy` decides from its load-balancing `retry_match` whether to try an upstream again, and none of the checks that guard a route's `match` looked there. An expression such as `ph(req, 'env.NAME').startsWith('a')` has no `{…}`, so the placeholder check missed it too. With it, the account's own upstream could count the retries and learn one bit of any environment variable per request. The shipped compose file keeps the DNS API token in that environment. `ph(req, 'file./path')` did the same for any file Caddy can read. The expression could be saved in an Advanced route (form or API), or as `lb_retry_match` in a proxy host's Advanced config, which is merged into the host's own `reverse_proxy`. `retry_match` now gets every check a route's `match` gets. `ph()` of an `env.` or `file.` name, `file()` and the `file` matcher are refused, and so are host names Caddy refuses: one in a `retry_match` made Caddy refuse the whole HTTP configuration, which stopped every later config push to that server. Rows already stored with one are not deployed and are recorded in the Activity Log as `tenant_route_skipped`. CaddyUI now checks every field that holds request matchers in Caddy 2.11.9 and the plugins of its Caddy image from one list, and a test compares that list with their source code, so a field added to Caddy or a plugin is caught. Administrators are not restricted. [[T-1043]]
- **A non-admin account's `rate_limit` handler can no longer use another site's rate limit or stop the Caddy server.** Caddy shares rate-limit zones by name across the whole server, and each proxy host's zone is named `caddyui_rl_<id>`, with ids counting up. In an Advanced route, an account could name another host's zone and change its limit. With `max_events: 0`, every request to that host failed after the next config load. Zone names in a non-admin's routes are now deployed with a prefix of the account's own (`caddyui_t<account id>_`), so they cannot match another account's zone or a proxy host's zone. Existing routes need no change, with two side effects: their rate-limit counters start again from zero after the upgrade, and `{http.rate_limit.exceeded.name}` (in a log format or an error page) now shows the prefixed name, which includes the account's id. These settings are refused in a non-admin's `rate_limit` handler: `storage` and `distributed`, which write and delete `.rlstate` files in a directory the handler names; `sweep_interval`, where a negative value made Caddy exit; and a negative `jitter`. Stored routes that break these rules are not deployed and are recorded in the Activity Log as `tenant_route_skipped`. Administrators are not restricted. [[T-1088]]
- **Limits on how much memory a non-admin account's rate limits can make Caddy use.** Caddy keeps a count for each zone and key until the window has passed, and as soon as a key is first seen it reserves room for `max_events` requests. A non-admin's zone could be keyed on any placeholder, so with `{http.request.body}` each request kept its whole body for the window: in testing, 30 requests of 20 MB kept about 1 GB. A non-admin's zone `key` may now hold only fixed text, `{http.vars.client_ip}` and `{http.request.remote.host}`, written in full. `{http.request.host}` is refused as well: Caddy matches host names in any case but keeps the client's spelling, so each request could start a new count (in testing, 5,000 requests from one address used 1.2 GB). The Caddyfile short forms such as `{client_ip}` are not expanded in JSON config, so they gave every client one shared count. A non-admin's route may not set the variable `client_ip` with a `vars` handler, or a variable whose name holds a placeholder, because that would change what `{http.vars.client_ip}` holds. A zone's `max_events` must be from 1 to 10,000, and its `window` longer than zero and at most 24 hours, as on the proxy host form. One request starts a count in every zone of its route, and a route could have any number of zones: one with 20,000 zones used 4.7 GB on its first request. A non-admin route may now have at most 8 zones, which together allow at most 10,000 requests per window (`max_events` added up; zones with the same name count once). Stored routes that break these rules are not deployed and are recorded in the Activity Log as `tenant_route_skipped`. All of one account's zones on a server, its proxy hosts' per-host rate limits included, may together allow at most 100,000 requests per window. When they allow more, the account's newest rows are held at sync until the rest fit, and each held row is recorded as `tenant_route_skipped` with that reason. **Upgrade note:** an account that has more than that today, for example eleven proxy hosts at 10,000 requests per window, has its newest such rows held after the upgrade; lower their limits to deploy them again. A count kept per client is still bounded only per address: a client that changes addresses, which is easy over IPv6, gets a new count for each one. Administrators are not restricted. [[T-1088]]
- **A non-admin account's per-host rate limit now allows at most 10,000 requests per window.** Now that the limit counts each client separately (see Fixed), Caddy keeps one count for every client IP it sees during the window, with room for the full number of requests. Measured on Caddy 2.11.9, that is 240 KB of Caddy's memory per client IP at 10,000, and 23 MB per client IP at 1,000,000, the form's limit until now. A few thousand addresses, which are easy to rotate over IPv6, could then use gigabytes. For non-admin accounts the proxy host form and the other save paths now refuse more than 10,000, with a message that says why, and the per-host limits count toward the account's total of 100,000 described above. Hosts already saved with more are not held: they are deployed with 10,000, and a window of at most 24 hours, until they are edited. Administrators keep the limit of 1,000,000, but because the limit is now per client, a very high value costs that memory for every client: keep it as low as the site allows. [[T-1088]]
- **Request matchers in a non-admin's route must have the shape Caddy reads.** A route's `match`, a `not` matcher, a `retry_match` and a `rate_limit` zone's `match` must each be a list of matcher sets (JSON objects). The checks used to read a single object or a string there as an empty list and let it through, and Caddy then refused the configuration. `not` must be a list too, because Caddy 2.11.9 does not accept a single object there either. As an extra safeguard, any `expression` in a non-admin's route now gets the expression check, not only those in these fields. Stored routes that break this are not deployed and are recorded in the Activity Log as `tenant_route_skipped`. [[T-1088]]
- **Host-name checks now compare internationalised (Unicode) names in their punycode form, as Caddy does.** `bücher.example` and `xn--bcher-kva.example` count as the same name, so one account cannot take a site that another account already uses by writing it the other way. This applies to the ownership checks for non-admin accounts and to the "domain already in use" check for proxy hosts and redirects, for every account. **Upgrade note:** rows stored before this release can still use the two spellings of one name. At each sync, a non-admin's proxy host or redirect that uses the other spelling of another account's proxy host or redirect, or the same name with a port, is now held: it is not deployed and stays in the database unchanged, and the Activity Log records it as `host_claim_held`, like other held rows. An administrator's row always keeps the name. Between two non-admin accounts, the older row keeps it while it is deployed; an older row that is held for another reason does not keep its names from a younger one. Two existing rows that differ only by a port (`example.com` and `example.com:8443`) now count as one name: saving either is refused while the other exists, so rename or delete one of them. An Advanced route claims the name Caddy actually serves for each host value as written (`BÜCHER.example` is served as `xn--bcher-2pa.example`) as well as its lower-cased form. [[T-0970]] [[T-1043]]
- **A non-admin account can no longer stop every config push with a malformed internationalised name.** Caddy refuses the whole HTTP configuration when a host name has an `xn--` label that does not decode (`xn--zz.example.com`, `xn---abc.example`), or when one host matcher lists the same name twice (`a.example` and `A.example`). Such names are now refused when a non-admin account saves a proxy host, redirect or Advanced route, wherever the route names a host: its top-level host matcher, a nested `subroute` route (its `errors` routes included) or `handle_response` route, a `not` matcher, a `reverse_proxy`'s `retry_match` (`lb_retry_match` in a proxy host's Advanced config), a `rate_limit` zone's `match`, `host()` in an `expression` matcher (as a string or in its `{"expr": …}` form), and the routes a proxy host's Advanced config turns into. Each name is checked as written and lower-cased, so `XN--ZZ.example` is refused too. In an expression, `host()` must list its names as separate strings: `host(['a.example'])` is refused, as Caddy refuses it. Rows already stored with one are held at sync: a proxy host's or redirect's domains and an Advanced route's top-level host names are recorded as `host_claim_held`, a name deeper in a route as `tenant_route_skipped`. Non-admin host names must also be plain ASCII now. Before, the name check also accepted `ſ` (U+017F) and the Kelvin sign `K` (U+212A) in place of `s` and `k`, and Caddy serves those names as different `xn--` names. [[T-1043]]
- **The guarded transport check is remembered per Caddy, also for admin endpoints on a unix socket.** CaddyUI kept its answer to "does this Caddy have the `caddyui_guarded` module" under the URL it sends requests to, which is the same (`http://unix`) for every unix-socket admin endpoint. With two such servers, a stock Caddy's "no" was used for a Caddy that has the module, so that server's non-admin routes went out on the plain transport (DNS rebinding not guarded), and the **stock Caddy** note did not show for socket servers. The answer is now kept per socket path (or admin URL). [[T-1042]]
- **Non-admin routes are held back, not sent on plain `http`, when CaddyUI cannot ask Caddy about the guarded transport.** If the first module check after CaddyUI starts gets no answer (Caddy still starting, a short outage) and no earlier answer is remembered, a sync no longer deploys non-admin routes on the plain transport, which on a Caddy with the module would skip the connect-time check. It deploys admin routes as usual and leaves the non-admin ones out; the **Not deployed on <server>** notice names them with the reason "CaddyUI could not confirm that this Caddy can check its upstream connections". CaddyUI then syncs that server again on its own after 30 seconds, 2, 5 and 15 minutes, and stops as soon as a sync deploys them; a manual sync works at any time. A Caddy that gives three unrecognised answers to the check (another version's wording, a build without the Caddyfile adapter) without a recognised one in between is treated as a stock Caddy: save-time check only, with the **stock Caddy: DNS rebinding not guarded** note, so its routes are not held back for ever. An unreachable Caddy never counts toward that. The save-time check also refuses all of `0.0.0.0/8`, as the connect-time check does. [[T-1021]] [[T-1033]]
- **The Certificates page now lists only the viewer's own auto-managed domains for non-admin accounts**, plus those of accounts sharing a group with them, as on the Proxy Hosts page. The P-256 badge and "checked … ago" time follow the same list. Administrators still see every domain, and whether a certificate is in use is still worked out across all accounts. [[T-1039]]

### Changed

- **Non-admin CEL expressions: placeholder rules.** A non-admin `expression` matcher may read `http.*` placeholders, their Caddyfile shorthands (`{path}`, `{header.X}`, …) and `time.*` placeholders. Any other placeholder name is refused, including the global `{system.*}` placeholders and names that a `map` handler sets. The value methods `lowerAscii`, `upperAscii`, `trim` and `size` are allowed, but only on a literal or a full `http.*` placeholder such as `{http.request.uri.path}`. A shorthand is not expanded in JSON config, so a method on it would make every request fail. A stored non-admin route that breaks these rules is not deployed at sync; the Activity Log records it. [[T-1034]]
- **Analytics: hint when LAN / WAN totals can't add up to All.** With LAN or WAN picked, totals are counted from raw access events, because the daily rollup has no LAN / WAN split. When the window is longer than the raw-event retention (Settings → Analytics), a small "Window longer than raw-event retention" note now shows next to the Clients toggle on the Analytics overview and host pages. It shows only with All servers picked: with one server picked, All is counted from raw events too, so the totals still add up. Its explanation (a tooltip, and also read out by screen readers) names the cards that differ: Last 7 days and Status mix (7d) on the overview, Success rate and HTTP status breakdown on a host page. [[T-1024]]
- **Live traffic: the row counter counts only visible rows.** Rows hidden by the host, status or LAN / WAN filters are no longer counted, and the counter updates as the filters change. When rows are loaded but the filters hide all of them, the page now says "No rows match the filters" instead of "No traffic yet". [[T-1024]]
- **P-256 CA check on ACME and auto-managed hosts: follow-ups.** Every name on a multi-name ACME certificate is now checked and judged on its own, and the badge shows when the chain was last checked ("checked … ago"). Refresh status within 5 minutes of the last check connects only to hosts and certificates added since then, instead of skipping them. A certificate name that is never checked (a placeholder, a port or a path) is no longer flagged. Stored results for a server that was deleted or is no longer managed are removed, and a database error while listing one server's certificates no longer stops the check on the other servers. [[T-1028]]

### Fixed

- **The per-host rate limit now counts each client IP separately.** Since 2.51.0, a proxy host's rate limit used `{http.request.client_ip}` as its key. Caddy has no such placeholder, so the key was always empty and all clients shared one count. As soon as any client used up the limit, the host answered 429 to every client until the window passed. The key is now the client IP as Caddy works it out, `{http.vars.client_ip}`, which follows the server's trusted proxies. The fix applies at the next sync, with no settings to change. Without trusted proxies, the addresses of a CDN or load balancer in front of Caddy count as the clients, so the visitors behind each of them still share one count; that is never stricter than before. To count each visitor separately, set **Trusted proxy IPs/CIDRs** and **Client IP headers** (for example `CF-Connecting-IP`) under Settings › Security. [[T-1088]]
- **A non-admin route that Caddy refuses no longer stops the whole server from syncing.** When Caddy refuses a server's configuration, CaddyUI checks whether the refusal comes from non-admin routes, leaves those out and deploys the rest; the **Not deployed on <server>** notice names them with a fixed reason (never Caddy's text). Routes are checked oldest first, and a route is only blamed when Caddy refuses it on its own; when two routes are refused only together, the newer one is left out. A route found refused stays out without a new check until it is edited, or for 3 hours. Administrators' routes are never left out (also when CaddyUI cannot read its account list): a refusal they cause fails the sync as before. At most one check pass runs per server every 10 minutes. [[T-1032]] [[T-1044]]
- The "domain already in use" check for proxy hosts and redirects now ignores a port. `example.com:8443` and `example.com` are one site, because the route sent to Caddy drops the port. The 2.68.18 notes said this check ignored a port, but only the non-admin ownership check did.
- **A `local_address` set through a proxy host's Advanced config is now checked at sync too.** Every `local_address` in the host's built route is checked: the one a `reverse_proxy { transport http { … } }` block merges into the host's own reverse_proxy, and any on a reverse_proxy inside a `handle_response` (of that block or of an `intercept`). Their host names are looked up together with the Upstream Local Address field's names, in one batch per build under one 4 s deadline (the `:80` listener's build serves a subset of the same hosts and reuses those answers), administrators' names first, and the limit of 8 names per non-admin owner per sync counts field and Advanced names together. A value Caddy refuses whatever DNS says is left out without a lookup: a shape it does not accept (`udp/…`, a range of more than one port, a name with `_`), an IP of the wrong family for `tcp4/` or `tcp6/`, and any `local_address` under a transport other than `http`, such as the field's value when the Advanced config sets `transport fastcgi`. A name under `tcp4/` or `tcp6/` must resolve to an address of that family. Each value is left out on its own, so Caddy no longer refuses the whole server config. An Advanced address that is left out is not replaced by the field's: the host's upstream connections use the default source address until it resolves. The Activity Log `local_address_skipped` / `local_address_restored` entries name the setting: the Upstream Local Address, or the Advanced config and its address. Saving a proxy host now refuses an Advanced `local_address` by the field's rule (a value Caddy accepts and, for a host name, one that resolves), looking its names up in parallel under one 4 s deadline, and a non-admin's Advanced config may name at most 8 such host names. Closes the known limit noted in 2.69.3. Advanced routes are not covered yet.
- **Upstream Local Address values are checked by Caddy's own rules.** The check added in 2.68.23 accepted some values Caddy refuses when it loads the config, so one of them still stopped the whole server config from loading: a signed port (`:+80`, `:-0`), a port longer than 11 characters, an IPv6 address under `tcp4/` or an IPv4 address under `tcp6/`, and a `tcp6/` name with no IPv6 address. The field (at save and in the deployed route) and Advanced config (at save and at sync) now follow Caddy v2.11's parser exactly, checked against Caddy itself, and a name under `tcp4/` or `tcp6/` is looked up for that address family. Values Caddy accepts that were refused before are now accepted: a one-port range such as `:80-80`, an upper-case network (`TCP4/`), and an address with no host (`:8080`).

### Notes

- Fleet copies whose source host was deleted before the upgrade to 2.68.18 stay owned by the administrator. They are not visible to tenants. If one belongs to a tenant, an administrator can reassign it under the host's owner setting.

## [2.69.3] - 2026-12-05 - Upstream Local Address host names checked at every sync

Patch release: CaddyUI only. `applegater/caddyui-caddy` is unchanged; keep v2.69.0.

### Fixed
- **Upstream Local Address with a host name no longer breaks the whole server config.** Caddy looks the name up when it loads the config and refuses all of it if the lookup fails. CaddyUI now looks the name up again at each sync, on the CaddyUI host: once per name, all names in parallel, 2 s per lookup and 4 s for the whole batch, administrators' names first and at most 8 names per non-admin owner per sync (a name over that limit or past the deadline counts as not resolving). If it does not resolve, that proxy host is deployed without the setting, so its upstream connections use the default source address, and the Activity Log gets one `local_address_skipped` entry. When the name resolves again the setting is deployed and a `local_address_restored` entry is written. IP addresses are not affected. A `restored` entry is written only when the name resolves again, not when the field is edited or the host disabled. Known limits: with more than about 30 slow or unresolvable names in one sync, later names can miss the 4 s deadline and are left out for that sync; a `local_address` set through a host's Advanced config is not checked, and a name that resolves on the CaddyUI host but not on a remote Caddy server is not caught.

## [2.69.2] - 2026-12-04 - P-256 CA warning for ACME and auto-managed hosts

Patch release: CaddyUI only. `applegater/caddyui-caddy` is unchanged; keep v2.69.0.

### Added

- **ACME and auto-managed hosts are checked for P-256 CA chains too.** The scheduled certificate probe (every 30 minutes, and the Refresh status button) now also connects to every ACME-managed certificate and every auto-TLS host on each managed server and stores the chain Caddy serves. The Certificates list shows the "P-256 CA in chain" badge on those rows, and the dashboard recommendation names those hosts as well, limited to hosts and certificates the viewer can already see. A host whose served certificate doesn't cover its name is not flagged.

## [2.69.1] - 2026-12-04 - Stricter check of non-admin expression matchers

Patch release: CaddyUI only. `applegater/caddyui-caddy` is unchanged; keep v2.69.0.

### Security

- **Non-admin `expression` matchers are now checked on the parsed CEL tree instead of the raw text.** CaddyUI rewrites the expression the way Caddy does (`{name}` becomes `ph(req, "name")`), parses it with the same cel-go version Caddy uses, and allows only: Caddy's matcher shorthands (`host`, `path`, `header`, `query`, `method`, `remote_ip`, …) with literal values; `{placeholder}` / `ph(req, 'name')` comparisons; `&&`, `||`, `!`, comparisons and `in`; and `startsWith`, `endsWith`, `contains` and `matches` with a literal argument. Placeholder names are checked after escapes are decoded, so `\x7b`, `\u` and octal forms of `{env.…}` are refused. **Behaviour change (non-admin accounts only):** unknown functions, macros (`has`, `all`, `exists`, `map`), bytes literals, ternaries and `+` are now refused when the route is saved; a stored route that breaks these rules is not deployed. Administrators are not affected. [[T-1017]]

## [2.69.0] - 2026-12-04 - Guarded upstream transport, admin API on a unix socket, LAN/WAN analytics

Minor release: the shipped `docker-compose.yml` default changes and there are new settings. Read the upgrade notes first.

### Upgrade notes

- **Guarded transport (caddyui-caddy image).** Use `applegater/caddyui-caddy` :v2.69.0 (or :stable/:latest) together with CaddyUI v2.69.0. Non-admin routes are then put on the `caddyui_guarded` transport, which refuses internal addresses at connect time. On a stock Caddy image CaddyUI keeps working with save-time checks only, and the Servers page says the module is missing.
- **Going back to a stock Caddy (downgrade path).** Before switching a host to a stock Caddy image, turn off **Use the guarded transport** for that server on System → Caddy Servers and sync; CaddyUI then rewrites every `caddyui_guarded` reference to plain `http`. If a stock Caddy already refuses to start (`unknown module: http.reverse_proxy.transport.caddyui_guarded`): stop Caddy, move `autosave.json` aside, start Caddy, sync from CaddyUI. See the README section "Switching Caddy images (going back to a stock Caddy)".
- **Compose / admin socket.** The shipped compose now runs Caddy's admin API on a unix socket. Existing installs keep working with their current compose; nothing changes until you edit it. To switch, follow the README's "Upgrading to the unix-socket admin API":
  1. Remove any `admin` listen address saved in `autosave.json`: `curl -X DELETE …/config/admin/listen`. A Caddyfile `admin` line also wins over `CADDY_ADMIN`; delete it or point it at the socket.
  2. Apply the compose changes and run `docker compose up -d`.
     - Add `CADDYUI_CADDY_DIAL_HOST: caddy` to the caddyui service. A socket URL names no host, so without it certificate checks (live status, the custom certificate check, the deploy checklist) dial the site's public name instead of the caddy container.
  3. Set the *Primary* server's Admin URL to `unix:///run/caddy-admin/admin.sock` under System → Caddy Servers. `CADDY_ADMIN_URL` only seeds the first server of a new database.
  - The Servers-page warning from 2.68.24 still flags any server whose admin API answers on every interface (`0.0.0.0:2019`, `:2019`) while non-admin accounts exist.

### Security

- **Non-admin upstreams are now checked when Caddy connects, not only when the host is saved (DNS rebinding).** The save-time guard refuses loopback, link-local / cloud-metadata and Caddy admin addresses for non-admin accounts, but a hostname that resolved to a public address at save time and to `127.0.0.1` later still reached the forbidden address. The `applegater/caddyui-caddy` image now includes CaddyUI's own reverse-proxy transport, `caddyui_guarded`: the stock `http` transport plus a check of the address each new upstream connection actually reached. A connection to a forbidden address is closed before any request byte is sent, the request gets `502`, and Caddy logs `upstream dial refused` with the upstream and the address. CaddyUI uses it for every reverse proxy in a non-admin's routes when the target Caddy has the module, and passes the addresses of every Caddy admin endpoint it knows about. Admin routes keep the plain `http` transport. A stock Caddy keeps the save-time check only, and the Caddy servers page shows **stock Caddy: DNS rebinding not guarded** for it. **Behaviour change:** on a Caddy with the module, a non-admin route that uses PROXY protocol to the upstream, an upstream TLS server name taken from the request, HTTP/3 to the upstream, or a transport other than `http` is not deployed, because those connections cannot be checked. Every page then shows a **Not deployed on <server>** notice naming the route and one of CaddyUI's own fixed reasons (never text from the route), to the route's owner and to administrators (another account never sees it), until a sync deploys the route; it is also logged. If a host goes back to a stock Caddy while CaddyUI still remembers the module (the answer is kept for 5 minutes), a sync whose load Caddy refuses naming the `caddyui_guarded` module makes CaddyUI ask Caddy again with its own module check; only when that check says the module is gone does CaddyUI remember "absent" and retry once with the plain `http` transport (Caddy copies route text into its errors, so the error alone never decides; when the check says the module is there, or Caddy cannot be asked, the sync fails as it is), so the host keeps its routes and falls back to the save-time check with the "not guarded" note, instead of failing every sync. **Going back to a stock Caddy image:** a Caddy started with `--resume` (as in the documented compose file) will not start from an `autosave.json` that uses `caddyui_guarded` (verified on stock v2.11.9: `unknown module`). Each managed server now has a **Use the guarded transport** setting on the Caddy servers page (on by default; admin-only; every change goes to the Activity Log and is followed by a sync). Turn it off before switching images: the sync puts every route on the plain `http` transport and removes every reference to `caddyui_guarded` from that server's whole config, so the next `autosave.json` loads on a stock Caddy. If it is already too late, move `/config/caddy/autosave.json` aside, start the stock image (the compose command seeds an empty config) and let CaddyUI sync. A sync whose load Caddy refuses for the module while CaddyUI cannot confirm the module is gone now says how to get out of it. Both paths are tested end to end (README → "Switching Caddy images"). [[T-1011]] Both checks also treat an IPv6 address that carries an IPv4 one (NAT64 `64:ff9b::/96` and local-use `64:ff9b:1::/48`, SIIT `::ffff:0:0:0/96`, 6to4 `2002::/16`, IPv4-compatible `::/96`) like that IPv4 address, so `64:ff9b::7f00:1` is refused like `127.0.0.1`; the save-time check also matches a Caddy admin address written in those forms or as IPv4-mapped IPv6. Teredo and ISATAP addresses are not mapped (they need a tunnel the Caddy host itself sets up). The check made when a non-admin saves a host also previews the change on Caddy (CaddyUI applies that preview); it now puts the non-admin's routes on `caddyui_guarded` as a sync does, so a save no longer runs them on the plain transport until the next sync. Dial-time `deny_cidrs` are the admin endpoint addresses CaddyUI already keeps (2.68.24); a public admin address is refused on every port at connect time. [[T-0976]]
- **The shipped `docker-compose.yml` now runs Caddy's admin API on a unix socket instead of `0.0.0.0:2019`.** On a wildcard address, Caddy turns off its Host check for admin requests. So any container that could reach the caddy container on port 2019 could rewrite Caddy's configuration. Now the API listens on `/run/caddy-admin/admin.sock`, in a `caddy_admin` volume that only `caddy` and `caddyui` mount. Nothing listens on port 2019.
  - Socket permissions: the socket has mode `0660`. The `caddy` command makes the socket directory group 10001 (CaddyUI's user) with the setgid bit, so the socket belongs to that group. It is not world-writable.
  - Health: the image health check follows the socket and reports healthy.
  - Docs: the README, `docs/dockerhub.md` and SECURITY.md examples match the new default. Remote fleet nodes still use TCP on a WireGuard/private address.
- Stricter validation of proxy host and redirect fields before they reach Caddy.

### Added

- **P-256 CA chains are flagged.** From 15 March 2027 Chrome shows a full-page warning for any site whose certificate chain has an ECDSA P-256 CA key (leaf P-256 keys stay allowed). CaddyUI now checks every chain it sees — stored PEM and readable certificate files, the live TLS probe of what Caddy serves, and the managed-certificate live status — and shows "P-256 CA in chain: Chrome stops trusting it from 15 Mar 2027 — get a certificate from a CA with a P-384 or RSA chain" on the Certificates list, on Inspect and as a dashboard recommendation naming the affected hosts. Let's Encrypt chains are P-384/RSA and are not flagged; Google Trust Services WE1 and some ZeroSSL, SSL.com and Sectigo intermediates are.
- **Settings › DNS › Certificate key type** for certificates Caddy obtains over ACME: Caddy default (P-256), P-384, RSA 2048, RSA 4096 or Ed25519. Written as `key_type` on CaddyUI's Managed DNS automation policies and on the catch-all automation policy (added when there is none). The default stays "Caddy default", which writes nothing, so nothing changes on upgrade. P-384 is recommended (Let's Encrypt, 3 Dec 2026). Only certificates obtained or renewed after the change get the new key type. Internal-CA hosts are not affected. A `key_type` you set by hand on the catch-all policy is never overwritten or removed: CaddyUI remembers per server which value it wrote and only removes that one.
- **Analytics: LAN / WAN / All client filter** ([#213](https://github.com/X4Applegate/caddyui/issues/213)). Analytics, the per-host and drill-down pages, the request explorer and Live traffic get a **Clients: All · LAN · WAN** toggle, so your own network's requests (health checks, family devices, the VPN) no longer swamp the numbers. LAN means a private (RFC 1918 or IPv6 ULA `fc00::/7`), CGNAT (`100.64.0.0/10`, which includes Tailscale), loopback or link-local (`169.254.0.0/16`, `fe80::/10`) client address, including the IPv4-mapped IPv6 form of each (`::ffff:192.168.1.5`). Everything else, including an empty or unreadable address, is WAN. Every count, chart, top list and the CSV export follow the toggle. Live traffic filters in the browser. The choice is remembered per browser.
  - Each event's class is stored when it arrives. On upgrade, CaddyUI classifies the events you already have once at startup (on a 650,000-event database this took about half a second).
  - With LAN or WAN picked, the long-window totals and status mix are read from the raw events instead of the daily rollup, which has no LAN / WAN split. They therefore cover the raw-event retention window (Settings → Analytics, 30 days by default), the same as a single-server view.

### Documentation

- **Internal CA key type.** The per-host Internal CA option and the docs now say Caddy's local CA uses P-256 keys, that this only matters if browsers are made to trust it, and how to give Caddy a P-384 root and intermediate (`apps.pki.certificate_authorities.local.root` / `intermediate`).

## [2.68.24] - 2026-12-04 - Security fixes for non-admin accounts

### Security

- **Non-admin accounts: stricter checks on route JSON.** Field names must be written the way Caddy spells them (lower case). Routes that spell them otherwise are refused on save and are not deployed. Names that are data, such as header and variable names, are not affected. Administrators' routes are unchanged.
- **Non-admin accounts: stricter checks on the addresses their routes connect to and on Host header settings.** A Caddy admin endpoint is now also recognised by every address its name has resolved to: every port of a private address, and the admin port of a public one (a public admin address written as an IP is treated the same way; an admin API on port 80 or 443 of a public address is matched by name only when its server has admin credentials). Ports are compared as numbers. Active health check ports, TLS server names and host names served by non-admin rows are checked against the admin endpoints too. A custom upstream DNS resolver is now admin-only, and HTTP-fetched TLS CA endpoints are checked like upstreams. More header settings that change the Host header are checked; `{http.request.host}`, `{http.request.hostport}` and `{http.reverse_proxy.upstream.hostport}` are accepted as a Host value. A row may name at most 32 different host names.
- **Admin endpoint names that do not resolve.** CaddyUI keeps every address each admin endpoint name has had, also across restarts, until that server is removed, and notes a name that does not resolve in the Activity Log. Stored routes stay deployed. Until a name has resolved at least once, non-admin accounts cannot save new upstreams on private addresses or on that endpoint's admin port; a name that does not exist does not hold saves back.
- **Host name lookups for non-admin rows.** Each save or sync looks every name up once, in parallel, with a time limit per lookup and per account. When a lookup fails or has not answered in time during a sync, the name's last good answer is used (kept across restarts); a name with no earlier answer is deployed as before and noted in the Activity Log, and CaddyUI syncs again once its lookups have completed. So rows stored before this version whose names had no recorded answer may be deployed unchecked until a sync after their lookups complete, normally within a minute. A save is refused until the name resolves.
- **Stored non-admin proxy hosts with a setting that is no longer allowed (a Host header setting, an upstream DNS resolver, an active health check aimed at a refused address) are served without that setting instead of being dropped.** The Activity Log notes each non-admin row that a sync leaves out or deploys without some of its settings.
- **Servers page: a warning when a server's Caddy admin API answers on every network interface while non-admin accounts exist,** with how to bind it to a unix socket or one address (SECURITY.md, "Hardening the Caddy admin endpoint").

## [2.68.23] - 2026-12-04 - Proxy-host settings Caddy rejected, WAF without the Core Rule Set, Caddy image security floors

### Security

- **Caddy image: `corazawaf/libinjection-go` raised from v0.3.3 to v0.3.7. This only matters if you turn on the Coraza WAF.** Coraza v3.8.1 pulls in v0.3.3, which has two GitHub advisories with no CVE id. They are in neither OSV nor GitHub's global advisory database, so scanners (Trivy included) report nothing:
  - GHSA-974q-67pr-5pc2 (high): the SQLi check takes quadratic CPU time on a quoted run of backslash escapes.
  - GHSA-3xx6-w25q-cx8h (medium): `IsXSS` misses a `javascript:` link broken up inside its first letters by TAB, CR or `&Tab;` (for example `ja<TAB>vascript:`).

  On a site with the Coraza WAF and rules that use `@detectSQLi`/`@detectXSS` (the OWASP CRS does), any client can reach both. We measured them with Caddy limited to one CPU:
  - An 80 KB form field took 8.7 s per request under a rule that only calls the SQLi check, and 1.3 ms with the fix.
  - Through the full CRS, a 40 KB field went from 2.4 s to 0.23 s.
  - The TAB, CR and `&Tab;` links got past an XSS-only rule before the fix and are blocked after it. Other CRS rules already blocked them before the fix.

  Sites without the WAF are not affected. One detection change to know about if you write your own rules: since v0.3.4, libinjection no longer flags SQL with a NUL byte inside a token, matching the original C library. The OWASP CRS strips NUL bytes first (`t:removeNulls`), so CRS is unchanged; a custom `@detectSQLi` rule should add `t:removeNulls` too. [[T-0973]]
- **Caddy image: `go-openapi/jsonpointer`, `jsonreference` and `validate` raised to v1.0.3 as a precaution.** The CrowdSec bouncer's API models pull these in. They carry GitHub-only advisories: GHSA-cqr7-r6x2-9cqf, GHSA-m8w9-vj7g-gxgg, GHSA-5x36-4ggc-m9g9 and GHSA-57xm-4xm7-hqm3. We found no path from a request to the affected code in this image: the bouncer only talks to your own CrowdSec LAPI, and the affected `validate.Spec`/`AgainstSchema` functions are not compiled in. Go's minimal version selection also raises `go-openapi/analysis` to v1.0.2, `loads` to v0.25.4, `spec` to v1.0.1 and `go.yaml.in/yaml/v3` to v3.0.6. The image links the same modules otherwise, `caddy list-modules --versions` is unchanged, and the build checks all four new minimums against the built binary. [[T-0973]]
- **Caddy image: rebuilt on current Alpine packages, clearing 7 HIGH findings Trivy reports on the previous image:** busybox (`busybox`, `busybox-binsh`, `ssl_client`) 1.37.0-r31 → r32 for CVE-2026-140044, and OpenSSL (`libssl3`, `libcrypto3`) 3.5.9-r1 → 3.5.10-r0 for CVE-2026-107494 and CVE-2026-124709. None was reachable through Caddy, which is a static Go binary and doesn't use OpenSSL; they sit in the image's shell tools and curl. The Docker health check uses curl over plain HTTP to loopback. [[T-0973]]

### Fixed

- **Caddyfile export: a host with SSL on and Force SSL off is served on plain HTTP too, as it is live.** The export wrote a plain address, so Caddy redirected `:80` to HTTPS where CaddyUI serves the host without a redirect. It now writes `http://` and `https://` addresses, or, for a host with certificate files (Caddy refuses a `tls` line in a site that also listens on HTTP), the HTTPS site plus a plain `http://` copy of it. Addresses with a port are unchanged; client-certificate hosts, and hosts whose Advanced config has a `tls` directive (which Caddy refuses in a site on HTTP), stay HTTPS-only with a note. [[T-0947]]
- **Caddyfile import: re-importing such an export keeps Force SSL off.** The `:80` copy of an HTTPS site is read as the host's Force SSL off instead of a second host, and a plain-HTTP-only site imports with SSL off; previously both came back with Force SSL on. [[T-0947]]
- **Caddyfile export: keep-alive settings match the live route.** Keep-alive conns now export as `keepalive_idle_conns_per_host` with the idle timeout (`keepalive`, default 90s) instead of the pool-wide `keepalive_idle_conns`; Keep-alive disabled, upstream max idle conns, probe interval and max conns per host are exported too. Probe count and max lifetime have no Caddy option and are listed in the host's notes. [[T-0947]]
- **A proxy host with Max connections per upstream, Keepalive Probes or Keepalive Max Lifetime set no longer breaks every sync on its server.** CaddyUI wrote these as `keep_alive.max_conns_per_host`, `keep_alive.probes` and `keep_alive.maximum_connection_lifetime`, which Caddy does not know. Caddy refused the whole config with `unknown field`, so no change on that server could be applied. Max connections per upstream is now written as `transport.max_conns_per_host`, where Caddy reads it. Caddy has no setting for the probe count or the connection lifetime, so those two values are no longer sent to Caddy. They stay saved, and the form says they have no effect. Verified with `caddy validate` on Caddy v2.11.9. [[T-0975]]
- **36 more proxy-host settings no longer break every sync on their server.** A new test sets each proxy-host field in turn, builds the route and runs `caddy validate` (Caddy v2.11.9). It found that 36 settings wrote JSON Caddy rejects. Any one of them made Caddy refuse the whole config, so no change on that server could be applied. No host on our own instances used any of them. [[T-0980]]
  - **Now written the way Caddy reads them:** Buffer Full Response and Max Buffer Size (`response_buffers`; with Max Buffer Size 0 the cap is 16 MiB, never unlimited), TLS Handshake Timeout (`tls.handshake_timeout`, only when the upstream already uses TLS), inline upstream CA (`tls.root_ca_pool`), Trusted Proxies (a plain list of IPs and CIDRs, with `private_ranges` expanded), Blocked User-Agents, the User-Agent, Referer and Content-Type block regexes (`header_regexp` with a `pattern`), the query-string block regex (a `vars_regexp` matcher on the query string), Custom Error Page and Error Redirect URL (`handle_response` routes), HTTP/2 Push paths (`target`), Add Query Params (`query.add` as key/val pairs), Compression Level for zstd (a named preset), and the `random_choice` LB policy (Caddy calls it `random_choose`; the Caddyfile export now writes that name too).
  - **No Caddy equivalent, so CaddyUI no longer sends them.** The values stay saved and the form marks each one "has no effect": request body read timeout, max connection duration, decompress responses, DNS resolve timeout, TLS early data, upstream TLS min/max version, cipher suites, ALPN and pins, retry on / retry status codes, sticky-cookie path, HttpOnly, Secure and SameSite, and the health-check TLS server name and skip-verify options.
  - **Brotli and gRPC-Web are no longer sent either.** They only worked on a custom Caddy build with the caddy-brotli or caddy-grpc-web plugin; the CaddyUI Caddy image has neither, so there they broke the config. If you run such a build, add them through the host's Advanced config.
  - **Behaviour change, sticky-cookie Max Age:** this was the one setting Caddy accepted before, but it read the number as nanoseconds, so sticky cookies ended with the browser session. They now last the configured time (sent as a duration, e.g. `3600s`).
  - **Buffer Full Response and Response Buffer Size break WebSockets and streaming responses** (Caddy can't pass an upgrade through a buffered body); the form now says so.
- **Regexp and Trusted Proxies fields are checked on save.** A Deny Path, Compression Exclude, Block User-Agent, Block Referer, Block Query String, health-check Expected body, URL Rewrite (Regex) or Header Replace regexp that doesn't compile, or a Trusted Proxies entry that isn't an IP, a CIDR or `private_ranges`, is refused with the field's name. Before, it saved and then made Caddy refuse the whole server config, which on a shared server any one account could do. Values saved earlier are left out of the route instead. [[T-0981]]
- **WAF: a middleware profile with the OWASP Core Rule Set turned off now loads.** CaddyUI always includes Coraza's recommended base config, but only made its embedded rule files available when the CRS was on, so since v2.61.0 Caddy refused the whole server config for such a profile. Your own rules now work without the CRS, together with Coraza's recommended base settings (for example request bodies over 12.5 MB get 413, malformed JSON/XML/multipart bodies get 400), as CRS profiles already had. [[T-0981]]
- **URL Rewrite rules of type Regex work.** Since v2.9.202 CaddyUI wrote them as an object in `rewrite.uri`, which is a string in Caddy, so any Regex rule made Caddy refuse the whole server config. They are now written as `path_regexp` (find/replace on the path, capture groups like `$1` supported). [[T-0981]]

## [2.68.22] - 2026-11-27 - Checking a config no longer changes the live Caddy config

### Fixed

- **"Validate" no longer applies config to Caddy.** The old `Client.Validate` POSTed `/load`, so every check pushed config live. The CrowdSec module check now uses `/adapt` (and sync removes a leftover `caddyui_crowdsec_probe` server), the metrics check uses `ProbeLoad`, which builds its test config and its restore from one snapshot and always restores, and the sync paths call the renamed `Client.LoadConfig`. Probes and save previews hold the sync lock, so they can no longer roll back a concurrent save; previews apply CrowdSec wrapping like sync does and are skipped during a post-apply hold; a save that fails after its preview resyncs Caddy from the database. [[T-0965]]

## [2.68.21] - 2026-11-27 - Client-certificate hosts are never served over plain HTTP

### Security

- **Client-certificate (mTLS) proxy hosts are no longer served over plain HTTP.** With Force SSL off, a host with client certificate auth (v2.64.0) was also proxied on CaddyUI's `:80` server, where there is no TLS handshake and so no certificate check: any client could reach the upstream over `http://` without a certificate. Such a host is now always treated as Force SSL — `:80` answers `308` to `https://` and the certificate is required there. Verified on Caddy v2.11.9. The proxy host form notes this beside Force SSL. **Behaviour change:** a client-auth host that was only used over plain HTTP (for example behind an external TLS terminator) now gets a 308 to HTTPS. [[T-0967]]

## [2.68.20] - 2026-11-27 - Non-admin accounts: refused health-check options hidden, cross-server deploy errors reduced

### Security

- **Non-admin accounts no longer see the health-check POST method, request body or follow-redirects fields on the proxy-host form.** Saving them was already refused for non-admins since v2.68.18; the form now matches. Admins see all three. [[T-0946]]
- **The "Saved, but not deployed to every server" notice is reduced for non-admins.** Each per-server reason now goes through the same tenant-safe message filter as other errors, so addresses, quoted configuration values and Caddy's raw error detail are no longer shown to non-admin accounts. Admins still see the full text. [[T-0946]]

### Changed

- CI: the binary govulncheck scan installs the scanner under stable Go rather than the `go.mod` toolchain; Dependabot waits 7 days before proposing Go module updates.

## [2.68.19] - 2026-11-27 - The Caddy image gets a HEALTHCHECK; why it runs as root, documented

### Added

- **The Caddy image has a `HEALTHCHECK` (Trivy `DS-0026`).** It probes the admin API at `CADDY_ADMIN`, or `localhost:2019` when unset (wildcards on `127.0.0.1`; `tcp/` `tcp4/` `tcp6/`, IPv6 literals and `unix/…|mode` handled), via `/metrics` — the one admin route Caddy logs at debug, where a `/config/…` probe would write an INFO line every 30 s — with proxy variables ignored. Verified on a local build across every address form above, and against the admin shapes all six fleet hosts actually use (config-set `0.0.0.0:2019`/`:2019`, env-set, no admin block under host networking); unhealthy, as intended, with `admin off` and with Caddy frozen. It cannot follow a config-set admin address on a specific IP, another port or a unix socket, nor pass origin enforcement; Docker only records health, so set `healthcheck: { disable: true }` for such a container. The image gate's configuration check (gate 3) now compares `Healthcheck` too, chunked so a change past the 400-character cut still shows. [[T-0908]]
- **`DS-0002` (runs as root) is acknowledged, not fixed — see SECURITY.md → "Why the Caddy image runs as root".** Measured: a non-root Caddy on volumes written by the published image exits with `open /config/caddy/autosave.json: permission denied`, and host-mounted `0600` keys become unreadable, so a non-root default would break upgrades. The binary already carries `cap_net_bind_service=ep`, and running as non-root after a one-time `chown` is documented and verified with unprivileged ports disabled. [[T-0908]]

### Fixed

- **Restoring a snapshot keeps a recovery copy of the live configuration** ([#178](https://github.com/X4Applegate/caddyui/pull/178), thanks @sergey-92G). Caddy's `/load` ignores `validate_only`, so the pre-restore "validate" already applied the target and the "auto: before restoring snapshot" copy saved the wrong config. The live config is now captured and saved first, then loaded once. A restore is refused if the live config can't be fetched or the recovery snapshot can't be saved.
- **Middleware profiles: WAF directives can now be placed before the Core Rule Set** ([#190](https://github.com/X4Applegate/caddyui/pull/190), thanks @kernaxis). Conditional exclusions (`ctl:ruleRemoveById`, `ctl:ruleRemoveTargetById`) and rule-set settings (`setvar:tx.…`) written in "Custom directives" were rendered after the rules and had no effect on rules of their own phase. A new optional field, "Directives before the Core Rule Set", is rendered between `crs-setup` and the rules. "Custom directives" is unchanged and remains the place for `SecRuleRemoveById` / `SecRuleUpdateTargetById`. Existing profiles generate exactly the same configuration as before.

### Changed

- **Security settings and sign-in translated** into Spanish ([#180](https://github.com/X4Applegate/caddyui/pull/180), @gnacho), French ([#185](https://github.com/X4Applegate/caddyui/pull/185), @Thibault-MTZ), Simplified Chinese ([#188](https://github.com/X4Applegate/caddyui/pull/188), @chongfenglaosiji) and Russian ([#191](https://github.com/X4Applegate/caddyui/pull/191), @tkkost). `docs/TRANSLATING.md` now lists Spanish, French and Russian.
- **Caddy image build: the security-floor check now covers all 8 pinned floors** (incl. `otel/sdk/log` v1.47.0 and `x/crypto/chacha20` v0.59.0, previously two hand-rolled greps) and can fail the build with `FLOOR_STRICT=1`. The linked module set is identical to v2.68.18 (`caddy build-info` diff empty). [[T-0905]] [[T-0917]]
- Dependencies: `aws-sdk-go-v2/service/route53` v1.73.0, `modernc.org/sqlite` v1.63.0 ([#195](https://github.com/X4Applegate/caddyui/pull/195)).

## [2.68.18] - 2026-11-27 - Non-admin accounts held to stricter rules (host claims, health checks, paste import, snippets); Caddyfile export fixes

### Added

- **The one part of the `caddy-l4` v0.1.3 delta with no test on either side: multi-route precedence.** [[T-0631]]'s harness drives a single SSH route plus pass-through, so it cannot say anything about which of several competing routes wins a given first packet. v0.1.3 replaced the single `lastNeedsMoreIdx` watermark in `layer4/routes.go` with `anyRouteNeedsMore(before)`, which scans the per-route status map instead; upstream's own comment names what the watermark got wrong — *"a conclusively unmatched route can bury an earlier one that is still waiting for data"*. `scripts/layer4-concurrency/precedence.sh` measures it. Full write-up: `scripts/layer4-concurrency/PRECEDENCE.md`.
  - **It is a differential, not a pass/fail gate, and that is deliberate.** The other two v0.1.3 fixes have a right answer — a leaked TLS ClientHello and a deadlocked reload are defects on any reading — so `run.sh --prove` can demand the buggy image **fail**. A precedence change has no such anchor: until the intended behaviour is established, "the catch-all won" is not self-evidently worse than "the pending route won", and asserting one would bake a guess into a gate. So the harness **records** the landing route per image and prints the differences as a table. It still fails on what is broken under any version — a route answering for a protocol it does not match — and keeps exit 2 (could not run) distinct from exit 1.
  - **The landing route is observed, not inferred.** Four competing routes (`ssh`, `postgres`, `rdp`, `tls`-SNI) on one shared HTTPS port, generated by CaddyUI's own `buildLayer4ListenerWrappers` via `TestEmitLayer4PrecedenceConfig`, each proxying to its **own** labelled sink that announces which route it is. Inference from success/failure cannot distinguish "route 2 matched" from "route 0 matched and its upstream was down" — two different answers with the same observation, which is why the first design was discarded.
  - **Measured: on `v2.68.9` (v0.1.2) a split RDP connection request reached *no route at all*; on `v2.68.12` (v0.1.3) it reaches `rdp`.** Both versions confirmed from the binary with `go version -m`, not from the tag; 3 runs per probe, every landing stable. With a hand-added catch-all the same four probes landed on the **catch-all** under v0.1.2 — a connection reaching a backend chosen by a matcher that never got to finish, which is the case with a security flavour. One row moves the other way: bytes that match nothing and a client that sends no more went from catch-all (v0.1.2) to dropped (v0.1.3), so a deployment that *wants* a catch-all to absorb unrecognised traffic absorbs less of it.
  - **The divergence boundary is the `ssh` matcher's 4-byte threshold, not the obvious one.** Scanning every head length 1..19 against both images: identical for 1–4, divergent for 5–18, identical again at 19. At ≤4 bytes `ssh` (route 0) cannot decide either, so the watermark still points at a genuinely pending route and v0.1.2 loops for more bytes on its own; at ≥5 `ssh` **decides**, advances the watermark past the still-pending `rdp` route, and matching stops. **The route that buries the pending one is the earliest route, not a later one.** This harness's first hypothesis blamed the `postgres` threshold and was wrong — the `rdp-split-after-7` probe exists because it falsified it, and `rdp-split-after-4`/`-5` are kept as a one-byte straddle of the real boundary.
  - **v0.1.2 is not timing out.** The dropped connections close at ~301 ms, when the second write arrives — not at the 3 s `matching_timeout`. Matching reached a conclusion and left nothing to run, so a harness that only watched for timeouts would have missed this entirely.
  - **Each probe is sent in two writes, because one write measures nothing.** The whole sequence in a single `write` usually lands in one TCP segment, every matcher gets its bytes on the first prefetch, no route is ever pending, and both versions agree. The split is a real client pattern: an SSH client sends its identification string and waits, and an RDP connection request can straddle segments on a slow link.
  - **`buildLayer4ListenerWrappers` never emits a catch-all, and the emit test now asserts it** rather than leaving it as a comment. So the `routes.go:187` catch-all guard is **unreachable** from a CaddyUI config and only the `routes.go:238` keep-looping decision applies to the product; if a future `MatchKind` ever emits a bare route, that assertion fails and the analysis has to be redone. The catch-all variant (`--catch-all`) appends one by hand, clearly marked, so the half CaddyUI cannot reach is measured rather than assumed harmless.
  - **Route precedence is creation order and the operator cannot change it.** `ListLayer4Proxies` sorts by `(protocol, listen_port, id)`, so two shared proxies whose matchers can both plausibly claim a packet resolve by whichever was added first. That is a CaddyUI fact independent of anything caddy-l4 does, and the UI offers no way to reorder them.
  - **Each probe runs 3× and an unstable landing is reported as `UNSTABLE:a/b/c`, not sampled once** — if precedence for some bytes were timing-dependent, recording one sample would turn a flake into a documented fact. The sink also refuses to start unless all five ports bind, since a sink that failed to bind would make every connection to that route read as a routing decision.
  - Still uncovered, and named rather than left implicit: `tls`-SNI as the *pending* route (all four diverging probes leave `rdp` pending), two routes pending simultaneously, and UDP `packet_conn_wrappers` (CaddyUI generates TCP listener wrappers only — `validateLayer4Shared` rejects UDP for shared mode).
- **A concurrency test for the Layer4 listener wrapper, because the [[T-0620]] release could only verify its two headline fixes by reading the source diff.** `caddy-l4` v0.1.3 fixes a race (#483: the listener-wrapper prefetch buffer went back to a shared `sync.Pool` even on the hijacked path, so a second connection could draw a buffer still holding the first client's TLS ClientHello) and a deadlock (#482/#492: `l4remoteiplist.StopMonitoring` did a blocking send on an unbuffered channel). That release's e2e suite could not have caught **either**: it drove a *dedicated* layer4 server while the hijack exists only in the `listener_wrappers` pass-through, it ran sequential single connections so the pool was never contended, and its config never loaded `l4remoteiplist`. That was acceptable while no host ran layer4 at all; `scripts/layer4-concurrency/` exists so the first host that does is not the test.
  - **The config is generated by CaddyUI's own `buildLayer4ListenerWrappers`**, emitted from `TestEmitLayer4ConcurrencyConfig`, not hand-written. A hand-written layer4 server reaches a different code path and is exactly why the release suite could not reproduce #483. The emit test also asserts `mergeListenerWrappers` orders layer4 **before** tls, which is what keeps the matchers reading raw rather than decrypted bytes.
  - **~500 TLS clients with unique SNIs, released from one barrier, interleaved with ~500 SSH-banner connections on a single shared port.** The SSH connections are the ones that *match* a route and take the non-hijacked path — they are what keeps the shared pool churning while hijacked connections still hold buffers. Three independent contamination detectors, so none can agree with a swap by coincidence: the certificate SAN (on-demand issuance mints a cert per SNI), the echoed SNI and session id, and TLS protocol failures.
  - **`--prove` is the only run worth trusting: it requires the fixed image to pass *and* `v2.68.9` / `caddy-l4` v0.1.2 to fail.** Measured — fixed: 500/500 TLS, 500/500 SSH, zero contamination, goroutines flat across 50 reloads. Buggy: 11–26 contaminated connections per run and a deadlocked reload, with the blocking `StopMonitoring` → `Cleanup` → `unsyncedStop` stack reproduced in the failure output.
  - **The #482/#492 symptom is worse than the issue titles suggest, and a goroutine-count check alone cannot see it.** It is not a slow leak of one goroutine per reload: the blocked send happens on the config-teardown path while the admin lock is held, so the *first* config change deadlocks the whole reload — `POST /load` never returns, the admin endpoint stops answering, and the process will not shut down (`stopping admin server: 10s timeout`). Once that happens `/debug/pprof` is unreachable and there is no later count to compare, so the reload is timed and a hang is reported as the deadlock it is rather than as an inconclusive run.
  - **Three false passes were found and fixed while building it, all of which read as green.** (a) Scoring TLS protocol errors as generic failures and failing only on a 95%-success threshold let the buggy image pass **1 run in 3** (489/500 ok, 6 real contamination events, exit 0); `did not echo the legacy session ID`, `bad record MAC` and `error decoding message` are now counted as contamination directly, while a plain `EOF` deliberately is not, so the check cannot fire on ordinary overload. (b) Reloading an *identical* config made Caddy short-circuit the load, so nothing was torn down, `Cleanup` never ran, and the buggy image sat flat at 21 goroutines for 50 reloads reporting PASS; every reload now varies an inert field. (c) Taking the goroutine baseline straight after the concurrency phase, or from the initial-config state, produced a **−506** and then a **−5** "leak" on the *fixed* image — both readings now come from a settled count taken after one warm-up reload, and an unsettled server returns an error rather than a guess.
  - **Exit 2 means the harness could not run and is not a pass**, kept distinct from exit 1 so a harness that fails to start is never indistinguishable from one that ran and found nothing.
  - **It runs on demand, on two documented triggers, and is deliberately not in CI** ([[T-0714]]). The triggers are: before the first shared-port Layer4 proxy goes live on any host, and before any `caddy-l4` pin bump in `Dockerfile.caddy`. The second reminder lives on a comment immediately above the pin itself rather than in a contributing guide, because that is the line a bumper has to edit — and a bump that regresses either fix would otherwise pass every check in this repo, since both were verified by reading the source diff and the release e2e suite cannot reach the listener-wrapper path. It is **not** wired into `release-docker.yml` and **not** run weekly: it guards a configuration change plus one specific pin, so a schedule would re-prove an unchanged pin every week and become the alert fatigue already documented for the pin watcher. Conditioning the release gate on the `caddy-l4` pin moving stays the right answer the first time such a bump is proposed. The reminder is intentionally *not* a `# pin-watch:` directive: this pin is not a floor (v0.1.3 is upstream latest), and `check-pinned-modules.sh` treats any directive kind other than `floor` as a hard error, so a made-up kind would break the image gate. Verified inert against that parser — 19 pins read before and after, byte-identical to the baseline count.
  - Multi-route precedence is **not** covered by *this* harness: it uses one SSH route plus pass-through. Covered separately by `precedence.sh` — see the entry above.

### Changed

- **`caddy-dns/route53` stays pinned at `v1.6.2` as a recorded decision rather than an open question, and the watcher now says so.** [[T-0637]] asked whether to take `v1.6.3` (tagged 2026-11-12, `eab223a1fb26`). The answer is no, and the reason is reachability: **route53 is configured on zero hosts.** Re-derived rather than inherited from the card — the running config was read from `127.0.0.1:2019/config/` inside the `caddy` container on **all six** hosts, returning six distinct config sizes (19139 / 20621 / 15482 / 14809 / 13595 / 13845 bytes) with **0 `route53` references on every one**; DNS-01 is Cloudflare-only fleet-wide. The pin now carries a `# pin-watch: floor pin=v1.6.2 against=v1.6.3 ref=T-0637` directive, so the row moves from a permanent `behind` to **Intentional floors** with its reasoning attached.
  - **Staying costs nothing measurable and moving is not a one-line bump.** OSV is clean on **both** sides, queried with a parseable version — `caddy-dns/route53` `v1.6.2` and `v1.6.3`, `libdns/route53` `v1.6.3`, `aws-sdk-go-v2` `v1.48.0` all return `{}` — so there is no security driver in either direction. Of the 8 commits in `v1.6.2..v1.6.3`, **7 are dependabot/CI housekeeping**; the single functional one drags `aws-sdk-go-v2` **1.39.1 → 1.48.0**, `service/route53` **1.58.3 → 1.70.10**, `smithy-go` **1.23.0 → 1.28.9**, **adds** `service/signin` and **drops** `internal/ini`. Underneath, `libdns/route53` v1.6.3 changes `DeleteRecords` wildcard semantics ("honor empty type and value wildcards", `provider.go` +86/−20 plus 304 lines of new tests) in a provider that holds TLS-certificate API credentials.
  - **Which is why it must not ride along in an unrelated release, and the floor is the alternative to doing that.** The card's original advice was to fold it into whatever release was already happening; [[T-0625]] declined, correctly — a release whose verified claim is *"module set membership did not change"* cannot also add `service/signin` and drop `internal/ini`, and a credentialed DNS provider changing inside a release reviewed for a CrowdSec bouncer is a change no reviewer was looking at. Batching is for review economy and stops being economy when the batch hides a change from its reviewers. So the qualifier is: fold it into a release whose **review scope covers a credentialed DNS provider**, not merely any release in flight. Until such a release exists, the floor records the decision instead of leaving the row to be skimmed past every week.
  - **The acknowledgement expires by itself.** `against=v1.6.3` means the moment upstream tags past v1.6.3 the floor re-arms, the row returns to `behind`, and the decision has to be re-taken against the new facts; an advisory on `v1.6.2` outranks the floor at any time. Re-pinning route53 without updating `pin=` is a hard error naming both versions, so the decision cannot be silently inherited by a different version.
  - **A probe that reports a clean result for a host it could not read is worse than no probe.** The first fleet sweep reported `route53_refs=0` for `joevps` from a **0-byte failed read** — an unreadable host and a clean host were indistinguishable in its output, the empty-input-reads-as-a-pass shape the image gate is already built to refuse. The probe now fails closed before counting. Root cause on that host was not the service: `caddy` was running normally, but **its admin API is IPv4-only**, so `http://localhost:2019` resolved to `[::1]` and was refused. `127.0.0.1` is the portable address for this fleet; `localhost` is not.
  - **`scripts/test-pinned-module-floors.sh` no longer hardcodes how many floors exist** (58 assertions, up from 57). Case 20 asserted `live Dockerfile declares exactly 1 floor` against a literal `"1"`, so adding a second, entirely valid floor failed the suite while the parser worked perfectly — a frozen expectation making the test report a defect in the thing it certifies, fixable only by retyping the number after every legitimate decision. The expected count is now derived from the Dockerfile at run time, with a guard that at least one floor exists so a pattern matching nothing cannot assert `0 == 0` and pass while measuring nothing. Proven by negative control rather than by a green run: corrupting the directive's `pin=` makes it fail with both the hard error naming both versions **and** `expected: 2, actual: 1` — the mismatch the literal `"1"` could never have detected.

- **The pinned-plugin watcher could not record that a pin is deliberately behind upstream, so a decision that had already been taken and closed produced an `attention` verdict on every weekly run forever.** `scripts/check-pinned-modules.sh` had no mechanism for "behind on purpose" at all, so its `behind` counter carried two different meanings: *nobody has looked at this*, and *we looked and chose this*. [[T-0636]] settled that `crowdsec/pkg/apiclient` **stays** at `v1.7.8` — a floor states a **minimum**, `v1.7.8` is the exact version fixing all four crowdsec advisories, OSV is clean at both `v1.7.8` and `v1.8.2`, and since `go get pkg@ver` is exact, a floor above what a plugin needs is the one way these pins can actively bite (it would break the build for a future bouncer requiring 1.7.x) — and the watcher had no way to say so. The row could never clear, because the decision is to not move it.
  - **The cost is alert fatigue on the one job whose output is meant to be read.** The watcher is report-only (`caddy-image-refresh.yml` accepts `0|1|2|3`), so this broke nothing mechanically; a permanent verdict with a permanent row simply trains a reader to skim past it, which is exactly how the `GIT`-range CVEs found in [[T-0634]] would be missed. A signal that is always on carries no information.
  - **A pin that is behind on purpose now carries a `# pin-watch: floor` directive immediately above it in `Dockerfile.caddy`**, read by the script, and is reported under its own **Intentional floors** heading with its reason reproduced in full rather than counted as behind. So the verdict can reach `ok` while the report still shows the pin, its gap, and why that gap is deliberate. `behind` went 4 → 3 on the live run, and the un-reviewed case stays loud: at the time that was `caddy-dns/route53@v1.6.2` ([[T-0637]], since decided and floored below), and it is now `go-jose/v4@v4.1.7` against upstream `v4.1.9`.
  - **It is an acknowledgement, not an exclusion, and there is deliberately no way to express "ignore this module".** The distinction that matters is between *we looked and chose this* and *we have not looked*, and only the first is allowed to be quiet. `reason=` is therefore **required**: an acknowledgement without a stated reason is indistinguishable from an exclusion, so a directive missing it is a hard `error` rather than a quiet floor.
  - **The acknowledgement re-arms by itself.** `against=` records the upstream version the decision was taken against; once upstream moves **past** it the reasoning rests on facts that no longer hold, so the floor **expires**, the row returns to `behind`, and the report and the workflow both say so explicitly. An acknowledgement that silently outlives its reasoning is worse than the noise it replaces — the [[T-0646]] failure mode in a different place. The comparison is `sort -V`, so `v1.10.0` correctly expires a floor declared against `v1.8.2`, and `against=` equal to upstream is **not** expiry.
  - **Advisory precedence is unchanged and proven, not assumed.** `advisories` is counted before the floor is consulted and an `ADVISORY` row is excluded from the floor logic entirely, so an acknowledged pin that turns out to be vulnerable still reports as an advisory with exit 2. Verified against live OSV data using the real [[T-0634]] case: a valid floor directive over `go-chi/chi/v5@v5.4.0` still yields `verdict=advisory`, `rc=2`, `floors_acknowledged: 0`, and the pin still counted in `behind`. A floor also silences nothing else — `unresolved`, `unknown`, `moved` and `partial` rows pass through untouched, since a floor is a claim about staleness and about nothing else.
  - **`pin=` is required, because positional pairing alone let a re-pin inherit an old decision's silence.** The first working version paired a directive with the next `--with` line and read that line's version, so it matched whatever was written there: bump a floored module and the new version silently inherited the closed decision — a floor outliving its reasoning in the most direct way possible, and the exact failure the `against=` re-arm exists to prevent, reachable by a one-line edit. The directive must now state the pinned version it was written for, and a mismatch is a hard error naming both versions. So re-pinning a floored module means re-taking the decision.
  - **A directive that cannot be read is an error, never "no floor declared",** since that failure is otherwise invisible — the row simply returns to `behind` and reads as ordinary drift. An unknown directive kind, a non-version `against=`, a missing `pin=`/`against=`/`reason=`, two directives in a row, and a directive with no `--with` after it all force `error` and name the offending line.
  - **A directive is a comment whose text *starts* with `pin-watch:`, not any comment mentioning it.** The Dockerfile's header documents this mechanism in prose and quotes `` `# pin-watch: floor` `` while doing so; an anchor-free match read that sentence as a second declaration and reported "two directives in a row" on a correct file while the real directive went unread. Reproduced against the live `Dockerfile.caddy` before fixing — the same prose-harvesting trap the `--with` parser already documents, and a weekly false alarm is how a report gets ignored. Requiring the position also means a non-comment line mentioning the string declares nothing, so a `--with` line cannot acknowledge itself.
  - **The reason is printed in full.** It first went through the 120-character scalar sanitiser and came out cut off mid-sentence (`OSV is clean at v1.`), which reads as a complete thought that says something false. Reasons now get their own sanitiser: same control-character stripping (which is what defends the TSV rows and the `GITHUB_OUTPUT` heredoc), a 400-character cap, and `|` escaped rather than stripped so it cannot forge a Markdown column while a human's stated reason is not silently edited.
  - **`floors_acknowledged` and `floors_expired` are emitted to `$GITHUB_OUTPUT` and as JSON**, and an expired floor gets its own `::warning::` — it is already inside the `behind` count, so the verdict alone cannot distinguish "a pin drifted" from "a decision we recorded no longer holds", and only the second needs the decision re-taken rather than a version bump. On the precondition-failure path both are emitted as `unknown` rather than `0`, matching the existing counters, since `0` there would read as "no floor expired" for a run that established nothing.
  - **Docker accepts a comment inside a `RUN` continuation and strips it entirely**, verified by build rather than assumed: the executed command is byte-identical, and `docker build --check` on the real `Dockerfile.caddy` reports no warnings. The directive cannot affect what gets built.
  - **Covered by `scripts/test-pinned-module-floors.sh`, 57 assertions across 21 cases**, including the two the task specified as sanity checks (crowdsec acknowledged and quiet, route53 still behind) and every error path above. Most use `--offline-fixture`, which is the only way to control what upstream's newest version is and therefore the only way to test re-arming at all; advisory precedence is a live test against real OSV data. Several cases exist specifically because a first attempt passed a weaker check.

### Fixed

- **A proxy host with SSL off no longer stops the Caddyfile export from loading in Caddy v2.11.** A host with SSL off and no certificate exported `tls off`, which Caddy v2.11 refuses, so the whole export failed to load; a non-admin's such host with an Advanced config came out as a `respond 503` stand-in. It is now written with both an `http://` and an `https://` address, which is what the live config does: the host is served on :443 and, Force SSL being off, on :80 without a redirect. A host that also requires a client certificate keeps its plain (HTTPS) address, since Caddy refuses TLS settings in a site that also listens on plain HTTP, and the export notes that it leaves out the :80 serving. ([[T-0927]])
- **An https upstream's TLS settings survive an Advanced `reverse_proxy { transport http { … } }` block in the export.** The export wrote two transport blocks and Caddy keeps only the last, so the generated `tls_server_name` and timeouts were lost. It now writes one block, the generated options first and the Advanced ones after them, so the Advanced value wins where both set one, as it does live; with more than one Advanced transport block, the last is used, as Caddy uses it. Another transport module, or a block laid out so it cannot be taken apart, is written as given, with a comment naming the generated options it replaces. The export also writes `tls_insecure_skip_verify` for an https upstream when *SSL verify upstream* is off, as the live route has always done. ([[T-0931]])
- **Redirect and proxy host domains are exported the way the live route matches them.** A domain stored as `Old.Example.Test.` was written verbatim and Caddy refused the whole export ("subject does not qualify for certificate"); it is now written lower-cased without the trailing dot, and repeats are dropped. An administrator's port or scheme in a domain is kept as before. A row whose domains leave no host name is omitted with a comment. ([[T-0932]])

### Security

- **A non-admin account may only answer for host names no other account uses.** Every route of a non-admin's Advanced route must match on plain host names (no placeholders; a wildcard only as a leading `*.` over at least two labels, so not `*.com`). No host of a non-admin's Advanced route, proxy host or redirection may be one that a row of an account it cannot manage — or any administrator's row — uses on the same server, and a wildcard may not cover such a name or be covered by such a wildcard. A route without a host matcher needs a listen port of its own. Checked on every save path (forms, REST API, JSON upload, Caddyfile paste import, reclassify, the AI assistant, fleet copies, and enabling a row; an update is checked on the row's own server) and on every sync: a stored row that breaks the rules is not deployed and is left unchanged, with a log line and an activity-log entry (`host_claim_held`). At sync, an administrator's row always keeps a name; a non-admin's proxy host or redirection keeps it against a non-admin's Advanced route; between two non-admins' Advanced routes the older keeps it; a name a non-admin's row already holds under an administrator's wildcard stays editable and served. Domain conflicts now ignore a trailing dot and a port. **Upgrade note:** a non-admin's existing proxy host or redirection on a name an administrator's Advanced route uses, or a non-admin's Advanced route on another account's name (or under another non-admin's wildcard), stops being deployed until it is changed.
- **A non-admin's Advanced route may listen only on a plain port** (`:8080`, or ranges of at most 16 ports per route, optionally `tcp/`; at most 64 ports per account and server), from 1024 to 65535, and not on the standard ports, a Caddy admin port, a Layer4 proxy's port or a listener port of a server's Layer4 Caddyfile; no host or IP part, socket or other network. Routes on a port of their own are now ordered exact names before wildcards, like the shared servers. An address with a host part could share a port with the server's own listeners. No Advanced route may listen on part of another Advanced route's port set (Caddy refuses that for the whole server). **Upgrade note:** a non-admin's existing Advanced route with any other listen address stops being deployed until it is changed.
- **The Caddyfile paste importer holds a non-admin's paste to the Advanced route rules**: the text rules before Caddy sees it, the same allowlist for what it adapts to, and each row's save-time checks. TLS automation policies from a non-admin's paste are no longer written to the live configuration.
- **Administrator snippets are available to non-admin accounts only when shared.** New: `CADDYFILE_TENANT_SNIPPETS` lists the snippets from `CADDYFILE_PATH` that non-admin accounts may `import` (names separated by commas or spaces; `*` for all, `none` for none). **Upgrade note:** when it is not set, the first start of this version shares exactly the snippets the server Caddyfile defines that non-admin accounts' stored routes and Advanced configs already import (and the snippets those import), so nothing that works stops working; every other snippet, and any snippet added later, is the administrator's until it is listed. The seeded list is logged at start-up. Set `CADDYFILE_TENANT_SNIPPETS=*` to keep the old behaviour.
- **Caddy's `metrics` handler is admin-only**, like `file_server`, `templates` and `acme_server`: it serves the metrics of the whole Caddy server.
- **A non-admin's active health checks are held to the upstream rules**: a health-check upstream or Host header is checked like an upstream, redirects are not followed, the check may only `GET` or `HEAD` without a body, and header names may not hold placeholders, and the check may run at most once a second (a port override is still allowed). A proxy host's Advanced config is now checked as the merged route the sync builds, and every non-admin route is checked as the JSON Caddy receives. Placeholders that read the server are refused in map keys (such as header names) as well as values, and the Host header may only be changed by setting it. **Upgrade note:** settings a non-admin may no longer save are left out of an existing host's health check at sync (with a log line), rather than taking the host offline; a health check whose upstream is refused is left out entirely.
- **Caddy's `waf` handler is admin-only in non-admin routes**, except exactly as an administrator's middleware profile builds it; its directives can read files on the Caddy server. **Upgrade note:** a non-admin's existing route with its own `waf` handler, or that changes the Host header with `add`/`replace` or uses a placeholder in a header name, stops being deployed until it is changed.
- **Errors shown to non-admin accounts carry no Caddy internals, values or addresses**: Caddy's answer when it validates a proposed change (all save forms), the failed-sync and post-apply hold banners, the "Sync Caddy" button and the paste importer's sync error are reduced for non-admins to their first line, cut before the first quoted or structured value and without addresses; an unreachable Caddy is reported without its address.
- **"Also deploy to" copies of a non-admin's proxy host, redirection or Advanced route now belong to that account on the target server**, so the rules for non-admin rows apply there too. A route still waiting for the 2.68.17 upgrade check is not copied. **Upgrade note:** copies made by earlier versions that still have no owner are given to the source row's owner once at start-up, and an Advanced-route copy whose routes no longer match its source is disabled (activity log `raw_fleet_copy_held`); saving the source again deploys a fresh copy.
- **Follow-ups to #184:** saving an Advanced route again clears the routes the upgrade check held for it, so restoring them cannot overwrite the newer save; a non-admin's `import` arguments may not hold `{env`, `{file` or `{$`, or open a `{` they do not close, and may not be empty for a snippet that names a matcher after its arguments; errors from Caddy's adapter shown for non-admin text no longer include Caddy's internals; and the wait of about an hour before a route pending on an unavailable snippet is held now survives a restart.

- **The Caddy image gate's own secret/misconfig scanners (above) were themselves bypassable from inside the checked-out tree, by the same release that is being gated.** Independent review (T-0849) of that change found that Trivy resolves `.trivyignore`, `trivy.yaml` and `trivy-secret.yaml` against the process's *current working directory* by default, and both call sites run the gate from inside the checked-out release tree — the tree the party being gated controls. Measured with the real binary, in the exact container shape `release-docker.yml` and `caddy-image-refresh.yml` use: a one-line `.trivyignore` naming a real finding took it from reported to absent on **both** scans, exit 0, verdict `unchanged` — and the `secret` Class result still appeared with an empty list, so the job summary's "no embedded secret" sentence would have printed over the exact suppressed credential this scanner exists to catch. Both `trivy image` calls now pin `--ignorefile`/`--config`/`--secret-config` to files created fresh inside `$OUT` — a directory this run creates itself and that is never part of the checked-out tree or the gated image — so a file at the repo root can no longer be chosen by either scan. Static regression cases assert all three call sites carry the pin; reverting it fails them. Proven at the SCRIPT level, not just the flag level: running the real gate from a hostile cwd whose `.trivyignore` names a CVE the rebuild actually fixed, the unpinned script reports `unchanged` with an EMPTY closed-findings list (the planted file erased the CVE from both scans), while the pinned script reports `improved` and names the CVE. In the other direction — a newly *introduced* finding — the same mechanism turns `blocked` into `unchanged`, which is the case that moves the tags.
  - **The checks-bundle prefetch was pinned for the same reason, and it is the worse half.** `trivy config` also reads `trivy.yaml` from cwd, that file can set `checks-bundle-repository`, and both scans are then pinned to whatever the prefetch fetched (`--skip-check-update`) — so an unpinned prefetch let the gated checkout choose the Rego checks the misconfig half of the gate runs.
  - **A failed Trivy run exited 1 ("blocked"), not 2 ("the gate could not run").** Both `trivy image` calls were unguarded under `set -e`, so a missing image or a bad flag propagated Trivy's own status — measured as **1**, which is this gate's blocked verdict. The release path then read "the gate reported findings, go read them" over a run that compared nothing, defeating the exit-1-vs-exit-2 separation `release-docker.yml` is built around. Safe to make fatal because `--exit-code` is not passed and defaults to 0: a scan that finds things still exits 0, so only a failure to scan can land there. Both calls now `die`.
  - **The zero-creation-time guard was matched by name and missed a spelling of the same instant.** `1970-01-01T00:00:00+00:00` is legal RFC3339, satisfied the form check, converted cleanly to 0, and fell past the by-name guard into the age comparison — dying with "the PUBLISHED image is NEWER", the exact mis-blame that guard exists to remove, for the exact class of input it was about. Now tested numerically (`epoch <= 0`), so every spelling is covered at once; a return to pattern matching passes the old cases and fails the new one. A genuinely pre-1970 timestamp is a different fault and is still refused at the conversion guard, which until now was documented but untested.
  - **`MODULE_DRIFT_POLICY` governs five controls, not four, and the refresh path now states it.** Gate 4's filesystem delta (`fs_blocks`) reads the same variable, which the T-0823 note omitted — on a note whose thesis is "say exactly how many controls one switch relaxes", that was the defect it describes. Separately, the gate's header claimed all call sites set the variable while only `release-docker.yml` did; the refresh path relied on the strict default. It now sets `block` explicitly (behaviour-identical, since that is the default) so the standard is read where it is applied.
  - **Two documentation claims that were not true of the code are gone.** `refresh-caddy-image-coverage-floor.sh`'s header claimed it "refuses to write a floor that looks like a collapse unless told to" — it does not refuse, it prints the removed names loudly and writes, which is the right behaviour (removing a plugin legitimately drops its dependency subtree) and is now what the header says. Check 3b's die message asserted that a `config` result proves the image config was scanned; only the absence direction is established, since Trivy also emits `Class=config` for a config file found inside the image filesystem. The check is unchanged; the claim is now the half it can support.

- **The Caddy image gate ran Trivy with `--scanners vuln`, so it saw CVEs and nothing else: a credential baked into a layer and a Dockerfile-level misconfiguration both passed it untouched.** Measured before the change: an image built as `FROM :stable` + a COPY'd credentials file + `USER root` gated `unchanged`, exit 0 — it would have moved `:stable` and `:latest` onto an image carrying a GitHub PAT and a Stripe secret key. Now `--scanners vuln,secret,misconfig` with `--image-config-scanners misconfig,secret`, which is what makes the image config a scan target at all; `--scanners misconfig` alone finds nothing in an image (it logs `Detected config files num=0`) and would have shipped a gate claiming coverage it did not have. Re-measured on the rebased script: the same image is now `blocked`, naming both credentials by rule and in-image path.
  - **`ids_from` carries three finding classes in one keyspace**, prefixed `vuln:` / `secret:` / `misconfig:` so they cannot collide. Secrets key on RuleID + the in-image path and *not* StartLine, which moves when anything above it changes; misconfigurations key on ID + Namespace and *not* AVDID, which is `null` on every Dockerfile finding this image produces — keying on it would collapse DS-0002, DS-0026 and DS-0031 to one blank id. `PASS` rows are excluded, or fixing a misconfiguration would read as adding one.
  - **The coverage floor is scoped to package-bearing result CLASSES** (`os-pkgs`, `lang-pkgs`). A `config` result has `Packages: null` and a `secret` result has no `.Type` at all, so without the scoping they reached the package-count floor, came back `unmeasurable` and died on EVERY run — i.e. turning the scanners on would have blocked every release. Selecting on Class rather than on "does `Packages` happen to be an array" is deliberate: a predicate that skipped results with no package list would skip exactly the gutted-target case check 4 exists to detect.
  - **New coverage check 3b requires the misconfig scanner to have run, asserted absolutely on both scans.** Its first spelling was baseline-relative, and an independent review measured that detecting NONE of the causes its own message named: both scans are issued from one hardcoded flag set, so every stated cause removes the class from both sides at once and a relative comparison finds nothing. Reproduced against the real `:stable` with `--image-config-scanners` dropped on both sides — classes `lang-pkgs os-pkgs`, rc=0, `scan coverage OK`. The `config` result is required outright instead, which is safe because it is not finding-dependent (present even under `--severity CRITICAL`); the same mutation now exits 2 naming the scanner. The residual relative check covers only an asymmetric class difference and no longer asserts a cause the gate has not established.
  - **The `secret` class is excluded from 3b, and the limit is stated rather than papered over.** Trivy emits a `secret` result only when it finds something, so there is no positive signal for "it ran and found nothing" — and asserting it relatively made a rebuild that *fixed* the last baked-in credential a hard stop reported as "a scanner was disabled". The job summary now claims the secret comparison only when a secret result actually appeared, and otherwise says that "no embedded secret" means "neither scan reported one", with the reason in the limits block.
  - **A green verdict from the new scanners does not mean the image is clean.** The published image fails `DS-0002` (runs as root) and `DS-0026` (no HEALTHCHECK); both sit on both sides of a difference gate and cancel out. That is a standing finding, not a clean bill, and fixing it is separate work.
  - `scripts/test-image-gate-coverage.sh` grew the cases this change was hand-verified without: 77-84 for the class scoping in both directions, 3b's absolute and relative halves, the secret-fix case that must pass, and a classless result; 85-89 for the `ids_from` keyspace. Negative controls on record: stubbing 3b fails its cases, removing the class filter fails four at rc=2 (reproducing the block-everything bug), and reverting `ids_from`'s three keying choices fails all five.

- **The Caddy image gate had no notion of the two images' *ages*, so comparing a rebuild against a *newer* baseline -- caller error, not a defect in either image -- came out as an ordinary gate 1 block, indistinguishable from a real regression.** Gate 1 is set arithmetic over two scans, so run backwards it reports every finding the published image has *fixed* since as newly **added** by the build under test. Measured on `dd8b020` with the gate otherwise unmodified, `v2.68.12` against `:stable` on arm64: `rc=1`, `verdict=blocked`, 15 added findings, three of them `go-jose`. That reads exactly like "the new coverage floors broke a legitimate release", and ruling it out cost one session a full control run against the gate's own unmodified code. `assert_baseline_not_newer` now reads `.Created` from both resolved per-arch refs immediately after they are obtained -- no extra pull, no extra scan -- and exits **2** naming the cause, with both timestamps echoed, when the published image is strictly newer.
  - **An unreadable timestamp is a hard stop, not a skip**, which is this script's standing rule that a skipped check and a passed check must not look the same. Absent, empty, unparseable, embedded in a longer string, or a *relative* expression all exit 2 rather than comparing clean -- `date -d` also resolves `now`, `yesterday` and `@0`, and `.Created` comes out of the image's own config, so only an anchored absolute RFC3339 instant is accepted. The **zero** creation time that a timestamp-rewriting reproducible build emits is refused under its own message, because comparing it would block every legitimate release while blaming the other image.
  - **Equal timestamps pass.** `:stable` against itself is a legitimate degenerate call and is this repo's free control for proving the gate discriminates, so the test is *strictly* newer. The comparison is by epoch and not by text, since the two real spellings differ -- a pulled image reports `...Z`, a locally built one reports a numeric offset -- and compared as text a local build at `16:07-08:00` sorts before a baseline at `21:10Z` it is actually three hours *after*. Both directions of that are regression-tested.
  - `scripts/test-caddy-image-gate-age.sh`, 38 assertions, string-level and needing no Docker, wired into `ci.yml`'s image-gate suite list. It extracts the function from the shipped script rather than copying it, and its own negative control asserts that every blocking case above passes with the check stubbed out, so a green run says the suite would have caught the absence rather than that today's code agrees with itself.

- **Every coverage floor in the Caddy image gate was *relative to the published image*, so a baseline that had itself lost visibility permanently lowered the bar — measured, that walked 237 Go modules down to 4 in six releases, printing `scan coverage OK` at every step.** `assert_scan_coverage` took its scale from whatever `:stable` reported: the count floor and the 50% name floor are both percentages *of the baseline*, and the baseline is the previous release's output. Checks 5b/5c anchor the *findings-bearing* packages to observed vulnerabilities ([[T-0638]], [[T-0810]]), which closed the channel where fabricated names became the next release's baseline names — but nothing anchored the **denominator**. `scripts/fixtures/caddy-image-coverage-floor.json` now pins the Go-module **name set** observed at the last tagged release, and new coverage check **5e** requires a rebuild to still intersect it by 50%. Pinned, the ratchet blocks at step 2.
  - **The ratchet was measured against the real `:stable` scan with checks 1–7 in place, not reasoned about.** Each step keeps every findings-bearing package at its baseline *version* — so 5b and 5c are satisfied **honestly, not evaded** — keeps the minimum number of others at their baseline `name@version` for 5 and 5d, drops the rest, passes, publishes, and becomes the next baseline: `237 → 119 → 60 → 30 → 15 → 8 → 6`, `rc=0` every time. The floor is multiplicative, so each step halves until the findings-bearing packages that must be retained become the floor; six releases, not the eight assumed when this was first deferred. Binary-searched, a healthy 237-package baseline accepts a smallest rebuild of 119 (49% may be unobserved) while the degraded one accepts **1** (83%) — and the *same* 6-package image is exit 2 against the healthy baseline and `scan coverage OK` against the degraded one. The standard itself moved, which is precisely what no relative check can detect.
  - **[[T-0638]] declined exactly this file, and that objection comes out the other way on inspection.** It was rejected because a fixture committed next to the Dockerfile "is editable by the same release it constrains". True — but the edit is a **reviewable diff in the release PR**, whereas the baseline's erosion is *invisible*: it happens inside a published image, with no diff anywhere. A change a human has to look at beats one nobody can see. What [[T-0638]] got right is kept: this is a floor **alongside** the relative checks, not a replacement for them.
  - **Scoped to `gobinary` only, and the gate *refuses* a fixture declaring any other type rather than merely documenting it.** `apk upgrade --no-cache` is unpinned by design and `FROM caddy:*-alpine` is a moving tag, so the alpine name set legitimately drops to ~65% on a minor bump (measured on 3.23→3.24 under [[T-0810]]). An absolute floor there would block the base-layer refresh it exists to protect, and would then be switched off for everything — the same scoping 5c needed, for the same reason. The OS layer keeps its relative floors.
  - **Keyed on NAMES, not versions and not counts.** Versions are 5c/5d's business and churn every release. A raw count floor — the `gobinary >= 100` form originally proposed — is the strictly *weaker* shape, because a padded list of fabricated names clears it: the exact gap [[T-0638]] closed for the relative checks, which must not return one level out.
  - **A duplicate `.Target` was a live pre-existing bypass of checks 5 and 7, and is now closed for all of them by new check 7a.** `.Target` is not an identity — for a `gobinary` result Trivy copies it from the path of a Go binary in a submitter-controlled image — and every per-binary floor *pools* results matching the string. So the decoy did not need another path: filed under `usr/bin/caddy` itself, it made the per-target intersection read 237/237 while the real result was gutted to its findings-bearing modules and both findings vanished, with gate 1 reporting `improved`. Reproduced end to end against the real `:stable` scan, and it passes with the fixture **disabled**, so it predates this work. 7a asserts one result per `gobinary` target on **both** sides, once, before the per-binary floors run. Reachability is narrow: real Trivy 0.76.1 deduplicates hardlinks, copies and layer shadowing to one result per distinct path, so producing this needs a crafted or compromised scanner rather than a hostile Dockerfile.
  - **Compared per *target*, not per type, so the decoy-binary bypass check 7 exists for is not reopened.** `gobinary` can appear more than once: gut `usr/bin/caddy` to 4 modules and ship a second Go binary carrying all 237 pinned names, and a type-level intersection reads 237/237 while the binary the image actually runs is unobserved. Regression-tested as a blocking case.
  - **A stale fixture cannot be exploited to hide anything, and cannot block a release that *adds* or *re-versions* modules — but cumulative renames will eventually require a refresh.** The first version of this claimed staleness was unconditionally permissive; an independent security review disproved that, and the honest version matters more. It is an intersection against an *old* set, so additions and version moves cannot be missed from it; **renames accumulate**, because each one permanently leaves the pinned set. Measured: chaining honest rebuilds that rename 30 more modules each and publishing every step the *relative* checks accept, 5e becomes the sole blocker at 120 cumulative renames (117/237) of a rebuild that reports all 237 of its own modules and still carries both baseline findings. That is far from ordinary churn — real Go-module **name** retention across all 21 captured pairs is 99–100%, 20 of 21 at exactly 100%, against the attack at 2% (6 of 237) — and it fails in the safe direction, loudly and with instructions. The gate now prints the fixture's `captured` date and the current **margin** on every pass line, so drift toward the floor is visible in green runs rather than only in the run that fails.
  - **An unreachable default fixture path is a fault, not an absence.** `COVERAGE_FLOOR_FILE` defaults to a repo-relative path resolved against **cwd**, which is deliberate — both CI callers `cp` the gate into `$RUNNER_TEMP`, so resolving against `dirname $0` would search a temp directory holding one file and switch 5e off permanently on the path it guards. The cost is that cwd becomes configuration: a local run from elsewhere took the "absent, skip" branch and exited 0 with a NOTE that reads exactly like a pass. An independent security review flagged it; its suggested fix (`dirname $0`) would have caused the CI failure above, so the default stays cwd-relative and the two cases are distinguished instead — the **default** path from a directory that is not a checkout now hard-stops as *unreachable*, while an **explicit** path (CI's shape) and an **explicitly empty** value (the opt-out) are honoured from any cwd, and an explicit path that genuinely does not exist still prints the NOTE and skips. CI was never affected; this closes the local-run footgun. 4 regression cases (72–75).
  - **Absent is a visible skip; present-but-unusable is a hard stop.** A check that disables itself when its own input is corrupted is the fail-open shape the whole gate exists to close, and it is the cheapest thing to attack — truncate one byte. An unparseable, wrong-schema, empty-`names` or out-of-range-`floor_percent` fixture therefore blocks, while a genuinely missing file prints a NOTE and lets the relative floors stand (correct for a local run or an old worktree). The skip is asserted on by the tests, because a silent skip reads exactly like a pass.
  - **Both publishing workflows assert the fixture is present and stage it outside the working tree.** `caddy-image-refresh.yml` checks out the *release tag* over the tree after staging the gate — which would delete the fixture exactly as it deletes the gate script, leaving 5e to skip on the path that moves `:stable` and `:latest`. The fixture is tooling, not a build input, so it is staged to `$RUNNER_TEMP` and `COVERAGE_FLOOR_FILE` points there on both paths.
  - **Refreshed with `scripts/refresh-caddy-image-coverage-floor.sh`, which prints what a refresh would remove.** A refresh that drops names *lowers* the floor, so it is reported loudly and belongs in the PR description; it is not refused, because removing a plugin legitimately drops its whole dependency subtree. The script refuses an image reporting more than one `gobinary` target rather than guessing which is the shipped binary. 28 new regression cases (48–75) in `scripts/test-image-gate-coverage.sh`, including the control that the degraded baseline accepts what the fixture blocks — so the suite would fail if 5e were deleted. 95 passing at the tip of this stack.
- **`klauspost/compress` shipped at `v1.20.1` with a HIGH zstd decoder panic, and Trivy reported nothing — because the advisory names a *subpackage* and Go binaries record the *module*.** `GO-2026-6865` / `CVE-2026-116591` / `GHSA-fpmh-frq8-7rj8` (HIGH, CWE-190): a crafted ~27 KB two-block zstd frame makes `DecodeAll` and the streaming decoder panic with an out-of-range slice index in `huff0.ReadTable` instead of returning a decode error. Vulnerable `<= v1.20.1`, patched `v1.20.2`. The published `applegater/caddyui-caddy:stable` shipped `v1.20.1`. `Dockerfile.caddy` now pins `--with github.com/klauspost/compress@v1.20.4`.
  - **This is a third, distinct way a finding can be invisible to Trivy, and the first two explanations do not apply.** Unlike the go-jose and crowdsec cases ([[T-0646]]), this advisory **has** a CVE id and **is** in OSV — `/v1/vulns/` answers for all three ids. The cause is a package-vs-module naming mismatch: OSV and GitHub name the affected package `github.com/klauspost/compress/zstd`, while a Go binary's build info and any `go.mod` record the module `github.com/klauspost/compress`. Trivy matches on the recorded name, finds no advisory under the module path, and reports nothing — while listing the package at `v1.20.1` in its own `Packages` output, so this is not a DB-lag miss either (advisory published 2026-10-27, Trivy DB 2026-11-12). **Measured, not inferred:** a probe `go.mod` requiring `github.com/klauspost/compress v1.20.1` yields **0** findings; one requiring `github.com/klauspost/compress/zstd v1.20.1` yields the **HIGH** with `FixedVersion: 1.20.2` — same Trivy, same DB, same version. `govulncheck` is unaffected because the Go advisory names the module correctly and matches on symbols.
  - **The image gate therefore reads `unchanged`, not `improved`, and that is correct rather than a failure.** Gate 1 is set arithmetic over Trivy findings; a finding Trivy never reported cannot be "closed" by fixing it. Trivy's counts are 4 before and 4 after, with the klauspost version visibly moving `v1.20.1 → v1.20.4` between the two scans. The fix is proven by `govulncheck -mode=binary` on the extracted binaries instead: **2 findings → 1**, `GO-2026-6865` closed, **0** introduced. This is the gate's documented "what this verdict is not evidence of" limit meeting a concrete case.
  - **Reachability: linked and statically reachable, but no live code path decodes hostile input — and the fix ships anyway.** Re-derived against the **artifact**, which mattered: the build runs `-tags nobadger,nomysql,nopgx`, so a first probe that omitted the real build tags and most plugins produced a confident but **wrong** `badger`/`smallstep-nosql` route — `dgraph-io/badger` is not linked into the binary at all (0 strings). A probe rebuilt with all 13 plugins, `modules/standard` and the real tags reproduces the binary's klauspost package set exactly. `go mod why` **without** `-vendor` is also misleading here: it reports a prometheus `promhttp` route that runs through `prometheus/client_golang/prometheus.test` and is test-only. The only non-test importers in the shipped closure are Caddy's own `modules/caddyhttp/encode/zstd` and `DeRuina/timberjack` (log rotation). The advisory is a **decoder** bug; Caddy's `encode/zstd` is **encoder-only** — it calls `zstd.NewWriter` and nothing else, and `zstd_precompressed.go` merely declares the `.zst` suffix so the file server can serve pre-compressed files untouched. Caddy compresses *responses*; it never decompresses a zstd *request* body. A sweep of the entire 1274-package shipped closure for non-test `zstd.NewReader` / `.DecodeAll(` finds hits only inside `klauspost/compress/zstd` itself, with a negative control confirming the same sweep *does* fire for `zstd.NewWriter`. `govulncheck` calls the symbols reachable because they are present and linked, which means **linked, not exploitable**. Bumped regardless: the fix is free, the module set is otherwise untouched, and a future config or plugin that decodes zstd would make it live.
  - **The pin is load-bearing, not slack.** MVS resolves to exactly `v1.20.1` on its own — `caddy 2.11.9`, `caddy-l4 v0.1.3`, `caddy-crowdsec-bouncer v0.15.0` and `prometheus/client_golang v1.25.0` each require `v1.20.1` and nothing in the graph requires higher — so without this line the build stays on the vulnerable version. Unlike the crowdsec floor, deleting it regresses the image, which the build now asserts: `go version -m` is written to a file and checked for `>= v1.20.4`, and a build with the pin removed and the assertion kept **fails** with the assertion's own message showing `v1.20.1`, verified rather than assumed. The pattern is deliberately narrow — it accepts only `v1.20.x` for `x >= 4`, with a trailing whitespace class so a pre-release pseudo-version like `v1.20.4-0.2026…`, which sorts *below* `v1.20.4`, cannot satisfy it — so a future bump to `v1.21.0` fails the build until the pattern is widened in the same commit. That fails closed by design. `v1.20.4` rather than the minimum `v1.20.2` because `v1.20.2`/`.3`/`.4` are all clean at both the module and `zstd` subpackage paths in OSV, the per-repository GitHub endpoint lists only two advisories ever (both fixed at or below `v1.20.2`), and `v1.20.4` is the current release.
  - **The weekly pin watcher was *not* blind to this, and the gap was elsewhere.** `scripts/check-pinned-modules.sh`'s image sweep ([[T-0669]]) queries GitHub's **per-repository** endpoint, which is keyed on the repository, so the subpackage spelling never arises. Replaying its exact matcher against the live payload matches `GHSA-fpmh-frq8-7rj8` via the non-module-path branch, and sourcing its real `range_excludes_version` / `patch_already_in_version` confirms the row is **kept** at `v1.20.1` and **excluded** at `v1.20.4`. The actual gap was that `klauspost/compress` had no `--with` pin, so it could only ever appear through the graph sweep — which is capped (40 unauthenticated, 400 with a token) and reports rather than gates. Pinning it moves the module into the per-pin section that is queried every run.
  - **Caddy's module set is byte-identical across the change** (`caddy list-modules --versions` diff empty), the binary module diff is the single `klauspost/compress` line, `caddy version` stays `v2.11.9`, and `getcap` still reports `cap_net_bind_service=ep`.
- **Nothing ever asked the one advisory index that carries a CVE-less record about CaddyUI's own `go.mod`, so five live advisories against a shipped dependency were invisible to every check this repo runs.** `scripts/check-pinned-modules.sh` took its input from `Dockerfile.caddy`'s `--with` pins, and (since [[T-0669]]) the Caddy base image and that image's module graph. All three describe the **Caddy** binary. `go.mod` builds a *different program* — the caddyui server, via `Dockerfile` → `go build` — and no check asked GitHub's **per-repository** endpoint about it.
  - **Measured on the module set as shipped, against all three indexes that did cover it.** `github.com/go-jose/go-jose/v4` sat at `v4.1.6` with five advisories live against it. Dependabot's global index returns **6** advisories for that module and **every one carries a CVE id**; none is among the five. OSV at `4.1.6` returns **zero**, and each of the five is a **404 by GHSA id** — absent, not merely unmatched. `govulncheck` against `vuln.go.dev` reports none of them. The per-repository endpoint returns all five. Dependabot's `gomod` ecosystem **is** configured here and **does** work — 19 Go advisories raised on this repo, all fixed, including one against an indirect dependency — so this is not a missing integration: a CVE-less advisory is absent from every CVE-keyed index, whichever provider it comes from. That is the same mechanism [[T-0646]] found for the plugin pins and [[T-0669]] for the base image, in a third place.
  - **`--gomod PATH|auto` adds that input to the existing sweep rather than building a second mechanism.** The repo-scoped query, the `owner/repo` validation, the free-text range filter, the `patched_versions` exclusion and the explicit-unknown failure mode are all the code [[T-0646]] and [[T-0669]] already proved; this is a new target list feeding them. The weekly `caddy-image-refresh.yml` passes it alongside `--binary`, where `GITHUB_TOKEN` is already exported — the module set adds ~20 unique `github.com` repositories, and the unauthenticated 60/hour budget would leave most of them unswept.
  - **It reads `go list -m all`, not the `require` block, because the exposure was transitive.** `go-jose/v4` is reached as an `// indirect` dependency through `go-oidc`, which is exactly the shape a `require`-only read is weakest on: 57 modules selected versus 25 declared. When the toolchain is unavailable it falls back to parsing `require` and **says so in the report**, since a narrower input reported as the wider one is a silent downgrade.
  - **Verified as a disproof, the pattern [[T-0646]] established.** At `4.1.6` the check reports **exactly five**; at `4.1.7`, **zero**. Pointed at OSV, at GitHub's global `ecosystem=go` index, or at `govulncheck` instead, the same module at the same version reports **zero** every time. The fixture carries **six** CVE-less advisories, not five — the sixth is bounded `< v4.1.5` and the count-inflation guard ([[T-0645]]/[[T-0660]]) correctly excludes it, since six-where-five-apply is as wrong as zero.
  - **The fixture is also [[T-0666]]'s trap in live data.** Each of the five carries a *second* `vulnerabilities` entry for `go-jose/go-jose/**v3**` with range `all` and **no patched version**. Ignore the major-version suffix and those rows match a `/v4` pin, never expire, and report all five as live against the `4.1.7` that fixes them. `go.mod` carries both module shapes, so the suite asserts it both ways: the v3 rows must not match a `/v4` query, and must still match a `/v3` one.
  - **A partial sweep is reported as partial, in all three places it could read as clean.** go.mod rows sort with the *named* targets rather than the graph bulk, so a budget cap can never drop the input added to close this gap; a module whose endpoint did not answer increments `gomod_unswept` and reaches the error verdict; and a run that never asked reaches `attention`, never `ok`. Two of those were found by running it, not by reasoning: on a real exhausted-rate-limit run the report printed "no advisory covers a version `go.mod` selects" while 18 of 29 modules had been asked about by **nobody** — the counters and the verdict were both correct, and the prose was the last place a false clean could live. The machine output then had the same hole independently: `gomod_state` means "the module *list* was read", so a disabled sweep emitted `gomod=ok` and told the workflow's `ok)` arm to stay silent. `ok` now requires at least one module actually swept; otherwise `not-swept`, distinct from `not-run` and from `error`, and the workflow names all three differently.
  - **Covered by `scripts/test-pinned-module-gomod-sweep.sh`, 23 assertions**, with the range predicates *extracted* from the shipped script rather than copied (a copied predicate passes forever after the original changes) and the expected counts derived from a captured fixture by an independent `jq` route rather than written as literals. No regressions: image sweep 54, cross-check 20, floors 57. No build inputs are touched, so no rebuild and no tag.
- **`govulncheck` now runs on every CI build as its own report-only job, for reachability — and is explicitly not the fix for the gap above.** It is the only check here that distinguishes an advisory against a *linked* module from one against a function this code actually *calls*, and on its first run it surfaced a **called** stdlib finding nothing else sees: `GO-2026-6859`, an HTTP/1 server crash via a `MaxBytesReader` header race, fixed in Go 1.27.4. Dependabot does not track the toolchain, and the image gate compares against the previous image rather than upstream. It reports **none** of the five CVE-less go-jose advisories, because `vuln.go.dev` is CVE-keyed like the others, and the job's summary says so rather than letting a green run read as an all-clear about CVE-less records.
  - **Report-only on purpose.** A called stdlib finding is fixed by a toolchain bump that is not always available the moment the advisory lands — `GO-2026-6859` would have failed this job until Go 1.27.4 shipped — and a gate that fails on something the repo cannot act on gets switched off, after which it reports nothing at all. Promote it to failing once the toolchain-bump path is routine.
  - **It builds `govulncheck` with the repo's own toolchain** (`setup-go` with `go-version-file: go.mod`, then `go install`), because a binary built with an older Go **cannot analyse a newer one**: locally a go1.26-built `govulncheck` refused a go1.27 module with a load error, which is a check that silently stopped checking.

- **The three crowdsec advisories OSV does not carry are present-but-not-linked, measured rather than reasoned about, and the pin stays at `v1.7.8`.** [[T-0634]]'s GitHub cross-check surfaced `GHSA-rh69-4vqj-9gj8`, `GHSA-g2x2-jgfg-pg7g` and `GHSA-g9hc-g4w6-4mfx` against `crowdsecurity/crowdsec/pkg/apiclient@v1.7.8`. None is in OSV at all — not by package, not by the pinned version's commit, and not by id (`/v1/vulns/<ghsa>` returns `code 5` for each, re-confirmed) — and none carries a CVE id, so the image gate's Trivy view is blind to them as well ([[T-0628]]): a green gate was never evidence here either way.
  - **None of the vulnerable code is linked into the binary, established three independent ways rather than inferred from the advisory summaries.** The full transitive package closure of the pin plus `caddy-crowdsec-bouncer/http` is **six** packages — `pkg/apiclient`, `pkg/apiclient/useragent`, `pkg/fflag`, `pkg/models`, `pkg/modelscapi`, `pkg/types`. `go mod why` answers *"main module does not need package"* for `pkg/acquisition`, both affected acquisition modules and `pkg/csplugin`. And `strings` on the `caddy` binary extracted from the published `applegater/caddyui-caddy:stable` finds **0** references to any of them, against 456 for `pkg/models` as a positive control; that binary's own build info reports `dep github.com/crowdsecurity/crowdsec v1.7.8`, so the measurement is of the shipped artefact rather than of a local resolution.
  - **The absence is structural, which is why it is not expected to drift quietly.** This image pins the LAPI **client**, because that is what the Caddy bouncer talks to. The two DoS issues are in **acquisition** datasources — how a CrowdSec *agent* ingests logs — and this image runs no agent. The splunk issue is in `cmd/notification-splunk`, which is `package main`: a standalone plugin binary Go cannot link into another program even in principle, so its missing fix cannot bind here regardless of version. The one change that would make any of this reachable is the bouncer starting to link acquisition or notification code, which is a `go list -deps` check rather than a judgement call.
  - **So the floor is not raised, and the reason is recorded next to the pin rather than left to be rediscovered.** `v1.8.0` would clear two of the three and `v1.8.2` would still not clear the splunk one, which has **no patched release at all** — so a bump buys no reachable fix while moving a floor that exists to hold a CVE boundary, and `go get pkg@ver` being exact means a floor above what a plugin needs is the one way these pins can actively bite. `Dockerfile.caddy` now carries the three GHSA ids, the per-advisory component, the closure measurement and the decision, so the next reader of the watcher's nine GitHub-only rows does not redo this work.
  - **A fourth row on this pin is a false alarm and is now documented as one.** `GHSA-273h-gvwr-c3qj` (`CVE-2026-44981`, LAPI unbounded gzip decompression) has range `>= 1.7.0` **patched in 1.7.8** — exactly this pin, so the image is already clear of it. It survives the range filter only because that filter drops a row on a demonstrable upper bound and this range leads with `>=`, which it treats as unplaceable and keeps. That is the intended conservative direction (an extra bound can only make a row more likely to be kept), so it is correct behaviour producing a row that needs a human "no", not a bug.
  - **Corrected a claim in the floor directive that this investigation disproved.** The `reason=` text recorded under [[T-0636]] said `v1.7.8` is "the exact version fixing all four crowdsec advisories". It fixes **one** of the four (`CVE-2026-44981`); the other three are the GitHub-only advisories above, which `v1.7.8` does not fix and which are instead unreachable. The old wording also said "OSV is clean at v1.7.8", true but misleading once it is known that OSV does not hold three of these records at all. The directive now states the CVE boundary it actually holds and points at the measurements.
- **The pinned-plugin watcher asked the one advisory question that structurally cannot see a whole class of CVE, so its "no advisory" column was unproven — and two CVEs against a shipped pin were sitting behind it.** `scripts/check-pinned-modules.sh` resolved advisories with a single OSV **package + version** query. OSV also ingests CVEs that never received a curated Go advisory, through the `cve-osv-conversion` pipeline, and those records carry **no `package` field at all**: the affected range is a `GIT` range keyed on the repository URL, with the semver equivalent buried in `database_specific.extracted_events`. With no package to match on, OSV's package-scoped index cannot return them, so they were invisible to the only question being asked and reachable only by ID.
  - **Measured on the `github.com/go-chi/chi/v5@v5.4.0` pin the image actually shipped.** The package+version query returned `{}`; the package-only query returned `{}`; querying by the pinned version's upstream commit returned **two** CVEs. `CVE-2026-118681` (alias `GHSA-rqrp-8cg2-5958`, authentication bypass via the `SupressNotFound` middleware, fixed in 5.5.0) lists `v5.4.0` explicitly among its affected versions. `CVE-2026-122132` (alias `GHSA-mqqf-5wvp-8fh8`, open redirect via the `RedirectSlashes` middleware, published 2026-11-04) covers `5.2.2` through `5.5.0` — so it is **not cleared by moving to 5.5.0**, which was the upgrade target the staleness half of the report implied. [[T-0626]] published a table stating "advisory on pin? none" for chi on the strength of the narrow query.
  - **The pinned version is now resolved to its upstream commit and queried by `{"commit": …}` as well**, which matches `GIT` ranges directly, and the two result sets are unioned per pin. The commit comes from the module proxy's `.info` endpoint (`Origin.Hash`), which answers for a plain tag, a pseudo-version and a bare commit SHA alike, so every pin gets both questions rather than only the two untagged ones. Both go in the **same** `/v1/querybatch` request — verified that it accepts `commit` and `package` queries mixed and returns results 1:1 in query order, so the existing count-reconciliation that refuses to map a mismatched response still holds.
  - **This does not re-introduce the advisory-history noise that querying *with* a version exists to suppress.** A commit query is matched against `GIT` ranges containing that specific commit, not against the module's history. Verified on `golang.org/x/net`, which has 18 historical advisories and returns 0 for its pinned commit. Across all 15 pins the commit query added findings for exactly one module.
  - **GitHub's advisory database is now cross-checked per module as an independent second opinion, and it found three advisories OSV does not carry at all.** GitHub keys advisories on the **repository** rather than the module path, so it sees records whose Go module path is missing or wrong. Against the `github.com/crowdsecurity/crowdsec@v1.7.8` pin it lists `GHSA-rh69-4vqj-9gj8` (medium, unbounded request-body read in the kubernetes-audit acquisition webhook, `<= 1.7.8`, patched 1.8.0), `GHSA-g2x2-jgfg-pg7g` (medium, HTTP acquisition datasource lacks a decompressed-body cap and trusts `Content-Length`, `>= 0, <= 1.7.8`, patched 1.8.0) and `GHSA-g9hc-g4w6-4mfx` (low, hardcoded `InsecureSkipVerify` disables TLS certificate validation in the notification-splunk plugin, `<= 1.8.1`, **no patched release**). All three are absent from OSV entirely — `/v1/vulns/<ghsa>` returns "Vulnerability not found" — so neither OSV query could ever have surfaced them. The blindness was therefore not one pipeline's quirk affecting one module, and two independent indexes is the fix rather than a better single query.
  - **The cross-check is deliberately advisory-only and never sets the urgent verdict by itself.** GitHub's `vulnerable_version_range` is human-written free text — real values on one repository include `<=5.4.0`, `<= 5.3.2`, `>= 5.2.1`, `>=5.2.2` and `v5.2.1`, with the package named variously as the full module path, a repository URL with a trailing space, `owner/repo` and a bare `repo` — so comparing it to a pin mechanically means writing a parser for prose, where a wrong parse either invents an advisory or excuses one. Hits OSV did not report are surfaced with GitHub's own range quoted verbatim for a human to judge, and reach `attention`; a GitHub failure never downgrades an OSV finding. De-duplication compares both the GHSA id **and** the CVE alias, since OSV returns CVE ids for the converted records and a GHSA-only comparison would re-report the chi finding as something GitHub had found independently.
  - **A conservative upper-bound filter keeps the second index from re-importing the history noise the first one was fixed to exclude.** The first working version reported 12 "GitHub-only" rows for this Dockerfile, most of them advisories fixed well before the pinned release. Ranges of the shape `<= X` or `< X` are now dropped when `X` sorts strictly below the pin; anything the filter cannot confidently place is **kept**, because failing to understand a range must never render as the absence of an advisory. `<= 1.7.8` against a `v1.7.8` pin is correctly retained.
  - **An unverifiable answer no longer renders identically to a clean one.** The advisory column printed `—` both for "asked and clean" and for "could not establish". There are now three distinct cells: `—` means both questions were asked and neither matched; `partial (no …)` means one was asked and clean while the other was impossible; `**not checked**` means neither could be asked or the batch failed. `partial` exists because the two questions see different classes of advisory, so either alone is a narrower question than the report claims to ask. A pin whose status could not be established now forces the `error` verdict and **cannot leave the run at `ok`**, and `partial` reaches `attention`.
  - **The count of unestablished pins is exposed as a step output and alerts.** `advisory_unknown`, `advisory_partial` and `github_only` are emitted to `$GITHUB_OUTPUT` and as annotations, and the weekly alert job now opens its single issue when `advisory_unknown` is non-zero as well as on an `advisory` verdict — the condition this whole change is about, and one nobody would learn anything about from a log line. It stays quiet in the common case, since it is 0 whenever both queries can be asked, which is every pin today; the alert is keyed on the **count**, not on the `error` verdict, so ordinary proxy hiccups still do not open an issue. On the precondition-failure path the two counters are emitted as `unknown` rather than `0`, since `0` there would read as "no pin had an unknown status" for a run that established nothing.
  - **The commit hash is validated as a 40-character hex SHA before it reaches a request body**, and an implausible value is recorded as an error and rendered `partial` rather than sent. It is untrusted HTTP-body text, and a non-SHA there is a value OSV would misread the way it misreads a non-version. Confirmed with a stub proxy returning `Origin.Hash` containing a newline, a heredoc delimiter line and `verdict=ok`: the existing scalar sanitiser strips the newline, the hex check then rejects it, no commit query is sent, and nothing is forged into the step outputs.
  - **GitHub's response shape is validated before it is believed.** A rate-limit or error reply is a JSON **object**, and reading it as an empty advisory list would report "no advisories" from a successful-looking response — the inversion this script exists to prevent. Only a JSON array is accepted as the advisory list; anything else marks the cross-check unavailable and says so in the report. The workflow passes the built-in `GITHUB_TOKEN` purely to lift the limit from 60/hour per runner IP to 5000/hour, against the public `/repos/{owner}/{repo}/security-advisories` endpoint, so no extra permission is granted. The **global** `/advisories/{ghsa}` endpoint is deliberately not used: unauthenticated it returns a body with every field null, which a script would read as "no advisory".
  - **Re-ran the widened check over all 15 current pins.** The chi row now reports both CVEs where it previously reported `—`; `advisory_unknown` and `advisory_partial` are both 0, so every pin was asked both questions; and the nine GitHub-only rows that survive the range filter are reported for a human read. Staleness is unchanged apart from upstream moving on its own.
  - A field-ordering trap bit twice while building this and is worth naming, because the script already documents it for `rows.tsv`: `IFS=$'\t' read` **collapses** a run of separators instead of preserving an empty field. `cve_id` is routinely null in GitHub's response, so tab-splitting shifted the severity and range columns left by one and the table printed a version range under "severity". The GitHub records are now split on an explicit marker from a NUL-delimited stream instead.
  - **The same trap then produced a false clean in the new field itself, found by review and fixed.** `rows.tsv` is read by position, and the file's own comment puts `note` last because of the collapse above. Inserting `osv_commit` before `note` created a **second** routinely-empty field, so `note` being last stopped protecting anything: for a commit pin whose upstream `HEAD` could not be read, `osv_commit` is empty while `note` is set, so the note text slid into `osv_commit`. `kind` stayed `commit` (a valid arm, so the malformed-row guard did not fire), `asked` reached 2, the lookup found nothing, and the cell rendered the em dash reserved for "both questions asked and clean" — for a pin whose GIT-range query was never asked. Ordering cannot be made safe once more than one field can be empty, so position-based reading is gone: `awk` emits the field count and then each field individually, all NUL-terminated, and both consumers `mapfile -d ''` that stream so an empty field keeps its slot. A row that is not nine fields wide is now a malformed row reaching the `error` verdict. Note `IFS=$'\t' read -r -a` does **not** fix this — array word splitting collapses separators identically, which was verified before settling on the per-field stream.
  - Three further review findings, all fixed: `.Origin.URL` was the one upstream scalar skipping `clean_scalar`, and on the rejection path it is echoed into `$errors`, so a newline injected attacker-chosen lines into the report — contained today only because the error renderer re-prefixes every line and `$errors` forces `error`, both incidental properties of the kind this file's header warns re-open the class; a derived `owner/repo` containing `..` is now rejected before reaching a URL (not reachable from a network response, and `curl` normalises it with no `-L` so the token cannot move off `api.github.com`, but a climbing path component should not get that far); and `PINWATCH_SKIP_GITHUB` now routes through the same unavailable path as a rate limit, because a skipped run could previously print the all-clear asserting that 0 modules were cross-checked and "adds nothing OSV did not already report".
- **A quoted `--with` argument silently removed a pinned plugin from the watch, and evaded the very check that exists to catch that.** Found by an independent security review of the work above; pre-existing rather than introduced by it, and the full inversion this script exists to prevent — a pin that still ships in the binary while the report says every pin is current. The shell strips quotes before xcaddy sees `argv`, so `--with="module@version"` is a valid, building pin; but the leading quote made the argument fail the package-path test, so it was dropped from `pins.tsv` **and** from `unpinned.txt` and left the watch entirely.
  - **The reconciliation could not help, by construction.** The check whose comment reads "an unparsed pin would be silently unwatched" counted well-formed arguments using the same strict package-path pattern as the parser, so an argument the parser could not read was equally invisible to the counter: both sides lost it together and the counts agreed. Reproduced end to end against the real `Dockerfile.caddy` by quoting the CrowdSec CVE floor — `pins.tsv` dropped to 14 rows with no `crowdsecurity` entry, the report said "14 pinned `--with` arguments", `errors.txt` stayed empty, and nothing forced a non-clean verdict. The PR diff a human reviews is quotes added around a string. Five spellings evaded both counters: `--with="x"`, `--with='x'`, `--with "x"`, `--with=` with two spaces, and `--with<TAB>x`.
  - **Fixed in two parts, both required.** `--with` **tokens** are now counted rather than well-formed arguments, so any argument this parser cannot read is a loud `error` instead of an unwatched plugin — that is the part restoring the security property. And all five spellings are now actually parsed (surrounding quotes stripped, tabs normalised, runs of separators collapsed) so the pins are watched rather than merely flagged, since a legitimate reformat that only failed loudly would still be a weekly false alarm. Verified: all five are parsed and watched, and the real Dockerfile still reconciles 15 tokens against 15 parsed pins.
- **The Caddy image gate passed an image Trivy could not analyse, calling it `improved` because nothing could be seen.** `scripts/caddy-image-gate.sh` decided gate 1 purely from set arithmetic on two findings lists, and set arithmetic reads an empty list as a perfect score: if the rebuild's scan produced no findings, there was nothing to add, the subset check passed, and the verdict came out `improved` or `unchanged`. Fewer findings was read as better rather than as blind. This was the one **fail-open** path in a script whose every other failure mode is fail-closed, and it guarded the step that moves `:stable` and `:latest` — the tags all six boxes pull.
  - **Reproduced as a real image, not a thought experiment.** A `FROM scratch` image carrying the published `caddy` binary unchanged scans with `.Metadata.OS` absent and no `alpine` result at all, so its entire 32-package OS layer goes unobserved while the Go findings still match. The pre-fix gate returned **exit 0, verdict `unchanged`** on exactly that image and would have moved both tags onto it. A release may edit `Dockerfile.caddy` freely, so this was reachable on the path [[T-0621]] had just gated.
  - **The gate now asserts the scan actually looked at the image before comparing anything**, as a precondition that exits 2 ("the gate could not run") rather than producing a verdict — because "I could not see" is not a result and must not be averaged with one. Four checks: an OS family was detected; it is not flagged end-of-life in the vulnerability database (past EOSL the distro stops publishing advisories, so findings vanish while packages stay vulnerable); every scan target the baseline had is still present, so a vanished `gobinary` is an error rather than an improvement; and each shared target's package count has not collapsed below half the baseline's, which catches a stripped binary that still parses as `gobinary` but yields 3 modules instead of 236. Measured against the baseline rather than a hardcoded list, since a hardcoded list would have to be edited by the same release the check exists to constrain.
  - **A loose package floor on purpose.** A legitimate release can remove packages — dropping a plugin removes its whole dependency subtree — so the floor is 50% of baseline. For scale, the Go module count moved 213 → 236 across v2.55.0 → `:stable`. A tight floor here would block real releases and get switched off, which is worse than a loose one that stays on.
  - **A package count that cannot be taken is now a hard stop rather than a skipped check**, on either side of the comparison. Trivy's `Packages` key being absent or not a list is not the same as a target legitimately having no packages, and reading the first as “nothing to compare” reproduced the original fail-open shape one level down: with an unreadable baseline count for a target, the rebuild could be gutted for that same target and pass, because the target was still *present* on both sides so the lost-target check could not help. Found independently by the code review and by one of the two security passes.
  - **The floor rounds up.** Rounded down, a baseline of 1 package gave a floor of 0, and `0 -lt 0` is false — so a target the published image could see one package in and the rebuild could see none in passed. Any non-empty baseline now sets a floor of at least 1.
  - **Scan-derived strings are escaped before they reach the log.** `.Metadata.OS.Family` and `.Results[].Type` come from the image under test, which on the release path is built from a Dockerfile the submitter controls — the actor the gate exists to constrain. They are interpolated into `::error::` lines whose summary is also appended to `$GITHUB_OUTPUT` inside a `summary<<GATE_SUMMARY_EOF` heredoc, so a newline let the image forge GitHub Actions workflow commands, and a line reading exactly `GATE_SUMMARY_EOF` closed the heredoc early and let the rest be parsed as further step outputs — including `verdict=improved`. All three new messages were confirmed reachable before the fix. Values are now flattened to one line, `::` and `%` are defanged, and the field is truncated.
  - **An unreadable baseline scan is a hard stop.** Checks 3 and 4 are relative — they ask what the baseline could see and require the rebuild to still see it — so an empty, truncated or unparseable baseline JSON demanded nothing and collapsed the whole assertion down to the OS check alone. A zero-byte or partial file is what a truncated download, a disk-full write or a Trivy crash actually produces, and `jq` reads it as null without failing. The baseline must now have a non-empty `Results` array.
  - **Globbing is disabled around the per-type loop.** A `Type` of `*` comes from the image's own scan metadata and would otherwise expand against the working directory. Not a known bypass — the existing exact-match guard already stopped such a value matching a real baseline type, and a gutted target was still caught with one present — but the expansion is removed rather than left for a later check to absorb.
  - Exit 2 was already treated as blocking by all three call sites, so no workflow change was needed.
  - **Known residual, tracked as [[T-0638]]:** every coverage check except the OS-detected one is measured against the baseline, and the baseline itself is not coverage-asserted. Exploiting that is substantially harder than the hole this closes — blinding `:stable` requires first passing this gate as a new image (blocked, since a lost scan target is an error), and walking the package floor down from 236 Go modules takes eight successive releases, each separately reviewed and human-approved, each showing a 50% visibility drop in the gate's own summary table.
- **A vulnerability's package name could forge the gate's own step outputs.** `PkgName` is attacker-chosen for a `gobinary` result — Trivy copies it from the Go build info of the binary in the image, and on the release path that image is built from a `Dockerfile.caddy` the submitter controls, the actor the gate exists to constrain. It was emitted verbatim into the per-finding rows of `summary.md`, which is appended to `$GITHUB_OUTPUT` inside a `summary<<GATE_SUMMARY_EOF` heredoc and `cat` into the refresh workflow's own `summary<<SUMMARY_EOF` heredoc. A newline in that field therefore let the scanned image write arbitrary lines into the step's outputs: a line reading exactly the delimiter closed the heredoc early and the remainder parsed as further outputs. GitHub takes the **last** value for a duplicated key, so a crafted module path could set `verdict=improved` on a run whose verdict was `blocked`. Confirmed reachable before the fix, and fixed in two layers: both `VulnerabilityID` and `PkgName` are now restricted to a plain-token character set at the single point they enter the script (so the ids files, the counts, the summary rows and both workflows' heredocs are all covered at once, and real IDs and module paths pass through unchanged), and each heredoc delimiter is now random per run with the body refused if it somehow contains it. The release path was already immune because it discards `$GITHUB_OUTPUT` and decides from the exit status; the refresh path consumed the forged value.
- **The Caddy image gate never read the image's configuration, so a release could change who it runs as or what it executes first and pass every check.** `scripts/caddy-image-gate.sh` gated the image's *contents* — its OS and Go packages (gate 1) and its linked Caddy modules (gate 2) — and nothing read the metadata that decides how those contents are **executed**. `docker image inspect` appeared three times in the script and extracted nothing but `{{.Architecture}}`. A release editing `Dockerfile.caddy` could therefore add `USER root`, repoint `ENTRYPOINT` at a wrapper that runs something before exec'ing caddy, add `ENV HTTP_PROXY=` or `SSL_CERT_FILE=`, or change `EXPOSE`/`VOLUME`/`WORKDIR`, and pass the scan-coverage precondition and both gates untouched: same packages, same modules, no CVE moved. That matters here because this image is what six public-facing edge proxies pull, and they hold DNS-provider API credentials for TLS issuance.
  - **Reproduced as five real images, one per change above**, each built `FROM` the published `:stable` so the package and module sets are byte-identical by construction. Every one gated `unchanged` / exit 0 before the fix, with the summary's own module-drift row reading `none`. After it, all five block, and they are caught by this gate **alone** — module drift is still `none` for every one of them, which is precisely the point: nothing else in the pipeline could see them.
  - **The gate now diffs `Config.User`, `Entrypoint`, `Cmd`, `Env`, `ExposedPorts`, `Volumes` and `WorkingDir`** between the rebuild and the published image, per arch, from an inspect the script already ran to verify each side's architecture — so there is no extra scan and no extra pull. `Labels` is deliberately excluded: every build stamps fresh `org.opencontainers.image.*` values, so including them would make the gate differ on every single build and mean nothing.
  - **Unset fields are normalised, or the weekly timer would block on every run.** The real published image reports `User: null` and `Volumes: null` rather than `""` and `{}`, and Docker is inconsistent about which of the two it emits across versions and build paths, so a raw comparison would report drift for a field that is unset on *both* sides. `null` now collapses to empty; `ExposedPorts` and `Volumes` are reduced to sorted keys, since object key order is not guaranteed stable; and `Env` is sorted and emitted one variable per line, so a single added variable appears as one added diff line instead of rewriting the whole field.
  - **An environment variable could forge the gate's step outputs, the same way a package name could.** `ENV` values are free-form and may contain a newline, and they flow into `summary.md` and from there into both this script's `summary<<GATE_SUMMARY_EOF` heredoc and the refresh workflow's own. Confirmed by crafting an image whose `Config.Env` holds a real newline byte followed by a delimiter line and `verdict=improved`: unsanitized that closes the heredoc early and forges the verdict of a blocked run — the same hole closed for `PkgName` above, reached through a different field. Values are now restricted inside `jq`, at the single point they enter the script, so the tab-separated structure cannot be broken by an embedded tab either; the forgery fails while the drift is still reported in full.
  - **Policy follows the module gate**, so the callers' existing `MODULE_DRIFT_POLICY` governs both: **block** on the refresh path, where an unchanged `Dockerfile.caddy` must reproduce an identical configuration and any difference is impossible-unless-something-is-wrong rather than merely unexpected; **report** on the release path, where a deliberate `EXPOSE` or `WORKDIR` edit is allowed to ship and the approving reviewer is the control. Unlike module drift it is labelled "review" rather than "expected" under `report`, because most releases change the module set and leave these fields alone.
  - The success line no longer claims "the module set is unchanged" whenever only gate 2 was quiet, which under `report` would have printed that reassurance over an unmentioned configuration change; the new per-arch config files join the stale-output removal below, so an aborted run cannot present an earlier run's config diff; and `config_drift` is emitted as a step output alongside `module_drift`. No workflow change was needed — no workflow reads `module_drift`, the summary is the carrier, and the artifact upload globs the scan directories wholesale.
- **A gate that aborted could be reported as the previous run's verdict.** The weekly refresh reads the verdict *file* rather than the exit status (`cat scan/verdict || echo error`), turning a missing file into `error` — which is what makes exit 2 blocking there. But the script only ever did `mkdir -p` on its output directory, so a stale `verdict` from an earlier run in the same directory survived a hard stop and was read as the current answer, including `improved`. The file is now removed up front, before anything that can abort, so an aborted gate always presents as an absent verdict rather than an old one.
  - **The same staleness applied to `summary.md`, and the removal ran too late.** `summary.md` is the other output a caller reads back from disk: the refresh workflow renders `cat scan/summary.md || echo "_gate did not run_"` into the report a human reads and into the 30-day artifact. A stale summary survived an abort and defeated that fallback precisely because the file *existed*, so the job failed with the previous run's reassuring "improved / no new findings" attached — the opposite of what the reader needs at the moment the gate could not run. Separately, the removal sat *after* the `trivy`/`jq`/`docker` dependency checks, which are themselves "the gate could not run" aborts, so the hole stayed open for the failures most likely to hit it. Every file the script writes is now cleared, before those checks.

---

## [2.68.17] - 2026-11-26 - The Caddyfile export carries a proxy host's Path matcher; non-admin Caddyfile text is held to stricter rules

### Changed

- **REST API: Advanced (raw) route writes keep `caddyfile_src`, `json_data` and the listen set in agreement.** When `caddyfile_src` is sent to `POST`/`PUT /api/v1/raw-routes`, it is authoritative: the stored `json_data` is what Caddy adapts it to, and the listen set is derived from it — text that only uses the standard ports now **clears** a custom listen set instead of keeping the old one. **A `PUT` that sends `json_data` without `caddyfile_src` now clears the stored `caddyfile_src`**, since that text no longer describes the route; API clients that update a route's JSON and want to keep a Caddyfile must send the Caddyfile instead. For non-admin accounts, Caddyfile text (in Advanced routes and in a proxy host's Advanced config) may only produce routes and handlers — site-level settings the live route never carried are refused at save time and left out of the Caddyfile export: `log`, `handle_errors`, global options, and **any** `tls` directive (every form of it configures certificates, issuers or connection settings, none of which the route carries). `bind` is refused in a proxy host's Advanced config; in an Advanced route it is accepted only when the address it produces is one the route itself listens on — that is, a custom port, which then becomes part of the route's listen set — and never for a unix socket. An Advanced route whose Caddyfile contains a global options block is left out of the Caddyfile export. For non-admin accounts, `import` may only start a line, however the word is quoted, and may only name a snippet the administrator defined in the server Caddyfile (`CADDYFILE_PATH`); any other name is refused before the text reaches Caddy, and when the administrator has defined no snippets every `import` is refused. The word `import` anywhere else, snippet definitions — `(name) { … }`, including a `(name)` that follows only empty or comma-only site addresses — and the placeholders Caddy substitutes when a snippet is imported (`{args[…]}`, `{args.N}`, `{block}`, `{blocks.NAME}`) are refused as well. These rules read the text token by token, the way Caddy does, so a comment, or a path, header value or other placeholder that merely contains `args`, `block` or `import` (such as `/args.html` or `{http.request.uri.query.args[0]}`), is not affected. Non-admin Caddyfile text may nest blocks at most 32 levels deep, and an Advanced route's Caddyfile is limited to 64 KiB, like a proxy host's Advanced config. The server-wide Caddyfile export now carries only the snippets its `import` lines use, and only for administrators; the single-host export and preview carry them too.
- **The administrator's Caddyfile export now starts with the server Caddyfile snippets that admin-owned hosts import** (#184), so the exported file loads on its own; up to v2.68.16 those `import` lines pointed at snippets the file did not contain. A non-admin account's export never includes them.

### Fixed

- **The Caddyfile preview and export now carry a proxy host's Path matcher** ([#184](https://github.com/X4Applegate/caddyui/issues/184)). The live route only ever proxied requests matching the path, but the Caddyfile view and the export proxied every path of the domain. They now write the same matcher (and the Strip prefix rewrite, in the live route's handler order), and the generated matcher names never clash with names an Advanced config defines.
- **The Caddyfile export fails closed instead of writing text it cannot vouch for** (#184). A host whose values cannot be written faithfully as Caddyfile syntax is exported as a site that answers `respond 503`, with a comment saying why; an Advanced route that cannot be is left out with an `# (omitted: …)` comment. Every proxy host and redirection host owned by a non-admin account is checked before it is written, with or without an Advanced config: its block and its settings are held to the rules the live configuration applies, so a host whose stored settings the live configuration would neutralise or leave out (for example a row saved by an older version) is exported as a site that answers `respond 503`. A proxy host whose domain is not a plain host name is left out; a redirection host is written with the host names its live route matches (lower-case, without a trailing dot or a scheme), and one whose domain carries a port is left out. For a non-admin's Advanced route, or proxy host with an Advanced config, the block the export writes — the generated directives together with the Advanced text — is also checked with Caddy and held to what that account's live route may carry; if the check objects, the text does not adapt, or Caddy cannot be reached, that host or route fails closed and the rest of the export is unaffected (once Caddy fails to answer, the remaining checks of that export fail closed at once rather than each waiting for it). An Advanced config whose matcher names — its own, or those of a snippet it imports — collide with the generated ones no longer makes the whole file fail to load.
- **For non-admin accounts, a proxy host's Advanced config is limited to 64 KiB** (#184), as is an Advanced route's Caddyfile. Saving or previewing a longer one is refused with `400` — on the proxy host form as a form error that keeps what was typed. Administrators are not limited; the Caddyfile preview of a large Advanced config also no longer takes time that grows with the square of its length.
- **Saving a proxy host now rejects a Path matcher with line breaks or other control characters, or an invalid regular expression** (#184), instead of storing a value the route and the Caddyfile view could not use.
- **Quoted, backtick and heredoc values are read the way Caddy reads them everywhere CaddyUI looks for structure** (#184): finding snippet definitions in the server Caddyfile and in pasted text, the check for `respond`/`redir`/`file_server` at the top of a proxy host's Advanced config, and the automatic repairs of an Advanced config, which never edit inside such a value and still repair the lines around it. The comment lines just above a block are kept with it when a pasted Caddyfile is split into Advanced routes, and a snippet whose `{` sits on the line after its `(name)` is recognised, as Caddy recognises it. A non-admin's text may now use `{args.x}` — for example in a JavaScript template literal — since Caddy substitutes only `{args.N}` with a numeric `N`. Heredocs are read in linear time.

### Security

- **A non-admin account could make Caddy read files beside it** (#184). Caddy treats `import <name>` as a file to read when `<name>` is not a defined snippet, relative to its working directory. A non-admin's Advanced config or Advanced route could make Caddy read such a file when it was saved, previewed, validated or synced, and the content came back in Caddy's error or was carried into the saved route. A non-admin's `import` must now name a snippet the administrator defined in the server Caddyfile, and the administrator's snippets are always put ahead of a non-admin's text; before Caddy sees the text, CaddyUI checks that every snippet it imports — directly or through other snippets — is defined in it. Any other `import` is refused before the text reaches Caddy, at save, preview, validate and sync time and in the Caddyfile export. Snippet definitions and `import`s are found on the same tokens Caddy's lexer produces, wherever Caddy would act on them.
- **Administrator snippets a non-admin may not use are kept away from their text** (#184). A snippet that reads the server's environment or files (`{env.…}`, `{file.…}`, `{$…}`), that imports anything other than another snippet, or that imports such a snippet, cannot be imported by a non-admin account, and is no longer put ahead of a non-admin's text at all. Before, one such snippet anywhere in the server Caddyfile made every non-admin's Advanced config fail to apply at sync. A non-admin who imports one is told only that the snippet is not available — the same words as for a name the administrator never defined; the server log says, for the administrator, which snippets are withheld and why.
- **An administrator snippet could let a non-admin's arguments decide what Caddy does with a line** (#184). Caddy fills in a snippet's `{args…}` placeholders before it reads the snippet's lines, so a placeholder where a line starts — alone, inside a longer word, or as a variadic `{args[…:…]}` that may expand to nothing — let the importing account's arguments choose the directive, including an `import` that read a file on the Caddy server, or end the account's site block early (Caddy's parser then crashed, and CaddyUI reported the lost connection as Caddy being unreachable). Such a snippet is no longer available to non-admin accounts. Also withheld: a snippet with a token made only of placeholders and braces (`{args[0]}{args[1]}`), one that puts the importer's block (`{block}` / `{blocks.…}`) on a line with any other text or inside a matcher definition, and one that passes a lone brace or a line break to an `import` of its own. A non-admin's `import` arguments may no longer hold the word `import` or a line break. **What still works:** placeholders after the first token of a line — `reverse_proxy {args[0]}`, `reverse_proxy {args[0]}:{args[1]}`, `header Authorization "Bearer {args[0]}"`, `@cors header Origin {args[0]}`, `header {args[:]}` — a matcher named after an argument at the start of a line (`@{args[0]} host {args[0]}.example.com`, `@{args[0]} path {args[1]}`: a word that starts with `@` is a matcher's name whatever the arguments are), and the importer's block alone on its own line. **What stops working for non-admin accounts:** snippets whose lines start with a placeholder (`(s) { {args[0]} {args[1]} }`), including a site address built from an argument (`{args[0]}.example.com { … }`), and the other shapes above; administrators' own text is not affected.
- **Deeply nested Caddyfile text, and text Caddy expands into much larger output, could exhaust Caddy's memory** (#184). Non-admin text is now limited to 32 levels of nesting, 64 KiB and 16 `import` lines, and each `import` counts toward the size and depth limits at an upper bound of what it expands to — the snippet, the snippets it imports in turn, and the arguments and block the `import` passes as often as the snippets use them. Every token counts as at least 4 bytes toward the size limit, and an Advanced route's Caddyfile counts once per listener port of its widest site block (a site on `http://` and `https://` counts twice), and a snippet that opens a site block on more than one address can no longer be imported outside a site block. The number of matcher references (`@name`) times the size of the matcher definitions is limited (to 1 MiB, and for an Advanced route once per listener port of its widest site block, like the size). In a non-admin's `import` block every `{` and `}` must now end its line (the block's content starts on the line after the `{`: `import s arg { header X 1 }` on one line is refused), and, for a snippet that uses `{blocks.KEY}`, the word after a key may not be a matcher definition (`@name`), a snippet or named-route name, or `import`; and an Advanced route can no longer import, outside its site block, a snippet that puts the importer's block at its own top level. Administrator snippets whose own `import` blocks are written those ways are not available to non-admin accounts. A non-admin cannot import an administrator snippet whose expansion cannot be counted (one that imports a file, or snippets that import each other), and an `import` argument may not be a lone brace. These limits are checked before Caddy sees the text, at save, preview, validate and sync and in the Caddyfile export. Behind them, CaddyUI reads at most 4 MiB of adapted configuration from Caddy for a non-admin's text on every path — save, preview, validate, sync, the upgrade check and the Caddyfile export's re-check — (a larger result is refused as the text's fault) and stores at most 2 MiB of routes for a non-admin's Advanced route. The heaviest text we could build within these limits peaked at about 118 MB in one adapt, for an Advanced route and for a proxy host's Advanced config alike (cgroup `memory.peak`, Caddy 2.11.9, worst of repeated runs; text that names matchers peaked at no more than 40 MB), and about 160 MB at the slightly looser bound kept for the text CaddyUI wraps around a non-admin's own. CaddyUI also no longer sends Caddy text nested more than 100 levels deep for any account, counted the way Caddy reads the text — including text with a byte-order mark mid-text or bytes that are not UTF-8, which Caddy accepts (this depth limit alone does not bound memory for very large text, and administrators' text is otherwise not limited).
- **Snippet imports could make Caddy expand a non-admin's text without bound** (#184). A non-admin's `import` written inside another `import`'s block, or inside a matcher definition, is now refused, and an administrator snippet is no longer available to non-admin accounts when it puts the importer's block in more than once (`{block}` and `{blocks.…}` counted together), passes the importer's block or arguments on inside an `import`'s block of its own, or has a `}` followed by more text on the same line. A non-admin's Advanced route can also no longer import, outside its site block, a snippet whose first token can expand to nothing (one that starts with an `import`, or with the importer's block), or that runs an `import` of its own there. A snippet that starts with the importer's block, or puts it on its own line after a directive, is available again inside a site block (an earlier change in this release withheld both). Administrators' own text is not affected.
- **Upgrading:**
  - **A proxy host whose Advanced config cannot be applied now answers `503`** instead of being proxied without it, for every owner: at sync, a config that Caddy refuses, or that breaks the rules above for a non-admin's host (an `import` of anything but an administrator's snippet the account may use, more than 16 imports, more than 32 levels of nesting or more than 64 KiB once imports are counted, a snippet definition or snippet placeholder), no longer leaves the host proxying without what the config added — authentication, for example. The host answers `503 Service Unavailable` on its own domains until the config applies again. When Caddy only could not be reached (no answer, a timeout, an error other than refusing the config), the host keeps serving what the same config last applied as, if CaddyUI applied it since it started, and answers `503` otherwise. The reason is logged with the host's id, and recorded in the activity log once each time it changes (kept in memory, so again after a restart). Such a non-admin host is also exported as a site that answers `respond 503`.
  - **Non-admin Advanced routes are checked again once, on upgrade.** Their stored routes were adapted by an earlier version, under rules that could let an `import` read a file into them — and up to v2.68.16 a stored route need not match its Caddyfile at all (the paste import could store routes another block of the paste produced). So every non-admin Advanced route stored by an earlier version is held back from the live configuration, and from fleet syncs to other servers, until it has been adapted again under the current rules. CaddyUI runs this shortly after it starts and then on every sync of the route's server, waiting longer between attempts while nothing changes. A route whose text adapts under the current rules to exactly the routes it stored is kept as it is. A route is disabled and its stored routes cleared — with the reason in the log and the activity log — when its stored routes differ from what its text adapts to now, when its text is refused for what it is or no longer adapts (or adapts to other listen addresses), and when it has no Caddyfile text to check (routes the paste import stored without their text, and JSON-only routes created through the API). Its text, if any, is kept, and saving the route again brings it back. The cleared routes are kept for administrators only — never shown to the route's owner, in the API's route data or in the export — and an administrator can read them with `GET /api/v1/raw-routes/{id}/held-json` and restore reviewed routes with `PUT /api/v1/raw-routes/{id}`. **Restoring held routes hands them to the route's owner:** the restored `json_data` is the route's again, and its owner can read it through the API — so review it before restoring, and send `"enabled": true` with it (`{"json_data": "…", "enabled": true}`), or the route stays disabled. A route refused only because of the server Caddyfile (a snippet it imports is missing, unreadable or not available to non-admins) stays undeployed and is tried again for about an hour (at least four attempts); if it is still refused then, it is held like the others, with a reason that begins `held: snippet unavailable`. A route whose server's Caddy cannot be reached stays undeployed and is tried again until Caddy answers. Routes created or saved again by this version are never taken by this check, even if its saved state has to be rebuilt. This happens once.
  - **In plain words: some routes go offline on upgrade.** A non-admin's Advanced route is taken offline when its stored routes no longer match what its Caddyfile adapts to now — for example when it was saved before an administrator edited a snippet it imports, or before a Caddy version changed what the text adapts to. A route written as plain HTTP on a port of its own (`http://host:8080 { … }`) goes offline too: Caddy adapts it with a server-level automatic-HTTPS setting a non-admin's route cannot carry, so such text is now refused for non-admin accounts. Not taken offline: a route that keeps a custom listen address typed in the form while its text uses only the standard ports, and a route stored as a one-route list where Caddy now answers a single route. **To bring a route back:** save it again (fixing the text if it is refused — an administrator can save text a non-admin may not), or an administrator reviews its held routes (`GET /api/v1/raw-routes/{id}/held-json`) and restores them as described above.
  - In a non-admin's Advanced config or Advanced route, a closing `}` must now end its line (a comment may follow it), so text that puts anything else after a `}` on the same line is refused (#184).
  - A non-admin's Advanced route whose Caddyfile breaks the rules is not deployed at all, since its stored routes were adapted from that text — nor does it open its own listen addresses (a custom port) — and is left out of the export. Neither it nor such a proxy host can be saved again until the text is fixed. A non-admin's redirection host can no longer be saved with a port, scheme or path in its domain.
- **Caddyfile export of a non-admin's host that imports an administrator's snippet:** such a host is served with the snippet, but the Caddyfile export now writes it as a site that answers `respond 503`, because the export keeps `import` lines only for admin-owned hosts (#184). This is new in this release: up to v2.68.16 the export wrote every host's Advanced config as typed.

## [2.68.16] - 2026-11-25 - Fleet table sorting, a log source ID for External servers, clearer SSO diagnostics

### Added

- **The Caddy Fleet environment inventory can be sorted by column** ([#154](https://github.com/X4Applegate/caddyui/issues/154)). Environment, Health, Admin endpoint, Policy and Last contact sort on click, toggling ascending/descending with an arrow and `aria-sort`; Actions does not sort. Nothing is reordered until a column is chosen, so the stored order stays the default. Health sorts by state (offline, unknown, online), Last contact by the underlying timestamp, and servers that have never been contacted stay last in both directions.
- **External servers can carry a user-defined Log source ID** ([#164](https://github.com/X4Applegate/caddyui/issues/164)). Forwarded logs may send `caddyui_source_id` instead of the numeric `caddyui_server_id`, so a provisioning tool such as Ansible can choose the identifier in advance. It applies to access logs, certificate events and runtime logs.
  - Existing `caddyui_server_id` configurations keep working unchanged. When both arrive and the source ID matches a server, the source ID wins.
  - IDs are up to 64 characters of `a-z 0-9 . _ -`, case-insensitive, never digits only, and unique (checked on save and by a unique index on SQLite and MariaDB).
  - Rows are attributed to the server's numeric ID when they arrive, so renaming a source ID later keeps history attached.
  - The ingest listener does not authenticate senders: a source ID, like the numeric ID, is a label rather than a credential. Keep the ingest port on a private network.

### Fixed

- **SSO sign-ins that are refused now say why in the server log** ([#158](https://github.com/X4Applegate/caddyui/issues/158)). A claim that fails to decode is named with the JSON type it arrived as (for example `email_verified` sent as the string `"true"`), the email rejection says whether `email`/`email_verified` were absent, null, empty or false, and the previously silent state, nonce, missing-`id_token` and SSO-not-configured paths each log a line. Tokens, state, nonce and claim values are never logged. **No sign-in decision changed.**
  - The provider `error` parameter is now logged escaped, so a crafted callback URL can no longer forge extra log lines.
  - The settings page and README now state that every SSO sign-in (existing and invited accounts included, not only auto-created ones) needs a non-empty `email` and `email_verified` set to boolean `true`, and that providers which do not send it, such as Microsoft Entra ID, are not supported yet. A configurable verification policy remains open on #158.
- **The i18n fallback test no longer fails when a translation is completed** ([#189](https://github.com/X4Applegate/caddyui/issues/189)). It asserted English fallback against the real `ru`/`zh-CN` catalogs, so finishing either one broke it (and blocked #188). It now checks fallback against a catalog that is incomplete by construction.

### Security

- **Caddy image: `aws-sdk-go-v2/service/route53` is floored at `v1.59.4`** ([#182](https://github.com/X4Applegate/caddyui/issues/182)), clearing GHSA-3jcv-796g-cpjg (low; region host-label validation), which affected the `v1.58.3` the image linked. The floor moves exactly one module; the build asserts it against the built binary.
- **The pinned-plugin watcher no longer reports `--replace` pins as "lowered" by mistake** ([#182](https://github.com/X4Applegate/caddyui/issues/182)). It read the requirement row of a replaced module instead of the replacement row.

## [2.68.15] - 2026-11-25 - Caddy image: otel/sdk/log and x/crypto floors take the image to 0 govulncheck and 0 Trivy findings

### Security

- **Two `--with` security floors clear the last two findings on the published Caddy image** ([[T-0840]]). Measured against `applegater/caddyui-caddy:stable` with the publish gate at `MODULE_DRIFT_POLICY=report` on both arches: `verdict=improved`, **2 findings → 0**, 0 newly introduced, and the absolute-floor check retains 237/237 modules.
  - **`go.opentelemetry.io/otel/sdk/log@v1.47.0` is a real fix.** The package is linked into the binary, and this floor closes `GO-2026-6974` / `CVE-2026-128085`.
  - **`golang.org/x/crypto/chacha20@v0.59.0` is preventive.** `GO-2026-5932` affects x/crypto's openpgp subtree. Each of the seven package paths the advisory lists (`openpgp`, `packet`, `armor`, `clearsign`, `errors`, `elgamal`, `s2k`) has **zero** symbols in the shipped binary. As positive controls from the same module, `ssh` has 226, `chacha20` 64, `bcrypt` 20, `argon2` 20 and `hkdf` 4. The floor costs nothing and clears the scanner's row.
  - **The module set did not change.** Both images contain the same 199 modules. All six version changes are upgrades, with no downgrades.
  - **Each floor is checked against the built binary during the build.** The version regex must not be followed by `-`, so a later prerelease or pseudo-version pin (for example `v1.47.0-rc.1`) cannot meet the floor while still shipping the vulnerable code. `scripts/test-image-gate-floor-greps.sh` (44 cases, wired into `ci.yml`) reads its patterns from the live `Dockerfile.caddy` and fails 8 cases against the old regex. As a negative control, two full builds that each drop one floor fail on that floor's own error message.

## [2.68.14] - 2026-11-25 - Caddy image: `go-jose/v3` is gone from the binary, clearing the image's last HIGH and 7 advisories with no v3 fix

### Security

- **`github.com/go-jose/go-jose/v3` is no longer linked into the Caddy image at all.** The published image shipped `v3.0.5`, which carried **eight** advisories with `first_patched_version: null` on every one — 1 HIGH (`GHSA-mgcc-cww5-fp2q` / `CVE-2026-116587`), 5 medium, 2 low. There was no v3 release to bump to, so the only fix available was removal, and this was the **last HIGH finding** on the image.
  - **It is a security upgrade, not merely a removal.** v4 is the hardened line on every axis that matters here: `MaxRSAModulusBits` is the actual `CVE-2026-116587` fix and does not exist in v3.0.5, and `MaxSignatures`, `MaxRecipients` and `ErrUnsupportedCriticalHeader` are likewise v4-only. Nonce handling (`ErrUnprotectedNonce`) is identical across the two lines, so nothing regressed in exchange.
  - **Two xcaddy `--replace` lines, and `--with` could not have done it.** `go-jose/v3` arrives via `go.step.sm/crypto/jose`, reached through `smallstep/certificates` under Caddy's `modules/caddypki` — the base PKI app, so it is linked by `tls internal` as well as by `acme_server`. Removing it means raising **both** `smallstep/certificates` and `go.step.sm/crypto` in the same build, and neither has an importable root package, so `--with` fails them with `build constraints exclude all Go files` (xcaddy adds a blank import per `--with`, which only works for a package). `--replace` writes the replace directive and no import, which is what a library override needs. Measured both ways rather than assumed.
  - **The pinned commit is Caddy's own choice, not ours.** `go.step.sm/crypto v0.92.0` is the release that migrates to go-jose v4 and drops v3, but it is an API break that `certificates v0.30.2` (what Caddy 2.11.9 pins) does not compile against. Upstream has done the work and not tagged it, so `certificates` is pinned to upstream merge commit `6d5a251fbe01` — an ancestor of `smallstep/certificates` master (`behind_by: 0`), GPG-verified, present in the public Go checksum transparency log with hashes matching the shipped binary, and the **exact** commit `caddyserver/caddy` master pins. Corrupting that hash makes the build fail `SECURITY ERROR / checksum mismatch`, so `--replace` stays inside the `go.sum` trust path.
  - **The `go: downgraded` guard cannot see a `--replace`, so the build now asserts the outcome on the artifact.** A v3-absence check plus a v4-liveness check read `go version -m` from a **file**: a piped `grep -q` exits 141 under `pipefail` and would be read as "no match", so the file-first form is required rather than stylistic. The liveness half stops an empty or unusable module list from passing the absence check vacuously. Negative-controlled three ways — v3-free gives 0, v3-linked gives 1, an empty list gives 1.
  - **Verified on the artifact, not on the Dockerfile.** `go version -m` on the built binary shows only `go-jose/v4 v4.1.9` and no v3 line. The publish gate (`caddy-image-gate.sh`, `MODULE_DRIFT_POLICY=block`, amd64) against the published `:stable` returns **`improved`**: 17 findings -> 2, **15 closed, 0 newly introduced**, with no module-set drift, no image-config drift and no TLS trust-env change. The closed set contains `CVE-2026-116585`, `CVE-2026-116586` and `CVE-2026-116587` against `go-jose/v3`. `govulncheck -mode=binary` goes 3 -> 2 against the same baseline, so one finding closed and none introduced. `caddy version` stays `v2.11.9` and `getcap` still reports `cap_net_bind_service=ep`.
  - **`klauspost/compress` stays at `v1.20.4`**, so the `GO-2026-6865` fix from v2.68.13 is retained rather than displaced by this change.
  - **Retirement is documented next to the pins.** Once a Caddy release ships without a v3 line — `curl -s https://proxy.golang.org/github.com/caddyserver/caddy/v2/@v/<ver>.mod | grep go-jose` printing nothing — both `--replace` lines become redundant and should be **deleted** rather than re-pinned. Until then they are what keeps v3 out. Both pins are watched by `scripts/check-pinned-modules.sh`, which reads `--replace` as well as `--with`.

## [2.68.12] - 2026-11-12 - Caddy base 2.11.7 → 2.11.9 clears five advisories, one of them a HIGH that escapes a `{host}` document root

### Security

- **The Caddy base image moves `2.11.7` → `2.11.9`, clearing all five advisories that affected 2.11.7 — including `GHSA-r766-rf9f-588h` (HIGH), where `Host`/`:authority` values containing dot segments can escape a `{host}`-based document root.** The four plugin pins from 2.68.11 are unchanged and were checked for disturbance rather than assumed: `go-chi/chi/v5@v5.5.0`, `go-jose/go-jose/v4@v4.1.7`, `caddy-crowdsec-bouncer/http@v0.15.0`, `caddy-l4@v0.1.3`. Verified against the published artifact rather than the tag — `caddy version` and `caddy build-info` run out of the pulled image report `v2.11.9` and `chi/v5 v5.5.0`.
  - **None of the five carried a CVE id, so none appeared in OSV or in any CVE-keyed scanner.** They were visible only through GitHub's *per-repository* advisory endpoint; the global advisory index did not list them either. A pins-only sweep is therefore not sufficient on its own — the base image's own module set needs the same per-repository check, which is why the pinned-module watcher now cross-checks that endpoint.
  - **The jump went to 2.11.9 rather than 2.11.8, which is where the five were fixed.** Going to the newer patch cleared the whole set rather than resting on a single `patched_versions` value; 0 advisories affect 2.11.9 against 5 affecting 2.11.7. The advisories were also read with both range fields together, since `first_patched_version` was `null` on rows that were in fact fixed — the usable signal lived in `patched_versions`, and an unfixable row returns an **empty string** there rather than `null`, so a null-check alone reports a false clean.
  - **`go-jose/v3 v3.0.5` is still linked and still has no fix at any version.** It arrives through `smallstep/certificates`, which is a Caddy dependency, so no pin in this repository can move it; the exit exists only on that project's `master`. Tracked separately — a Caddy base bump does not and cannot clear it.
  - **Publishing the image does not patch a running proxy.** A container can report `applegater/caddyui-caddy:stable` in its configuration while executing an older image, and because the tag *string* never changes, `docker compose pull` followed by `up -d` can exit 0 having replaced nothing. Recreating with `--force-recreate` and then reading the version back out of the running container (`docker exec <ctr> caddy version`) is the only check that distinguishes a patched proxy from a successful pull.

---

## [2.68.11] - 2026-11-12 - Caddy image: go-jose v4.1.7 clears a JWK DoS, the go-chi v5.5.0 floor clears an auth bypass, and the CrowdSec bouncer returns to a tag

### Security

- **`go-jose/v4` moves to v4.1.7, clearing six live advisories: CVE-2026-116587 (HIGH, DoS parsing JWKs with RSA keys) plus five further advisories that carry no CVE id and are fixed only in v4.1.7.** This release exists as a *merged* image because the two pending Caddy-image branches were **siblings, not a stack**, and neither was shippable alone: one carried the chi auth-bypass version and the old raw-commit bouncer pin, the other carried no go-jose fix. Shipping either in isolation would have published a release with a known fix missing, so the pin sets were combined into one commit and the combined artifact — not either half — is what was built and measured.
  - **Six advisories, not one — and v4.1.6 would NOT have been sufficient.** An earlier draft of this entry said the bump cleared a single advisory and called v4.1.7 mere currency. That was wrong, because it trusted one source. **Five advisories published 2026-10-30 carry no CVE id and are absent from OSV entirely**: `GHSA-v6h2-qj3f-2h6v` (medium, DoS verifying certificates), `GHSA-c67m-wr4h-2ccg` (medium, DoS in JWS/JWE JSON serialization), `GHSA-p9j4-2j95-j4rv` (medium, unprotected JWE headers overriding empty or null protected headers), `GHSA-r39w-98wm-9pp6` (low, panic during RSA JWK thumbprint processing) and `GHSA-27pc-rm86-68pq` (low, panic on a JWT claim matching an embedded unexported field). Each lists **`<= v4.1.6` as vulnerable and `v4.1.7` as patched**, so v4.1.7 is the **security ceiling**, not a currency bump.
  - **Three independent sources reported "clean" for a version with six live advisories.** Measured: `api.osv.dev/v1/vulns/<id>` returns **404** for all five; GitHub's **global** advisory index (`/advisories/<id>`) returns **404** for all five; and the OSV package-and-version query at `4.1.6` returns `{}`. Only the **repository-scoped** endpoint `repos/go-jose/go-jose/security-advisories` returns them, because a GitHub advisory with no CVE id is not promoted into the global or ecosystem indexes. Any "no advisories" claim in this project must therefore name the sources it consulted; the advisory-detector work ([[T-0646]]) has to pass using the repo endpoint and be shown to fail against the ecosystem one.
  - **The CVE-bearing history, for completeness.** OSV returns nine *records* for `go-jose/v4` which are only **six distinct advisories** (three `GO-…` ids alias GHSA ids: `GO-2024-2631`=`GHSA-c5q2`, `GO-2025-3485`=`GHSA-c6gw`, `GO-2026-4945`=`GHSA-78h2`). Five of those were already fixed at or below v4.1.5; the sixth, `CVE-2026-116587` / `GHSA-mgcc-cww5-fp2q` (**HIGH**), is fixed in v4.1.6. The five CVE-less advisories above are additional to all of them.
  - **This is live in production, not hypothetical.** The deployed `applegater/caddyui-caddy:stable` binary links `go-jose/v4 v4.1.5`, so all six advisories apply to the running image on all six edge proxies today. That is why this release is worth shipping promptly rather than batching.
  - **A version floor on a module that was already here, not a new dependency.** `go-jose/v4` was already linked transitively at **v4.1.5**, so this `--with` raises an existing module rather than adding one. Measured: **235 modules before and after, with nothing added and nothing removed**, and `go version -m` differing by exactly one line. A `235 → 236` figure appears on some working notes for this change; that measurement was **confounded** — it spanned the `caddy-l4` v0.1.2 → v0.1.3 bump in the same chain, and the one added module (`vnxme/hybrid`) came from caddy-l4, not from go-jose.
  - **No end-to-end test exercised this fix, and none could have — and the reachability picture is narrower than "the ACME server".** Checked with `go mod graph` in the builder rather than assumed: exactly two modules require `go-jose/v4` — Caddy itself and `mholt/acmez/v3` (Caddy's ACME **client**, used by every host that obtains a certificate). But **neither imports it in production source**: a grep of the Caddy, acmez, `smallstep/certificates` and `go.step.sm/crypto` module zips finds **no `go-jose/v4` import in any of them**, and acmez carries it only as an `// indirect` requirement pulled in through its test dependency `letsencrypt/pebble`. **Correction (post-release):** the call path WAS subsequently identified, and it is a production one — `smallstep/certificates` → `coreos/go-oidc/v3` → `go-jose/v4`. Verified hop by hop from the module zips with `_test` excluded, and re-confirmed by `go list -deps`: the dependency closure of `coreos/go-oidc/v3/oidc` contains `go-jose/v4`, `v4/cipher` and `v4/json`. `certificates@v0.30.2` has exactly **two** non-test importers of go-oidc, both confirmed by grep over the module source: `acme/challenge.go:30` (the ACME **server** path) and `authority/provisioner/wire/oidc_options.go:13`. `go-oidc/v3` imports go-jose/v4 in `oidc/jose.go`, `oidc/jwks.go` and `oidc/verify.go`, for JWT signature verification. All linked in the published binary (`go-oidc/v3/oidc` 50 refs including `oidc.NewProvider` and `IDTokenVerifier`, `certificates/acme` 286 refs, against 4250 for `caddyserver/caddy/v2` as a control). `go mod graph` could not show this because it reports **requirers, not importers** — it named `acmez`, which pulls go-jose only via its `pebble` **test** dependency. Separately, `acme_server` is configured on **zero** fleet hosts — verified against the live running config of all six, not inferred from templates. So reachability here rests on **module-graph and source analysis**, not on driving certificate issuance, and the accurate summary is that **a production import path exists via `smallstep/certificates` → `go-oidc` → `go-jose/v4`, reachable only with `acme_server` configured — which no fleet host does**. That is defence in depth by configuration, not absence of a caller. The e2e results reported elsewhere in this entry cover the crowdsec, Coraza, rate-limit and reverse-proxy paths and say nothing about go-jose; they are a regression check on the rebuilt image.
  - **The `go-jose/v3` line is untouched and is by far the larger residual — eight unfixed advisories, not three.** **It is also the line with the *direct* importer:** `go.step.sm/crypto/jose` imports `go-jose/v3` directly — with `v3`, `v3/cipher`, `v3/json`, `v3/cryptosigner` and `v3/jwt` all linked in the published binary — where v4 arrives one level deeper via `coreos/go-oidc/v3`. So the PKI/ACME path most likely runs on the **v3** line, the one with no published fix. `go-jose/v3@v3.0.5` remains in the image. Counted from the repository-scoped endpoint rather than OSV: **11** advisories list v3, of which **8 have no v3 patch at all** — `GHSA-mgcc-cww5-fp2q` (**HIGH**), `GHSA-4w3g-jfj2-cw2q`, `GHSA-vvm8-gf78-28g4` (all `<= 3.0.5`), plus the five published 2026-10-30 (`GHSA-v6h2`, `GHSA-c67m`, `GHSA-p9j4`, `GHSA-r39w`, `GHSA-27pc`) which list v3 as `all versions affected` with **no patched version**. An OSV-only check saw three of these eight. Upstream has not released a v3 fix, so this cannot be closed by a bump here; it needs the consumers to move to v4. That is tracked as [[T-0645]] and is not addressed here; this release fixes the v4 line only. Worth weighing on that card: `smallstep/certificates` requires **v3 directly**, where v4 is only indirect, so the PKI/ACME-server path most likely runs on the **v3** line — i.e. the unfixed residual is the more load-bearing of the two.

- **The `go-chi/chi` floor moves to v5.5.0, clearing CVE-2026-118681 / GHSA-rqrp-8cg2-5958 (authentication bypass, `CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N`).** `middleware.SupressNotFound` called `Routes.Match` with the **live** routing context, which left a mounted router's parameter and child suffix in place for dispatch against the outer router. An unauthenticated attacker could request a mounted path whose suffix matched an outer public route, skip the mounted authentication middleware, and reach a handler that trusted the retained mount parameter. The fix is one line upstream — `Match` is now passed a fresh `chi.NewRouteContext()` instead of the live one — so the lookup can no longer leave routing state behind.
  - **Not reachable in this image, and the floor is prophylactic rather than a live fix.** Measured on the **v2.68.11 candidate binary itself**, not on a previous release and not assumed: chi's core router is linked (105 references, against 4250 for `caddyserver/caddy/v2` as a control) but the `go-chi/chi/v5/middleware` package is **absent — zero references** — and the symbol `SupressNotFound` does not appear at all, on both sides of the isolated old-versus-new pair. The binary is stripped, so `go tool nm` reports no symbols for *anything* including Caddy itself; these counts come from `strings` with known-present modules as controls, because the nm reading looks like a clean answer while measuring nothing.
  - **Where chi actually comes from, and why the middleware package stays out.** chi is a **direct** requirement of Caddy itself (`go.mod`, `github.com/go-chi/chi/v5 v5.3.2`) and is used in exactly one place in Caddy core — `modules/caddypki/acmeserver/acmeserver.go:30`, which calls `chi.NewRouter()` and `r.Route()` for the ACME server handler. `smallstep/certificates` (v0.30.2, pulled in for `pki`/`acme_server`) imports chi in `acme/api`, `api`, `scep/api` and `authority/admin/api`. None of those import chi's middleware package.
  - **A dependency path to the vulnerable package does already exist, one import away.** `smallstep/certificates/ca/ca.go:20` imports `github.com/go-chi/chi/v5/middleware`, using it only for `middleware.GetHead`; it never calls `SupressNotFound`. That `ca` package is **not** linked here (what does appear in the binary is the unrelated `certificates/cas/apiv1`), so the middleware package stays out today — but if Caddy or any plugin ever imports `certificates/ca`, it would be linked. That is the concrete reason to raise the floor rather than rely on reachability: any future build that does link `chi/v5/middleware` gets a non-vulnerable version.
  - **The advisory is invisible to a package-and-version advisory query, which is why it was nearly missed.** The record is a GIT-range entry produced by the cve-osv-conversion pipeline and carries **no `package` field**, so an OSV query for `github.com/go-chi/chi/v5` at `5.4.0` returns an empty result `{}` — not "no advisories", but "this query cannot see it" — and the package-only query does not list it either. It is reachable only by its **CVE** id — `/v1/vulns/GHSA-rqrp-8cg2-5958` returns 404 ("Vulnerability not found, but the following aliases were: CVE-2026-118681"), so the GHSA alias does not resolve on OSV either — even though the record's own `affected[].versions` names `v5.4.0` explicitly. The pinned-module watcher is therefore blind to package-less GIT-range records specifically — not to advisories in general — so a "no advisory" result from it carries that caveat; closing the gap is tracked as [[T-0634]].
  - **v5.5.0 does not make chi advisory-free, and this release does not claim it does.** A second
advisory, **CVE-2026-122132** (open redirect in `middleware.RedirectSlashes`, `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:L/VI:L/VA:N`),
affects **5.2.2 through 5.5.0 inclusive** — its OSV range ends in `last_affected: 5.5.0`, not `fixed`,
and v5.5.0 is currently the newest chi tag, so **no fixed version exists to move to**. It bypasses the
earlier fix for CVE-2025-69725 using a URL-encoded tab that browsers strip from the `Location` header,
resolving it as a protocol-relative URL. It lives in the same unlinked `middleware` package: measured on
this candidate binary, `RedirectSlashes` has **zero references** and `go-chi/chi/v5/middleware` zero,
so it is no more reachable here than the bypass this release fixes. Tracked rather than fixed, because
there is nothing to bump to.
  - **Found only by a commit-scoped advisory query.** The package-and-version query that misses
CVE-2026-118681 misses this one too, for the same reason — no `package` field. Querying OSV by the
pinned version's upstream **commit** (`{"commit":"7f9b7448f51d…"}` for v5.4.0) returns **both** CVEs.
That is the concrete route out of the blind spot below, and it is why [[T-0634]] is worth doing: the
fix is to query by commit, not to retry by advisory id.
  - **CaddyUI's own Go module was already on chi 5.5.0** (v2.68.7, #170). This was the Caddy image's independent xcaddy floor still sitting at v5.4.0 — the two are pinned separately, and only the image lagged.
  - **An isolated build proves the bump changes exactly one module and nothing else.** Built against this release's own tree with only the chi argument altered: 235 modules before and after, and `go version -m` differs by exactly one line, `go-chi/chi/v5 v5.4.0 → v5.5.0`. `caddy list-modules --versions` is byte-identical (198 lines, 58 non-standard modules both sides), and `getcap` still reports `cap_net_bind_service=ep`. Upstream, every code change between the two tags is confined to `middleware/` (plus the README): the four core router files this image actually links — `chi.go`, `mux.go`, `tree.go`, `context.go` — are **byte-identical** between v5.4.0 and v5.5.0. chi v5.5.0 adds no dependencies and keeps the same `go 1.24` directive (`go.mod` is byte-identical). The *fix* is one line, but the *release* is not only that fix: v5.5.0 also changes `content_charset`, `maybe`, `sunset` and `throttle` and adds `deprecation.go` — all inside the unlinked middleware package.
  - **Regression check — not evidence about the CVE.** The standard e2e suite was re-run old versus new against a real CrowdSec v1.7.8 LAPI and matched exactly: allowed 200 / banned 403, Coraza with the OWASP CRS (clean 200, XSS 403, SQLi 403), a `rate_limit` zone (200, 200, 200, 429, 429), and a combined `crowdsec` + Coraza route (banned 403, XSS 403, clean 200), with zero error-level and zero authentication-failure lines from the `crowdsec` logger on either image. This shows the rebuild did not regress the edge path. It **cannot** exercise the fix: none of those handlers is chi, and the affected package is not linked. Confidence that the CVE is addressed rests on the version bump and the source review above, not on this run.

### Changed

- **`caddy-crowdsec-bouncer` moves from the raw commit `bdd7e516` to the tag `v0.15.0`, retiring the last commit pin in `Dockerfile.caddy` that existed for a reason that has now expired.** The commit was pinned in v2.68.9 because it was the only upstream code supporting CrowdSec 1.7 — `v0.14.1`, the newest tag at the time, required CrowdSec 1.6 — and the Dockerfile said in so many words to go back to a tag once one existed. Upstream tagged `v0.15.0` on 2026-10-30 requiring `crowdsecurity/crowdsec v1.8.1`, so that condition is satisfied and the pin's stated reason for existing is gone.
  - **This also catches the image up to upstream.** `v0.15.0`'s commit is `4a6ce1d3094d`, which was upstream `main`'s `HEAD` as of 2026-11-12, so the pin is simultaneously back on a tag and no longer behind. The pinned commit was 20 commits back.
  - **No advisory is involved.** OSV reports nothing for the old pin (resolved to its pseudo-version `v0.14.2-0.20260904125551-bdd7e516ec46`), for `v0.15.0`, or for `crowdsec` at either `v1.7.8` or `v1.8.1`. Trivy reports the same six findings on both images, none added and none removed. This is a legibility and maintenance change, not a fix.
  - **Why a raw commit was worth removing even without a CVE.** A commit pin cannot be compared against a version, so `scripts/check-pinned-modules.sh` had to special-case it against `git ls-remote` HEAD, and a reader could not tell what the pin contained without reading upstream history. A tag restores an ordinary version comparison for the most security-relevant plugin in the image.

- **`crowdsecurity/crowdsec` goes from v1.7.8 to v1.8.1**, pulled in by the bouncer rather than changed directly. The `--with github.com/crowdsecurity/crowdsec/pkg/apiclient@v1.7.8` floor above it is deliberately left at v1.7.8: it is the documented CVE minimum (GHSA-273h-gvwr-c3qj, GHSA-rw47-hm26-6wr7, GO-2026-5041 and GO-2026-5641 are all fixed in 1.7.8), and a floor's job is to state a minimum, not to track the newest release. The bouncer raising the version above the floor is the intended direction; the build fails on any `go: downgraded`, and none was reported.

- **The CrowdSec bouncer now resolves overlapping decisions by severity instead of by whichever arrived first (upstream #139).** An IP can be covered by several decisions at once — its own and any number of ranges containing it — and only one can be served. v0.15.0 adds `internal/core/precedence.go`, which ranks `ban` above unknown types, above `throttle`, above `captcha`, above `allow`, and serves the strictest. Previously an overlapping `captcha` decision could be served for an IP that also had a `ban`, which grants access on solve. This fleet serves no CrowdSec decisions today, but it is a behaviour change in the enforcing direction and is called out rather than listed as a bug fix.

- **The existing 10s LAPI deadline becomes configurable, the startup pull gets a larger budget, and the HTTPS LAPI client gains real connection timeouts (upstream #143).** The 10s limit itself is **not new**: the old code already wrapped every LAPI call in a hardcoded `context.WithTimeout(ctx, 10*time.Second)` (`internal/bouncer/live.go:26`, `stream.go:119`, `internal/metrics/metrics.go:412`). v0.15.0 replaces that constant with the configurable `lapi_timeout`, defaulting to the same 10s, so the request-path behaviour is unchanged unless someone sets it. Two things do change:
  - **The startup decision pull gets its own budget**, `max(60s, 6 × timeout)` instead of a flat 10s (`stream.go:187-195`). It is a full dump rather than a request-path call, so this makes the first pull *more* likely to finish — less time spent with an unpopulated decision store, which in streaming mode is the window where traffic is allowed through.
  - **The HTTPS and mTLS transports gain dial and TLS-handshake timeouts.** `internal/bouncer/client.go` replaced a **zero-value `http.Transport`** — no dial timeout, no TLS handshake timeout, no idle-connection tuning — with a clone of `http.DefaultTransport`. The per-call 10s deadline always capped the total either way, so this is defence in depth rather than a fix for a hang. Note it applies only to an **HTTPS** LAPI: for a plain-`http://` LAPI with API-key auth both versions set no custom transport at all (`client.go`, the `else` branch), so that path is byte-for-byte unchanged.
  - Upstream deliberately sets `ForceAttemptHTTP2 = false` on that cloned transport, because `DefaultTransport.Clone()` carries `ForceAttemptHTTP2: true` and the zero-value transport it replaced ran HTTPS LAPI traffic over HTTP/1.1. Leaving the default would have silently moved the large chunked `startup=true` decision dump onto h2 per-stream flow control it never had before. Existing LAPI traffic therefore keeps the same protocol.

- **The bouncer stops explicitly asking the LAPI to withhold the community and additional blocklists (upstream #154).** `apiclient.DecisionsStreamOpts.CommunityPull` and `AdditionalPull` have no `omitempty` and are stripped from the query string only when true, so leaving them at their zero value sent `community_pull=false&additional_pull=false` on **every** stream request. v0.15.0 sets both to true (`internal/bouncer/stream.go:43-50`), which omits them and lets the LAPI apply its own defaults. On a LAPI with the Central API enabled this means the bouncer can now receive the community blocklist as well as local decisions: **more IPs blocked**, and a larger startup pull and resident decision store. This is upstream's intent for a bouncer, but it is a change in what the LAPI is asked for, so it is named here rather than folded into a dependency bump. Nothing changes on this fleet, which runs no LAPI, and a LAPI started with `DISABLE_ONLINE_API` has no community list to send.
- **An HTTPS LAPI connection now honours the proxy environment.** Cloning `http.DefaultTransport` brings `Proxy: http.ProxyFromEnvironment` with it, where the zero-value transport it replaced had no proxy at all. So for an `https://` LAPI, `HTTPS_PROXY` (or `https_proxy`) set in the Caddy container's environment will now route LAPI traffic — including the `X-Api-Key` header — through that proxy, and `NO_PROXY` exempts it; `localhost` and loopback are never proxied. A plain-`http://` LAPI with API-key auth is unaffected, because that branch sets no custom transport in either version. No host on this fleet sets these variables for Caddy today, but it is worth knowing before enabling CrowdSec in an environment that does.
- **Three further upstream additions come with it**: the reason a request was blocked is exposed as Caddy variables under a `crowdsec` namespace, available to a config author in logs and responses (#133); upstream's **docker example** now demonstrates passing the API key via a secret (#150 — `examples/docker/compose.yml` and the example Caddyfile only, **no Go code and no new secret-loading path**; the key is still read from config and used solely as the `X-Api-Key` header, and is not logged anywhere new); and the AppSec path gained `reflect.Pointer` and linting updates with no behavioural change.

- **Transitive bumps, all pulled by crowdsec 1.8.1**: the `go-openapi` family (`analysis` 0.25.5 → 1.0.0, `spec` 0.22.9 → 1.0.0, `validate` 0.26.1 → 1.0.0, `strfmt` 0.27.0 → 0.27.4, `swag` and its ten submodules 0.28.0 → 0.29.2, `errors` 0.22.8 → 0.22.9, `jsonpointer` and `jsonreference` 1.0.0 → 1.0.1, `loads` 0.25.0 → 0.25.2), plus `oklog/ulid/v2` 2.1.1 → 2.1.2, `prometheus/common` 0.72.0 → 0.72.1, `shirou/gopsutil/v4` 4.26.4 → 4.26.9 and `google.golang.org/grpc` 1.83.2 → 1.84.0. OSV reports no advisories for any of them.

### Fixed

- **`scripts/check-pinned-modules.sh` would have reported the bouncer as a stale commit pin forever once it returned to a tag.** The untagged-pin branch was entered on `is_untagged_pin "$pinned" || [ -n "$repo" ]`, where `$repo` is non-empty for any module listed in the `untagged_repo()` allowlist. That let the allowlist decide *that* a pin is a commit, when its only job is to say *where* a commit pin's upstream lives — so `v0.15.0` was still compared against `git ls-remote` HEAD and printed as `commit:4a6ce1d3094d — upstream HEAD is now 4a6ce1d3094d`, a tagged pin at the newest tag reported as drifting. The condition now keys on the pin's own shape, the bouncer is dropped from the allowlist, and a leftover allowlist entry whose pin has become a tag is reported as an error instead of silently forcing commit mode, so the list cannot rot into a lie. The `caddy-dns/digitalocean` pseudo-version pin still compares by commit, and with the old commit pin restored the script still flags it as untagged and still raises the "a tagged release is now viable" notice — both paths were re-run.
- **A leftover allowlist entry is reported without invalidating the run.** Anything written to the watcher's `$errors` file forces `verdict=error` and exit 3, which means "these numbers cannot be trusted" and would have buried a genuine staleness finding under a could-not-run warning. A stale allowlist entry invalidates nothing — the pin is still resolved and compared correctly — so it now goes to a separate `notices` channel that renders as a **Housekeeping** section and contributes `attention`, the same severity as "a pin is behind". Verified by forcing the condition: the run reports `verdict=attention`, exit 1, an empty `errors.txt`, and the bouncer row still reads `v0.15.0 | v0.15.0`.
- **The watcher's standing "has a tag appeared yet?" question is now gated on the pin still being a commit.** It exists to answer the Dockerfile's "go back to a tag once one exists" note; with the pin on `v0.15.0` that note is satisfied, so the check becomes a guard against the pin sliding back to a raw commit rather than a notice printed on every run.

### Notes

- **The specific risk this change could have carried was tested against a real LAPI rather than argued away — and here is exactly what that test covers.** A bouncer built against the CrowdSec **1.8** client talking to a **1.7** LAPI is the reverse of the problem the commit pin solved, so the suite ran as a matrix: both images against a real `crowdsecurity/crowdsec:v1.7.8` LAPI and against `v1.8.1` in **live** mode (`disable_streaming`), then both images against `v1.7.8` in **streaming** mode — six runs, because streaming and live are different code paths and testing only one would not support a claim about both. **Every run was identical to its counterpart**: the bouncer registered and authenticated (`cscli bouncers list` shows it with a completed pull), an allowed client got 200, a banned client got 403, enforcement survived three consecutive admin-API reloads, and there were zero error-level or authentication log lines from the `crowdsec` logger in any run.
  - **What this does not prove.** It is a functional equivalence test on the register/authenticate/allow/ban path in both modes. It does **not** exercise the metrics push to `/v1/usage-metrics`, and it cannot demonstrate the two structural changes below, which are established by reading the upstream source diff instead: each test client carried exactly one decision, so nothing overlapped and the new precedence logic never had a choice to make; and no LAPI was made to stall, so neither the per-call deadline nor the new dial and TLS-handshake timeouts ever fired.
- **The rest of the suite, old versus new, also matched exactly**: Coraza with the OWASP CRS (clean 200, XSS 403, SQLi 403, `htmlEntityDecode` 403, JSON schema 422 and 200), a `rate_limit` zone (200, 200, 200, 429, 429), an h2c `reverse_proxy` reaching a real upstream, a plain site, a combined `crowdsec` + Coraza route (allowed 200, banned 403, XSS 403), and three consecutive admin-API config reloads with enforcement still correct afterwards. The streaming-mode pair matched its live-mode counterpart too, which matters because streaming is where the decision store is pre-populated by a background pull rather than queried per request.
- **The module set did not change — only versions did.** `go version -m` reports **236 modules before and after, with nothing added and nothing removed**; `caddy list-modules --versions` is identical except the four `crowdsec` module version strings, and the non-standard module count stays at 58. The binary keeps `cap_net_bind_service=ep`. This is a smaller change than a bump spanning 20 upstream commits suggests, because v0.15.0's new code is reachable only through configuration this fleet does not use.
- **Rolling back is safe for every config CaddyUI generates, with one caveat for hand-written ones.** Caddy rejects unknown module fields, so a config using the new `lapi_timeout` **will not load on `v2.68.10` or earlier** — verified both directions: such a config reports `Valid configuration` on v2.68.11 and fails on v2.68.10 with `invalid configuration token "lapi_timeout"`. CaddyUI's generated `crowdsec` app emits only `api_url`, `api_key`, `ticker_interval`, `enable_streaming` and `enable_hard_fails`, none of which are new, so this only affects an operator who added `lapi_timeout` by hand. Every pre-v0.15.0 config loads unchanged on v0.15.0.
- **No CrowdSec LAPI runs on this fleet.** All six hosts (applegateserver, applegatevps, awakelabsdns1, richardprod, anthem, joevps) report only the `http` and `tls` apps on their live admin API with zero `crowdsec` references in the running config, no `crowdsec` container, and `crowdsec` inactive under systemd. The bouncer is linked into the binary but is not on any connection path today, which is why this ships as ordinary maintenance.
- **v0.15.0 requires Go 1.26.1**; the `caddy:2.11.7-builder` base ships Go 1.27.3, so no toolchain change was needed, and no `go get` downgrade was reported during the build.
- **CaddyUI itself has no code changes in this release.** It republishes `applegater/caddyui` unchanged and publishes a rebuilt `applegater/caddyui-caddy`. Pull `applegater/caddyui-caddy:stable` (or `:v2.68.11`) and recreate the Caddy container to pick it up. To roll back, pin `applegater/caddyui-caddy:v2.68.10`, which remains published for both architectures.

---

## [2.68.10] - 2026-11-12 - caddy-l4 v0.1.3: the listener wrapper no longer recycles a buffer holding another client's ClientHello

### Security

- **`caddy-l4` moves from v0.1.2 to v0.1.3, fixing a buffer-reuse bug in the listener wrapper that can leak one client's TLS ClientHello into another client's connection (upstream #483).** v0.1.2's `listener.handle` returned its prefetch buffer to a shared `sync.Pool` with an unconditional `defer bufPool.Put(buf)` — including on the *hijacked* path, where the wrapped listener's consumer still references that buffer because it holds prefetched bytes nobody has read yet. A second connection could then draw the same buffer and read the first one's data; for a TLS connection falling through to Caddy that means another client's ClientHello, and echoing that client's session ID. v0.1.3 calls `Put` only when the connection was not hijacked (`layer4/listener.go`) and lets the garbage collector reclaim the buffer otherwise.
  - **The hijacked path is precisely the listener-wrapper pass-through.** `errHijacked` is returned from one place only, `pipeConnection`, which is the code CaddyUI's shared-port Layer4 proxies run on: `internal/server/layer4_wrappers.go` builds a `listener_wrappers` entry on the generated `:443` and `:80` servers that reads the first bytes of each connection, routes the ones matching a layer4 route, and passes everything else on untouched to Caddy's own TLS and HTTP handling. A *dedicated* layer4 server never hijacks, so it was never affected.
  - **No CaddyUI deployment on this fleet was exposed.** The live admin API on all six hosts (applegateserver, applegatevps, awakelabsdns1, richardprod, anthem, joevps) reported only the `http` and `tls` apps — no `layer4` app and no `listener_wrappers` anywhere — so the affected code was linked but never on a connection path. It becomes reachable the moment a host configures a shared-port Layer4 proxy, which is why this ships now rather than waiting.
  - **What could leak, stated plainly:** stale bytes from another connection's prefetch buffer — in practice a TLS ClientHello (SNI, session ID or ticket, key shares) or the first bytes of plaintext HTTP or SSH. No private key and no decrypted traffic. The likelier symptom under load is corrupted or failed handshakes. Triggering it needs concurrent connections on a host running a shared-port Layer4 proxy.
  - Neither `caddy-l4` nor the new `vnxme/hybrid` has a CVE or OSV entry, so there is no advisory ID to cite, and Trivy's findings are unchanged by this bump.
- **The layer4 `proxy_protocol` handler now honours its configured policy again (upstream #475), which changes trust behaviour for hand-written layer4 configs.** v0.1.2 computed the policy from `fallback_policy` and the peer allow-list, used it only for an early `REJECT` check, and then **never passed it to the library** (`opts` was built empty). go-proxyproto v0.15.0 — already the version in v2.68.9 — defaults an unconfigured connection to `REQUIRE`, so that default silently overrode the configuration. v0.1.3 passes `proxyproto.WithPolicy(policy)` explicitly.
  - Concretely, for a config containing `layer4.handlers.proxy_protocol`: under `USE` or `IGNORE`, a headerless connection was **rejected** on v2.68.9 (first read failing with `ErrNoProxyProtocol`) and is now **accepted**, as the config always intended; and under `IGNORE`, a supplied PROXY header was previously **parsed and trusted** — letting a peer spoof the client address — and is now ignored in favour of the real peer address. `REQUIRE` and allow-listed peers are unchanged. The second half of that is a security tightening; the first half is a change of behaviour, so it is called out here rather than buried as a bug fix.
  - **No CaddyUI-generated config is affected.** CaddyUI never emits the inbound layer4 `proxy_protocol` handler; its only `proxy_protocol` is the outbound `reverse_proxy` transport option. This affects only operators who wrote a layer4 config by hand.
- **Three further upstream fixes come with it**: a nil dereference that crashed the process when sending a PROXY header to an upstream with a placeholder address (#486), and a blocking channel send in `l4remoteiplist`'s cleanup that leaked a goroutine on every config reload and could hang reloads and the admin API (#482, #492 — now a `close()` guarded by `sync.Once`).

### Changed

- **The layer4 `tls` handler gains a handshake timeout that is on by default at 60s (#470).** `HandshakeTimeoutDefault` applies whenever `handshake_timeout` is unset or zero, so every layer4 TLS handshake now runs under a deadline it did not have on v0.1.2. This is hardening, and no host runs a layer4 config today, but it is a default-behaviour change rather than an opt-in knob.
- **Route matching changed on the matcher path.** A new `anyRouteNeedsMore()` check (`layer4/routes.go`) defers a catch-all fallback route while an earlier route is still waiting for more bytes; previously a route that failed to match could mask an earlier one still waiting, sending traffic to the fallback too early. It is a correctness fix, but it alters which route a given set of attacker-controlled first bytes lands on.
- **The layer4 `proxy` handler gains `half_close_timeout`** (default 0, meaning no change in behaviour), and proxied `*tls.Conn` connections now send a TCP FIN after `close_notify`, which changes half-close behaviour for TLS upstreams.
- **The image gains one new Caddy module, `caddy.packetconns.layer4`**, from v0.1.3's rearchitecture of UDP and packet-connection serving. `caddy list-modules` goes from 57 non-standard modules to 58; nothing is removed, and every existing `layer4.*` module keeps its name. The module's `init()` only registers it — linking it opens no listener or port and changes no defaults; its code runs only when a config names it in `packet_conn_wrappers`.
- **One new third-party module enters the image: `github.com/vnxme/hybrid` v0.1.1**, which v0.1.3 requires for packet-connection handling. It was audited before the bump and independently in review: Apache-2.0, 4,789 lines of non-test Go, no dependencies beyond `golang.org/x/net` and `golang.org/x/sys`, no `init()`, no `os/exec`, `net/http`, cgo, `go:generate` or `go:linkname`, and no filesystem, environment or subprocess access. Its `unsafe` usage is confined to `internal/pktinfo`, which casts socket control-message (`cmsg`) structs to recover a packet's destination address — the standard way to do that in Go. The proxy's v0.1.1 contents match the upstream git tag, and `vnxme` is the top contributor to `caddy-l4` itself rather than a lookalike account.
- Transitive bumps that came with it: `pires/go-proxyproto` 0.15.0 → 0.16.0 (a `WriteTo` empty-buffer fix and a CI/toolchain change; header parsing and trust untouched), `prometheus/client_golang` 1.24.1 → 1.25.0, `prometheus/common` 0.71.0 → 0.72.0, `quic-go` 0.63.0 → 0.64.1, `things-go/go-socks5` 0.1.1 → 0.1.4. OSV reports no advisories for any of them. The Go module graph goes from 235 entries to 236.

### Notes

- **How each fix was verified, and what the tests do not cover.** #483 and #482 are verified **by reading the source diff between the two tags**, not by the test suite: #483 is a race needing concurrent connections on the hijacked listener-wrapper path, and #482's leak is in `l4remoteiplist`, which the test config never loaded. A sequential end-to-end suite cannot produce either, so it is not cited as evidence for them.
- **What the end-to-end suite does prove: no regression in the paths these hosts actually serve.** Run old-vs-new on linux/amd64 against `:v2.68.9` on a throwaway network — CrowdSec LAPI with an allowed and a banned client, Coraza with the OWASP CRS (clean, XSS, SQLi, schema-validation and `htmlEntityDecode` requests), a `rate_limit` zone, an h2c `reverse_proxy`, a plain site, and a layer4 server exercising the SSH matcher proxying to a real upstream, the TLS-SNI matcher with `proxy_protocol v2`, and the `echo` fallthrough, plus five consecutive admin-API config reloads with the API and the layer4 listener still serving afterwards. **Every result was identical on both images**, including a byte-identical PROXY v2 header at the upstream (same 12-byte magic, same 552 bytes, same address block). The only intended difference is the module count, 57 → 58. Trivy reports the same six findings on both images with none added or removed, and the binary keeps `cap_net_bind_service=ep`.
- **Rolling back is safe for every config CaddyUI generates, with one caveat for hand-written ones.** Caddy rejects unknown module fields, so a config that uses v0.1.3's new `handshake_timeout`, `half_close_timeout`, or a `layer4` `packet_conn_wrappers` entry **will not load on `v2.68.9` or earlier** — verified: such a config validates on v2.68.10 and fails on v2.68.9 with `unknown field "handshake_timeout"`. CaddyUI emits none of those fields, so this only bites an operator who wrote raw layer4 JSON. Every v0.1.2 config loads unchanged on v0.1.3; nothing was removed or renamed.
- **v0.1.3 requires Go 1.26**; the `caddy:2.11.7-builder` base ships Go 1.27.3, so no toolchain change was needed, and no `go get` downgrade was reported during the build.
- **CaddyUI itself has no code changes in this release.** It republishes `applegater/caddyui` unchanged and publishes a rebuilt `applegater/caddyui-caddy`. Pull `applegater/caddyui-caddy:stable` (or `:v2.68.10`) and recreate the Caddy container to pick it up. To roll back, pin `applegater/caddyui-caddy:v2.68.9`, which remains published for both architectures.

---

## [2.68.9] - 2026-11-12 - Every Caddy-image plugin is pinned, and x/net clears two more CVEs

### Security

- **`applegater/caddyui-caddy` no longer resolves any plugin at build time.** Ten of the image's fifteen `--with` arguments carried no version, so each rebuild fetched whatever was newest: seven DNS providers (cloudflare, porkbun, namecheap, godaddy, digitalocean, hetzner, gandi), `caddy-ratelimit`, `caddy-l4` and the Coraza WAF. A rebuild happens for reasons that have nothing to do with those plugins — an Alpine security fix published as a `-pN` tag — so unreviewed third-party code could reach the edge proxy through an unrelated patch, including providers that hold DNS API credentials for certificate issuance. Every argument now carries a version.
  - **This release changes nothing in the binary.** Each plugin is pinned to the version the published image already contained, verified on linux/amd64 against `:v2.68.8-p2`: the full Go module graph is byte-identical at 235 dependencies, `caddy list-modules --versions` is identical at 192, Trivy reports the same findings with none added or removed, and the binary keeps `cap_net_bind_service=ep`.
  - **It was not a hypothetical risk.** `caddy-l4` v0.1.3 was tagged on 2026-11-09, days before this release. A control build with that one argument left unpinned moves it from v0.1.2 and pulls in `vnxme/hybrid`, a module that has never been in this image, as part of a redesign of UDP and packet-connection serving that also touches core matching, `proxy` and `proxy_protocol`. The next rebuild for any reason would have shipped it.
  - **The trade is deliberate: plugin fixes now need an explicit bump here**, the same trade already made for the CrowdSec, x/net and go-chi pins. `caddy-l4` v0.1.3 does carry fixes worth having — among them a listener-wrapper buffer reuse that can echo another client's TLS ClientHello session ID under load — and that bump will come as its own reviewed release, since it also requires Go 1.26. It is not reachable in a default CaddyUI deployment: it needs layer4 configured as a listener wrapper.
  - `caddy-dns/digitalocean` has never been tagged upstream, so it is pinned to the `master` commit the published image already contained rather than to a new choice.
- **`golang.org/x/net` moves to 0.62.0, clearing CVE-2026-78661 (High) and CVE-2026-97045 (Medium).** The first is quadratic complexity when the HTML parser coalesces text nodes (`Parse`, `ParseFragment`, `parser.addText`, `parser.fosterParent`); the second renders raw text without checking every ancestor namespace transition (`Render`, `childTextNodesAreLiteral`). Trivy goes from 8 findings to 6, with none added, and the module graph changes by exactly one line.
  - **Both are in `golang.org/x/net/html`, and neither was reachable over the network.** The vulnerable functions are linked into the binary, through `smallstep/cli-utils`, which Caddy pulls in for its PKI support — but only inside the step CLI's own help-report generator, which has no HTTP route in a Caddy server. The one piece of `x/net/html` that *does* run on request data is `UnescapeString`, used by the Coraza WAF for the CRS `t:htmlEntityDecode` transformation, and it appears in neither advisory's affected-symbol list. So this closes two scanner findings and removes vulnerable code from the image; it does not fix an exploitable path, and no CaddyUI deployment was exposed through either advisory.

### Changed

- **The Caddy image gate's own documentation matched the old policy.** `scripts/caddy-image-gate.sh` described gate 2 as compensating for nine unpinned `--with` arguments, both in its header and in the message it prints when it blocks a refresh. It now describes what that gate is actually for: the independent check that a rebuild reproduced the pinned module set, still catching a resolver or toolchain change that moves a plugin without changing any CVE. The gate's logic, verdicts and exit codes are unchanged.

### Notes

- **CaddyUI itself has no code changes in this release.** It republishes `applegater/caddyui` unchanged and publishes a rebuilt `applegater/caddyui-caddy`. Pull `applegater/caddyui-caddy:stable` (or `:v2.68.9`) and recreate the Caddy container to pick it up.
- The `-pN` base-layer counter restarts at this release: `:stable` and `:latest` move from `v2.68.8-p2` to `v2.68.9`. To roll back, pin `applegater/caddyui-caddy:v2.68.8-p2`, which remains published.

---

## [2.68.8] - 2026-11-10 - One "Strip response headers" field instead of two (#173)

### Fixed

- **The host form showed two "Strip response headers" inputs — the response-side twin of #167 (#173).** `strip_resp_headers` (v2.9.35) and `strip_response_headers` (v2.9.168) were two database columns with identical behaviour, so which one a host used came down to which of two boxes the user typed in. Both emitted a *deferred* Caddy response-delete handler ahead of `reverse_proxy`; two delete lists are commutative, so the columns were genuinely interchangeable — and filling both silently emitted **two** strip-response-headers directives. Only `strip_resp_headers` was read by the Caddyfile exporter, so a value in the other column stripped headers in the live config but **was missing from an export**.
  - **`strip_resp_headers` is now canonical.** The choice was not automatic: the legacy column owned two integrations the canonical one lacked — the Settings → **Globally stripped response headers** setting, and the precedence that stops the **Security Headers** bundle re-setting a header the host strips. Those were *moved onto* the canonical field rather than dropped, because the exporter gap is a correctness bug while the wiring is mechanical, because `strip_resp_headers` canonicalises header names (`http.CanonicalHeaderKey`) and the v2.9.168 path did not, and because #167 had already made the paired `strip_req_headers` canonical — picking the other column would have left request and response on opposite sides.
  - **Both ported behaviours are preserved and now better.** The global strip list is still applied ahead of each host's own list, but is **deduplicated** against it: a header named in both the global setting and a host's own field used to be emitted twice. The security-bundle precedence is unchanged and remains case-insensitive, so stripping `x-frame-options` in lowercase still stops the bundle putting `SAMEORIGIN` back.
  - **Existing values are migrated, not dropped.** On upgrade, anything stored in `strip_response_headers` is folded into `strip_resp_headers`: a legacy-only value moves over verbatim, and when both columns are set the header names are **merged and deduplicated** case-insensitively, canonical order kept and new names appended. The legacy column is drained only after its value has been written, in one statement per row, so an interrupted upgrade cannot lose data and a re-run is a no-op.
  - **The old `strip_response_headers` form value is still accepted for one release**, merged into the canonical field, so an old bookmarked form or an API client posting the v2.9.168 name does not silently lose data. Marked for removal in v2.70 along with the column.
  - The merge itself is now one shared helper (`models.MergeHeaderNameLists`) used by both the request- and response-side consolidations, rather than two copies of the same logic.
  - The Caddy config now carries **exactly one** strip-response-headers directive, and an export round-trips header names typed into either box.

### Changed

- **Dependency updates (#172).** `aws-sdk-go-v2` 1.47.4 → 1.47.8, `aws-sdk-go-v2/credentials` 1.20.10 → 1.20.16, `aws-sdk-go-v2/service/route53` 1.70.5 → 1.70.9, `golang.org/x/oauth2` 0.37.0 → 0.38.0 and `modernc.org/sqlite` 1.61.0 → 1.62.0. All patch bumps except `oauth2`, which is a minor.

### Notes

- **This release contains a data migration** (the response-strip column merge described above). It is idempotent, discards nothing, and is covered by tests for the legacy-only carry-over, the merge case, case-insensitive dedupe, idempotency across a real database reopen, and a missing legacy column. **Back up the database before upgrading** — the migration rewrites every stored `proxy_hosts` row on first start. The same caution applied to v2.68.7, and Settings → Backup can now do this from the UI.
- `go test ./...` was run uncached against merged `main` for this release, rather than relying on the per-PR CI runs.
- `applegater/caddyui-caddy` is **not** rebuilt for this release: `Dockerfile.caddy` is unchanged since v2.68.6, so its module set is untouched and `:stable` keeps pointing at the v2.68.5 build. Only `applegater/caddyui` is republished.
- **If you are still on v2.68.6 or earlier, this release carries both column merges** — the request-side one from v2.68.7 (#167) and the response-side one here — so upgrading straight to v2.68.8 runs both migrations in order and skips nothing.

---

## [2.68.7] - 2026-11-10 - Scheduled backups can finally be configured from the UI (#166); one "Strip request headers" field instead of two (#167)

### Fixed

- **Settings → Backup saved nothing, and the scheduled backups shipped in v2.52.0 could not be turned on from the UI at all (#166).** Reported by @BurkhardFS: clicking **Save settings** on the Backup page did nothing — no error, no saved value. The Backup card sat *after* the closing `</form>` of the settings form, so in HTML terms its inputs and both its buttons belonged to no form at all. The reporter's own diagnosis was exact: `button.form === null`. Every value typed there — the schedule, the retention count, the target directory — was discarded on submit, and because the schedule was one of those values, the scheduled-backup feature released in v2.52.0 had been **unreachable from the interface since it shipped**. The Notifier status card had drifted out of the form the same way.
  - **Both cards now render inside the `action="/settings"` form**, so they post the `settings_section` marker and the CSRF token like every other section. That token is the reason this is not a cosmetic fix: a POST without it is refused with `403`, so the controls had to be inside the form, not merely adjacent to it.
  - **"Back up now" works again too.** It stays a submit button and keeps its `formaction="/settings/backup/run"`, which overrides the form's action for that one button — outside a form, that attribute had nothing to override.
  - **A regression test now walks the rendered page and asserts that no named control or submit button is left outside the form**, so a card added after `</form>` in future fails the build instead of silently losing data. Verified end to end against a running instance as well: before the fix all five Backup controls reported `form === null`; after it, all five are owned by `/settings`, values persist across a reload, and **Back up now** produces a valid SQLite backup.
- **The host form showed two identical-looking "Strip request headers" inputs, and they were not the same setting (#167).** Reported by @AlexGuld: `strip_req_headers` (v2.9.35) and `strip_request_headers` (v2.9.250) were two database columns with identical behaviour, so which one a host used came down to which of two boxes the user happened to type in. That was a data-correctness bug, not just a confusing form: only `strip_req_headers` was read by the Caddyfile exporter, so a value in the other column stripped headers in the live config but **was missing from an export**, and filling both silently emitted **two** strip-request-headers directives.
  - **`strip_req_headers` is now canonical** — it owns the header-name canonicalising helper, the exporter support, and the paired "Strip response headers" field above it in the form. The duplicate input is gone and the surviving one keeps the form's `ink-*` design tokens, which the v2.9.250 block did not use.
  - **Existing values are migrated, not dropped.** On upgrade, anything stored in `strip_request_headers` is folded into `strip_req_headers`: a legacy-only value moves over verbatim, and when both columns are set the header names are **merged and deduplicated** (case-insensitively, since HTTP header names are case-insensitive) with the canonical order kept and new names appended. Nothing is discarded, and re-running the migration is a no-op.
  - **The old `strip_request_headers` form value is still accepted for one release**, merged into the canonical field, so an old bookmarked form or an API client posting the v2.9.250 name does not silently lose data. It is marked for removal in v2.70 along with the column.
  - The Caddy config now carries **exactly one** strip-request-headers directive, and an export round-trips header names typed into either box.
- **A public health check leaked an idle connection on every probe.** Contributed by @kernaxis (#163): each probe opened a connection and left it in the idle pool, so a fleet with several monitored upstreams accumulated sockets for as long as the process ran. Idle connections are now closed once the probe is done.
- **The top bar's actions stayed reachable with a long server name.** Contributed by @Thibault-MTZ (#159): a long name pushed the action buttons off the edge on narrow and mobile viewports, so they could not be tapped.

### Security

- **`go-jose` moves to 4.1.6, which fixes GHSA-mgcc-cww5-fp2q.** CaddyUI pulls go-jose in through `go-oidc`, so this is on the **OIDC single sign-on** path specifically.
  - **Behaviour change worth knowing about if you use SSO:** 4.1.6 adds a cap on the RSA modulus accepted when parsing a JWK, `MaxRSAModulusBits = 4096`. The check rejects a key only when it is *larger* than that (`n.BitLen() > MaxRSAModulusBits`), so a 4096-bit identity-provider signing key — GitLab's size, for example — still parses. An IdP signing with something larger than 4096 bits would be refused; none of the common providers do.

### Changed

- **Spanish (es) interface translation.** Contributed by @gnacho (#162) — 316 strings.
- **The Security settings and sign-in screens are translatable.** Contributed by @Thibault-MTZ (#147): 127 strings on those two screens were hardcoded English and could not be localised. Keys a translation has not caught up with fall back to English rather than rendering blank.
- **Dependency updates.** `go-chi/chi` 5.4.0 → 5.5.0, `modernc.org/sqlite` 1.60.1 → 1.61.0, `modernc.org/libc` 1.77.1 → 1.79.0 and the AWS SDK / Route 53 modules to their current patches (#170, relanding #157).
- **CI pins every action to a commit SHA, and BuildKit to a digest (#152).** A moving tag on a workflow action is a supply-chain risk for a workflow that holds a read/write Docker Hub token.

### Notes

- **This release contains a data migration.** On first start, anything stored in the legacy `strip_request_headers` column is folded into `strip_req_headers` as described above. It is idempotent and discards nothing, and it was verified against a real database by writing to both columns and re-running the upgrade. As always, a backup before upgrading is cheap insurance — and as of this release you can actually configure one from the UI.
- `go test ./...` was run uncached against merged `main` for this release, rather than relying on the per-PR CI runs.
- `applegater/caddyui-caddy` is **not** rebuilt for this release: `Dockerfile.caddy` is unchanged since v2.68.6, so its module set is untouched and `:stable` keeps pointing at the v2.68.5 build. Only `applegater/caddyui` is republished.
- **The `:preview` Docker tag is gone** — it was deleted from Docker Hub in October 2026. If anything still references it, move to `:stable` or pin a version.

---

## [2.68.6] - 2026-10-25 - Source Push sends the wildcard, not the apex (#153); a stale "Issuance error" clears once the CA recovers (#151)

### Fixed

- **Source Push shipped the apex certificate to targets when a Managed ACME definition listed both a wildcard and its apex, breaking HTTPS for every subdomain on those targets (#153).** Caddy stores `*.example.com` and `example.com` as two separate certificates. CaddyUI picked the one with the latest expiry, and adding the apex to an existing wildcard definition meant the apex was obtained last — so targets received a certificate presenting only `example.com`, which covers no subdomain at all. Selection is now by **coverage** of the requested names, with expiry only breaking a tie, and a wildcard outweighs a concrete name because it protects everything behind it. Wildcard matching follows TLS rules: `*.example.com` covers one leftmost label, and never the bare apex.
  - **A target certificate row holds exactly one keypair, so a single push still cannot carry both certificates.** For a `*.example.com` + `example.com` definition, the push now sends the wildcard and records in the activity log which names it does not cover, naming them. To serve the apex on a target as well, give it its own certificate definition with its own push targets. Nothing about this release makes one push deliver two certificates.
- **A certificate kept showing "Issuance error" after the CA came back, and Refresh would not clear it (#151).** A transient DNS failure during an ACME Renewal Information (ARI) update was recorded as an issuance failure, and two things then kept it on screen: a later successful ARI update was itself classified as an error rather than as a healthy certificate, and a certificate already in `error` or `retrying` was not re-probed, so the recorded failure was never revisited. A successful ARI update is now recognised as success, and a stale failure is re-probed, so the status clears on its own once issuance is actually working again.

### Notes

- Both fixes are on the certificate path, so they were verified by reverting each cause against the new regression tests and confirming the tests fail without the fix — including the wildcard weighting, without which apex and wildcard tie on coverage and the expiry tie-break reintroduces the original bug.

---

## [2.68.5] - 2026-10-25 - The Caddy image clears its three High CVEs

### Security

- **Trivy no longer flags `applegater/caddyui-caddy` for three High CVEs that have fixes.** Two were in Go code that is not compiled into Caddy, which scanners cannot tell; the third was in the image's `curl`. All three are now on fixed versions:
  - **CrowdSec 1.6.3 (CVE-2026-44982).** CrowdSec's AppSec engine skipped request-body rules for chunked and HTTP/2 requests. That code lives in the CrowdSec engine and is not compiled into Caddy, since the bouncer only uses CrowdSec's API client, but scanners flag the whole module. The newest bouncer release, v0.14.1, cannot build against CrowdSec 1.7. The image now pins the upstream bouncer commit that adds 1.7 support, whose only code change since v0.14.1 is that fix, and builds against CrowdSec 1.7.8. **If you run the CrowdSec engine with AppSec, update that container to 1.7.8 or later too**: that is where the bug actually is.
  - **golang.org/x/net 0.59.0 (CVE-2026-78669).** A malicious HTTP/2 peer could burn CPU with many small SETTINGS frames. Caddy is built with Go 1.27, where x/net's HTTP/2 client and server both hand off to the standard library's own HTTP/2 code, which Go 1.27.2 already fixed. The vulnerable x/net code was therefore never in the binary. It is now 0.61.0, which also clears four Medium x/net CVEs.
  - **brotli-libs 1.2.0 (CVE-2026-111497).** An out-of-bounds write in the Brotli decoder. Caddy does not use this library; the base image's `curl` does. The image now runs `apk upgrade`, so it gets Alpine's fixes even when the upstream `caddy:alpine` base is older. This build also picks up curl 8.23.0.
- **go-chi moves to 5.4.0 (CVE-2026-114437, Medium).** The affected middleware is not used by Caddy. Trivy now reports no Critical, High or Medium findings in the image. The one remaining advisory, GO-2026-5932 (`x/crypto/openpgp` is unmaintained), has no fix, and that package is not in the binary.
- **The security pins can't quietly downgrade a plugin.** xcaddy sets each pinned version exactly, so the pins come before every plugin, and the build now fails if `go get` ever reports a downgrade.
- **Behaviour is unchanged.** The old and new images gave identical results for: a CrowdSec ban and unban in stream and live mode against a CrowdSec 1.8.1 Local API, the Coraza WAF with the OWASP Core Rule Set (SQL injection and XSS blocked, clean requests passed), rate limiting, and an HTTP/2 (h2c) reverse proxy. Caddy stays at 2.11.7 and `caddy list-modules` is identical.
- **Coraza's JSON-schema library moves from 0.4.6 to 0.7.7.** CrowdSec 1.7.8 requires `kaptinlin/jsonschema` 0.7.7, and Go builds one copy of each library, so Coraza's `@validateSchema` operator gets it too. CaddyUI never generates that operator, so only hand-written WAF directives use it. Coraza's own `@validateSchema` tests pass with 0.7.7. The old and new images also gave identical results on 13 schema cases, covering required fields, types, extra properties, nested `$ref` objects, enums and array limits.

### Notes

- CaddyUI itself has no code changes. This release publishes the rebuilt Caddy image. Pull `applegater/caddyui-caddy:stable` (or `:v2.68.5`) and recreate the Caddy container to get it.

---

## [2.68.4] - 2026-10-24 - Go toolchain 1.27.3 distrusts compromised intermediate certificates

### Security

- **The published binaries were built with Go 1.27.2, which govulncheck reports as affected by GO-2026-6809 (CVE-2026-111943).** Go 1.27.3, released on 2026-10-19, adds a denylist to `crypto/x509` so that `Certificate.Verify` refuses the intermediate certificates that are no longer trusted after the eMudhra intermediate CA compromise. This is the same incident behind Node.js adding those certificates to its own trust-store blocklist this month. CaddyUI calls `Certificate.Verify` when it checks certificates and connects to upstreams and DNS providers over TLS. The pinned toolchain is now **Go 1.27.3**, and govulncheck reports no vulnerabilities that CaddyUI calls.
- **The `applegater/caddyui` Docker images were not affected.** They build on `golang:1.27-alpine`, which already resolved to 1.27.3 for v2.68.3. Only the native binaries from the GitHub releases page carried the old runtime, so anyone running a downloaded binary should take v2.68.4.
- **`applegater/caddyui-caddy` is rebuilt as well.** The published image was compiled with Go 1.27.1. The upstream `caddy:2.11.7-builder` image now ships Go 1.27.3, so the rebuild picks up the fix. Caddy stays at 2.11.7, the latest release.

---

## [2.68.3] - 2026-10-24 - Fleet changes reach every node (#150); analytics stays inside each viewer's own hosts; Force SSL redirects survive a catch-all route (#149)

### Security

- **Saving Settings re-syncs every managed server, not only the selected one (#150).** Reported by @hieronymousch: fleet settings were not propagated. Settings are global. The fleet-wide IP blocklist, global maintenance mode, the fallback page and status, stripped response headers and the ACME DNS resolvers all go into every server's config. But a save re-synced only the server picked in the top bar, unless it was the Integrations page. On a real two-node fleet, an address added to the blocklist under Settings → Security was blocked on one node and still served by the other. That lasted until something else happened to sync that node. Every managed server is now synced after a save, the selected one first.
- **Disabling a host now disables its deployed copies too (#150).** The quick enable/disable toggle, the maintenance toggle and the bulk actions on proxy hosts, redirections and advanced routes changed only the source server. A host switched off there kept serving, unchanged, on every automatic deployment target. These changes now follow the automatic targets as a form save does, and as Layer4 proxies already did. A bulk action syncs each target once, not once per host. Node-local resources still stay on their own node. A bulk action on hosts from several servers now also syncs each of those servers, not only the first.
- **A save that does not reach a deployment target now says so (#150).** When a target refused a copy, because it is registered as monitoring-only, because one of the host's names is already claimed there by a different host, or because its Caddy could not be reached, the reason went only to the Activity Log, and that entry did not even include it. The save looked like it had worked, while the target kept serving its old version of the host, without whatever protection had just been added on the source. Saving a proxy host, redirection or advanced route now ends on a notice naming each target that did not get the change and why, and the Activity Log entry carries the reason.
- **The request explorer's counts are scoped to the viewer's own hosts.** Searching with no host picked listed only your own requests, but the *Total* and the status-mix chips counted every host on the fleet. A non-admin could therefore read the size and error rate of other tenants' traffic. This is exactly what a bar on the fleet chart opens since v2.68.2. Total, status mix and host facets now come from a query scoped to the viewer's hosts, wildcards included, rather than from rows filtered afterwards. That also fixes a quieter bug: when other hosts were busier, your own matching requests could be pushed out of the 200 rows shown.
- **A non-admin who can see no hosts no longer gets the whole fleet.** For such an account, the analytics scope came back as "no list" instead of "an empty list". Every caller read that as *admin, no filter*. The account was shown the full `/analytics` overview, including other hosts' names, traffic and charts, and the explorer listed their requests with paths and client IPs. This affects every signed-in role, since Analytics is open to all of them. It could also happen to a real user, for example a new account or one whose hosts were all removed. Host-page drill-downs and CSV export were not affected: they check for an admin explicitly.

### Fixed

- **A Force SSL host requested over plain HTTP gets its `308` redirect again, not a 404.** Reported by @AlexGuld: on CaddyUI's own `:80` server the HTTPS redirect was appended after every other route, so a catch-all Advanced route served on `:80` answered first, and every Force SSL host received an empty `404`. Deleting the route through Caddy's admin API fixed it until the next sync re-added it. The redirect now goes right after the last host-matched route and ahead of any catch-all that follows. That is where Caddy's own automatic HTTPS puts the redirects it adds to an existing `:80` server ([caddyserver/caddy#3212](https://github.com/caddyserver/caddy/issues/3212)). Exact hosts still beat wildcards, and a path-scoped route for a forced host still runs before that host's redirect (#129).
- **Import from Caddy no longer copies CaddyUI's own generated config.** In the report above, the catch-all was CaddyUI's own fallback, stored as an Advanced route (`srv0 route[37] (no host match)`) by importing from a Caddy that CaddyUI already managed. The importer now skips the `caddyui_http` server, which CaddyUI rebuilds from its database on every sync. It also skips the fallback route on any server, with or without the CrowdSec guard, and lists it under *Skipped* along with the reason. Before this change, importing that server also turned the Force SSL redirect into a junk Redirection host that claimed the forced hosts.
- **Adding an automatic deployment target now says what it does not copy (#150).** A target receives what is saved on the source from then on. Hosts, redirections and advanced routes that already existed were not copied, and nothing said so, which made ticking a target look broken. Saving a server that gains a target now reports how many existing resources were left behind, and that one **Sync from current** on the target copies them. The server form and README no longer list toggles and bulk actions among the things that don't deploy.

### Notes

- Hosts that a toggle or bulk action changed on a source before this release still differ on its targets. Run **Sync from current** once on each target, with the source selected, to bring them back in line.
- Existing installs that already hold an imported fallback should delete it from **Advanced routes**. It is the `(no host match)` entry whose JSON is only an `error` / `404` handler. CaddyUI adds its own fallback on every sync, and the stored copy also hides the custom fallback page over HTTPS. Until then, this release keeps it behind the redirects on `:80`.

---

## [2.68.2] - 2026-10-22 - Request charts separate 4xx from 5xx, and the fleet chart drills through (#145)

### Fixed

- **The request chart no longer lumps client errors in with server errors.** Reported by @BenRLange: v2.66.0 drew 4xx and 5xx as a single red band, so a scanner throwing 404s looked exactly like the backend falling over — the two things you most need to tell apart. Bars are now stacked by response class using the same colours as the status-mix chips everywhere else: **2xx** green, **3xx** blue, **4xx** amber, **5xx** red. The hover text names the counts too, as *"73 requests · 2×4xx · 28×5xx"*.

### Added

- **Bars on the main Analytics chart are clickable**, as the per-host ones already were (#145). A spike there now answers *"which hosts, and were they errors?"* without first guessing a host to drill into. Each bar opens the request explorer bounded to its own hour.
- The fleet chart is coloured by response class as well, so both charts read the same way.

### Notes

- The fleet chart's colouring respects who you are: a non-admin sees the status mix of their own hosts only, scoped exactly as the chart above it already was.
- Buckets older than the per-bucket status data fall back to a single neutral bar rather than vanishing.

---

## [2.68.1] - 2026-10-22 - Blocked requests return a readable 403 instead of an empty one (#148)

### Fixed

- **A refused request now carries a body and a `Content-Type`.** Reported by @AlexGuld: an IP allowlist answered with a bare `403` — no body, no content type — and while that is legal HTTP, a browser is given nothing to render and nothing to go on. Mobile Safari and Edge react by offering the empty response as a **`document.txt` download** instead of showing a denial page. Blocked visitors now get `403 Forbidden` as `text/plain; charset=utf-8`.
- **Every refusal CaddyUI generates was fixed, not just the allowlist.** The same bare-status pattern appeared at **twenty** places — IP allowlists and blocklists, the global blocklist, blocked and disallowed methods, blocked paths, blocked user agents, empty user agents, private-IP blocking and the tenant route guard. They now share one helper, so the next refusal added cannot reintroduce this.
  - Four of those already had a body but **no content type**, which is the half that actually causes the download. A grep for a missing body would have missed them; they were caught by a test that walks the generated configuration and asserts no refusal is bodiless or typeless.
- **Redirects and `204 No Content` are deliberately left alone.** A `301`/`302` carries a `Location` and a `204` means "no content" — giving either a body would be the opposite mistake, and a `204` with a body is malformed. There is a test for that too.

### Notes

- Verified against Caddy 2.11.7 end to end, not only in unit tests: before, a blocked request returned `Content-Length: 0` with no content type; after, it returns `403 Forbidden` with `Content-Type: text/plain; charset=utf-8`.
- Nothing about **who** is blocked changed — this only affects what a blocked visitor is shown.

---

## [2.68.0] - 2026-10-22 - Users shows how each account signs in

### Added

- **A Sign-in column on the Users page.** Each account shows whether it signs in through your identity provider, with a password, or both — so "who is using Google?" is answerable at a glance instead of by inspecting the database.
  - The provider is recorded on **every** SSO sign-in rather than inferred from how the account was created. An account added by hand that later signs in with Google shows **both** badges, which is the truthful answer; guessing from the creation path would have got that wrong.
  - The badge is named after the provider — *Google*, *Authentik*, whatever your issuer is — and the full issuer URL and last sign-in time are in its tooltip, so an abbreviation is never the only thing on screen.
  - **Accounts with no usable password are flagged `SSO only`.** An account the provider created has no password it is possible to match, so it depends entirely on SSO: disable single sign-on, or remove the person at the provider, and they lose access until an administrator sets a password. That is worth seeing before it happens rather than afterwards.

### Notes

- Existing accounts show no provider badge until their next SSO sign-in — nothing is backfilled, because there is no record of past sign-ins to backfill from. Password accounts are unaffected and display immediately.

---

## [2.67.0] - 2026-10-22 - Restrict SSO to your own email domains

### Added

- **Allowed email domains for SSO**, under *Settings → Security → SSO*. List the domains that may sign in and every other verified address is refused. Leave it blank and nothing changes, so upgrading restricts nobody.

  This exists because of a distinction that is easy to miss. With a **private** identity provider — Authelia, Authentik, Keycloak — "anyone my provider authenticates" means your own staff. Point CaddyUI at a **public** one such as **Google** and it means every account in the world; with *Auto-create accounts* switched on, that is a CaddyUI account for anyone who finds your login page, at whatever default role you set. Listing your domains closes that.

  - The list gates **sign-in itself**, not just account creation. Gating creation alone would leave an account from outside the listed domains still able to sign in through a provider the administrator believes is restricted.
  - Matching is on the exact domain after `@`, case-insensitively, and a leading `@` in an entry is tolerated. **Subdomains are not implied** — listing `example.com` does not admit `user@mail.example.com`, which must be listed separately.
  - **Local password sign-in is unaffected**, so this cannot lock anyone out of the product.
  - The refusal page does not name the permitted domains; the login page is reachable by anyone and the list is configuration.

### Docs

- **Signing in with Google** is now written up in the in-app documentation: the exact Issuer URL, the redirect URL to register, and the warning above. Google needs no special support — it is an ordinary OIDC provider and CaddyUI has worked with it since SSO shipped — but two things are worth knowing. Group-to-role mapping does **not** work with plain Google, whose ID tokens carry no `groups` claim, so every auto-created user lands on the default role; and Google always returns a verified email address, which CaddyUI requires.

---

## [2.66.1] - 2026-10-20 - Russian interface translation (#146)

### Added

- **Russian (`ru`) interface translation**, contributed by @tkkost — all 314 catalog keys, with placeholders and technical terms preserved. Pick it under **Profile → Language**, or set it as the site-wide default under Settings. CaddyUI now ships **English, Français, Русский and 简体中文**, three of them community-contributed inside a fortnight.

### Notes

- The four colour-theme names under Settings → Appearance (*Forest Green*, *Deep Indigo*, *Carbon Orange*, *Rose / Crimson*) are deliberately left in English in this catalog, the contributor treating them as names of predefined themes rather than ordinary labels. The French and Chinese catalogs translate them; both readings are defensible. The contributor has also offered to keep the Russian translation current as new strings land.

---

## [2.66.0] - 2026-10-19 - Request explorer, latency percentiles and French (#145, #142)

### Added

- **A request explorer at Analytics → Search requests** (#145). One filter over host, response status, user agent, path, client IP and time window, listing the matching requests with a status mix and the hosts they came from. @BenRLange's own examples — *all 500 errors from today*, *user-agent activity for a host yesterday afternoon*, *4xx for one host over a week* — are each a single view now rather than a chain of drill-downs that each dead-ended.
- **The fleet-wide status mix is clickable** (#145). The per-host page's status chips have always been links; the ones on the main Analytics page were plain text, so the most obvious starting point for "what are these errors?" went nowhere. Each class now opens the explorer filtered to it.
- **Request-chart bars are split by response class and drill through to their own period** (#145). A rise in 4xx/5xx is visible in the bar itself, and clicking any bar lists exactly that bucket's requests — so "what happened during that spike" no longer means reconstructing a time range by hand.
- **Exact user agents per host** (#145). The host page had a *browser* breakdown, which buckets agents into Chrome/Firefox/… and hides precisely what you want when a bot is hammering a host. The verbatim agent strings now appear with request and visitor counts, each linking into the explorer.
- **p50, p95 and p99 response times** on the host page (#145), alongside min/max and the sample count. A single percentile can't distinguish a slow tail from a broad shift.
- **French (`fr`) interface translation** (#142, #144), contributed by @Thibault-MTZ — all 314 catalog keys. CaddyUI now ships English, Français and 简体中文.

### Fixed

- **The response-time panel had been showing nothing.** `AVG(duration_ms)` returns a floating-point value, and the query scanned it straight into an integer — which fails, since an average duration is essentially never a whole number. The panel returned a scan error and all-zero statistics on any real data set. Found while adding the percentiles above and confirmed against a 188,000-event database, where it reported zeros before the fix and a 284 ms average after it. This is why latency looked absent rather than merely sparse.

### Notes

- **Upstream time cannot be separated from total time.** Issue #145 asked to distinguish proxy time from backend time; Caddy's access log emits a single `duration` for the whole request, so there is nothing to split. Reporting a guess would be worse than reporting nothing. Everything else in that request is covered.
- The explorer reads raw access events, so it reaches back as far as your access-event retention — the same bound the existing drill-downs have, not the longer daily rollup.
- Non-admins see only hosts they own: a hand-edited `?host=` for someone else's host returns 404 rather than 403, so the set of hosts stays unguessable.

---

## [2.65.1] - 2026-10-16 - Go toolchain 1.27.2 closes 12 standard-library vulnerabilities

### Security

- **The published binaries were built with Go 1.26.8, which govulncheck reports as affected by 12 standard-library vulnerabilities.** Mostly denial-of-service and request-desynchronisation issues in `net/http` — an HTTP/2 HPACK encoder race, double flow-control refunds, memory exhaustion via trailers, unbounded `Range` header parsing, HTTP/1 desync after a CONNECT response — plus a MIME header memory-limit bypass in `net/textproto`, malformed ECH handling in `crypto/tls`, and two `html/template` context-tracking issues reachable from CaddyUI's own page rendering. The pinned toolchain is now **Go 1.27.2** and govulncheck reports zero.
- **The Docker images were never affected.** They build on `golang:1.27-alpine`, which resolves to 1.27.2 — already the fixed release for that line. Only the native binaries from the GitHub releases page carried the vulnerable runtime, so **anyone running `applegater/caddyui` had nothing to do**; anyone running a downloaded binary should take v2.65.1.
- This also closes a gap where one release was compiled two different ways: the binaries from the `toolchain` line in `go.mod` and the images from the Dockerfile's base image. Both now use 1.27.2.

---

## [2.65.0] - 2026-10-16 - Admin allowlist matches the real visitor; SSO roles from group claims (#139, #140)

### Security

- **The admin panel IP allowlist did not restrict what it appeared to.** It compared the raw connection address, ignoring *Trusted proxy IPs/CIDRs* entirely, so behind any reverse proxy it only ever saw the proxy. Two symmetrical failures followed, and @BenRLange hit the first:
  - An allowlist naming **your own address locked you out**, because your address never reached the check.
  - The obvious workaround — allowlisting **the proxy** — then admitted **every** visitor who arrived through it, at any IP, while Settings still read as restricted. An admin could believe the panel was limited to their home address while it was reachable by anyone who could reach the proxy.

  The allowlist now matches the same trusted-proxy-aware address the login rate limiter uses: a forwarded header is believed only when the connection came from a trusted proxy, and the **right-most** `X-Forwarded-For` entry is taken — the one your proxy appended — so a visitor cannot prepend a chosen address and be believed. Same class of bug as #129, which v2.63.2 fixed for the Caddy-side allowlists; this was CaddyUI's own panel and was missed at the time.

  **If you use this allowlist, re-check it after upgrading.** A list that "worked" because it named the proxy now restricts by real visitor address, as it always claimed to.

### Added

- **Settings → Security shows the address you are connecting from**, and whether it was read from the connection or from a forwarded header via a trusted proxy (#140). The allowlist is checked against exactly that address, so an entry that would lock you out is visible before you save it rather than after. If it names the proxy instead of you, the hint says to configure *Trusted proxy IPs/CIDRs* first.
- **`CADDYUI_ADMIN_ALLOWLIST` recovers a lockout from compose** (#140). Set it in your compose file and restart: it overrides the stored list, and `CADDYUI_ADMIN_ALLOWLIST=off` disables the gate entirely while you get back in. The saved list is left untouched, so removing the variable restores it. An empty value counts as not set, so a blank entry in compose cannot lock you out by itself.
- **Auto-created SSO accounts can be given a role** (#139). *Settings → Security → SSO* gains a **default role** for accounts created on first sign-in — still `view` unless you change it, so upgrading widens nobody's access — plus optional mapping from a **groups claim**: name the claim your IdP sends and write `group|role` rules, one per line, first match wins. Group names match case-insensitively, since IdPs are inconsistent about casing. A rule naming a role CaddyUI does not have is refused when you save, with the line number, rather than stored and silently ignored.
  - The claim is read defensively: an array of strings, a single string, or a space/comma-separated string all work, and any other shape means "no groups" and a sign-in on the default role rather than a failure.
  - Roles are applied **at account creation only**. An existing user's role is never changed by signing in, so a mapping cannot demote or escalate someone already set up under *Users*.

### Fixed

- **The SSO callback URL is spelled out in full** (#139). The field's placeholder was the complete `…/auth/oidc/callback`, but the input is too narrow to show the end of it, so it read as a recommendation to register the bare `/auth/oidc` path — and registering that causes the login to fail at the provider. The exact URL, built from the host you are using, is now shown under the field as selectable text where it cannot be clipped.

---

## [2.64.2] - 2026-10-15 - Declining two-factor auth no longer looks like unfinished setup (#138)

### Fixed

- **The readiness banner counted a recommendation as a requirement.** Reported by @tkkost: with two-factor auth deliberately not in use, Operations showed *"Environment readiness · 3 of 4 required"* and **Continue setup** permanently, so a considered decision looked like an install someone had abandoned half-done. The onboarding page labels that same step *"Recommended"*, so the banner was contradicting it. Readiness now counts the three foundations that genuinely are required — your administrator account, a connected Caddy, and a published service — and reaches a finished state without TOTP. The step is still listed, and the security recommendation still appears; neither claims the install is incomplete.
  - Worth knowing if you go looking: that counter was driven by **your own account's** TOTP, not the site-wide policy. Toggling the policy never moved it.
- **The "two-factor authentication is not required" recommendation can be dismissed.** Choosing not to require TOTP across the board is a legitimate decision, and a recommendation that cannot be acknowledged is just a permanent nag. There is now a **Dismiss** next to it, following the same pattern as the unused-certificates recommendation. Turning the policy on clears the dismissal, so switching it off again later raises the recommendation afresh rather than leaving it silently suppressed by a decision made months earlier.

### Notes

- Nothing about enforcement changed — this release only affects what the dashboard claims about your setup. If you require TOTP site-wide, it is still required.
- Simplified Chinese: the readiness count and body text are updated, and **Dismiss** is translated.

---

## [2.64.1] - 2026-10-15 - One two-factor policy setting instead of two (#138)

### Fixed

- **Settings › Security had two toggles for one policy.** *Require 2FA for all users* and *Require TOTP for all users* were separate settings whose descriptions said nearly the same thing, and reported by @tkkost as impossible to tell apart. They were: both sent a user without TOTP to the setup page, and the dashboard's security recommendation already treated them as interchangeable. There is now a single **Require two-factor authentication (TOTP) for everyone**.
  - **Nothing is switched off by the upgrade.** An install that had set only one of the pair still enforces the policy — both stored keys are honoured, and saving writes both, so downgrading to an earlier release keeps enforcing it too.
  - The two old toggles enforced the policy with *different* exclusion lists: the TOTP one would answer a session-authenticated `/api/` request with a redirect to an HTML page, while the 2FA one let it through. The surviving check keeps the wider list, so JSON callers get JSON.
  - They also used different checkbox conventions and one saved immediately while the other waited for **Save**. One toggle, one behaviour.
- **The per-user control was hard to find.** The user-menu entry is now **My two-factor authentication** rather than the ambiguous *Two-factor auth*, and the policy setting says in so many words that it is site-wide, that it enrols nobody, and that individual accounts are managed from that menu. @tkkost had reported TOTP as impossible to disable before finding this entry — the disable itself was working correctly all along.
- **The policy applies to the admin who turns it on**, which is easy to walk into: with no TOTP on your own account, saving it sends you to enrolment and you must finish before reaching Settings again, including to switch it back off. That was already true; the setting now warns before you save. The enrolment page stays reachable, so this strands nobody.

### Notes

- Simplified Chinese: the renamed user-menu entry is translated (*我的两步验证*). The new policy description is English until a translation lands.

---

## [2.64.0] - 2026-10-14 - Client certificate authentication (mTLS) on proxy hosts (discussion #137)

### Added

- **A proxy host can require a client certificate.** *Proxy Hosts → edit → Security* gains **Client certificate authentication (mTLS)**: a mode and a list of trusted CA certificate files. Caddy then asks the visitor's browser or client for a certificate during the TLS handshake and refuses the connection unless it checks out. The four modes are Caddy's own — *Require and verify* (the usual meaning of mTLS), *Verify if given* (optional certificate, validated when sent), and *Require* / *Request*, which accept any certificate the client offers for cases where something behind Caddy does the checking.
  - The trusted CA files are read **by Caddy, inside the Caddy container**, exactly like certificate files are — so the path is the one Caddy sees, and the file does not need mounting into CaddyUI.
  - Your backend reads the certificate through the usual placeholders. For EJBCA and friends, add `SSL_CLIENT_CERT: {http.request.tls.client.certificate_der_base64}` under *Custom headers* on the same page.
  - Verified end to end against Caddy 2.11.7 with a throwaway CA: no certificate is refused with *certificate required*, a certificate signed by the trusted CA gets through, and a self-signed one is refused with *unknown ca*.
- **A verifying mode with no trusted CA is refused at save time.** Caddy accepts that combination and then turns away every client, because there is nothing to verify against — the save now explains this instead, and suggests *Request* / *Require* for the no-verification case.
- **`client_auth_mode` and `client_auth_ca_files` on the REST API** (`/api/v1/proxy-hosts`), with the same validation. On `PATCH`, send `"client_auth_mode": "off"` to switch mTLS off — an empty string leaves it unchanged, as it does for every other field there.
- **Export to Caddyfile writes the `tls { client_auth { … } }` block.** Leaving it out would make an exported site look open to anyone.

### Fixed

- **An Advanced route carrying `tls { client_auth … }` no longer discards it in silence.** This is what prompted the discussion: Caddy keeps client authentication in the server's TLS connection policies, not in the route, and an Advanced route stores routes only — so the block vanished during import, the generated JSON contained the `reverse_proxy` headers but no `client_auth`, and the site came up serving everyone while looking configured. Importing such a block is now refused, naming the hostnames affected and pointing at the proxy-host setting above, which does reach Caddy.

### Notes

- Existing hosts are unaffected: the new mode defaults to off, so nothing starts asking for client certificates after the upgrade.
- Not to be confused with **Upstream mTLS Client Certificate / Key** further down the same form — those are Caddy presenting a certificate *to your backend*, the opposite direction. Both can be used at once.

---

## [2.63.2] - 2026-10-10 - IP allowlists work behind a load balancer (#129)

### Fixed

- **IP allowlists and blocklists now honour Settings › Security → Trusted proxy IPs/CIDRs.** Every IP check CaddyUI generates matched Caddy's `remote_ip`, which is always the address of the machine that connects to Caddy. Behind a load balancer, reverse proxy or CDN, that is the balancer, never the visitor, so an allowlist either let everyone in (balancer inside the list) or locked everyone out (balancer outside it), whatever the trusted-proxy setting said. The checks now use Caddy's `client_ip`:
  - **No trusted proxies configured:** `client_ip` is exactly the connection's address, so nothing changes and a forged `X-Forwarded-For` header is still ignored.
  - **Trusted proxies configured:** the visitor's real address is taken from `X-Forwarded-For` (or the configured *Client IP headers*), but only on connections that come from a trusted proxy.
  - This covers proxy-host and redirection allowlists, IP blocklists, *Block private IPs*, the global blocklist and the maintenance-mode bypass list. Verified on Caddy 2.11.7 through a load balancer: with the balancer trusted, an allowed visitor gets through, an outside visitor gets 403, and a forged header sent straight to Caddy is refused.
- The allowlist and trusted-proxy fields explain this, including that anything listed as a trusted proxy can claim any client address.

### Notes

- **Behind a load balancer?** Add its address under **Settings › Security → Trusted proxy IPs/CIDRs**. If it forwards TCP/TLS without HTTP (passthrough), it cannot pass the visitor's address in a header, and IP allowlists cannot tell visitors apart.
- `client_ip` needs **Caddy 2.7 or newer** (the `applegater/caddyui-caddy` image ships 2.11.7).

---

## [2.63.1] - 2026-10-10 - Simplified Chinese covers the Dashboard, Profile and Settings › General (#131–#135)

### Added

- **The Simplified Chinese (`zh-CN`) translation now covers everything on the catalog**, contributed again by @chongfenglaosiji in five pull requests: Settings › General (#131), the Settings navigation, post-apply checks and colour themes (#132), the Dashboard (#133), Profile (#134), and the health-dot tooltips and shared status words (#135). Every one of the 313 keys is translated, so these pages are fully Chinese with no English left over. The *Follow each browser* option was also reworded slightly. Thank you!

---

## [2.63.0] - 2026-10-10 - Dashboard, Profile and Settings › General can be translated (#128)

### Added

- **250 more interface strings are on the translation catalog**, so a translation can now cover the whole **Dashboard** (banners, server and route summary, traffic, system health, *Needs attention*, the fleet cards, recent activity and the proxy-host / advanced-route tables, including the health-dot tooltips drawn by its script), the whole **Profile** page (including its saved/error messages), the **Settings navigation** (every section's name and description, the page heading and the *Save … settings* button) and the full **Settings › General** page (general options, timezone and post-apply checks). English output is unchanged.
- **Messages built on the server can be translated too** — the Profile page's confirmations and errors are now looked up in the reader's language before the redirect.
- Shared status words (*Online*, *Offline*, *Enabled*, *Disabled*, …) have their own `status.*` keys, ready for the list pages to reuse.

### Notes

- Translations simply show English for the new keys until they are updated — nothing breaks in the meantime. The remaining Settings pages, the list pages and the forms follow in the next batches; the large proxy-host form comes last.
- A new test keeps the Settings navigation (defined in Go) and its English catalog text identical, and another renders the Dashboard, Profile and Settings › General pages in a second language.

---

## [2.62.2] - 2026-10-10 - The default language setting now takes effect

### Fixed

- **Settings → General → Default language did nothing for most people.** The language was chosen as: your own profile choice, then the **browser's** language, then the site default — and since every English-language browser matches the English catalog, the site default was never reached. Choosing Simplified Chinese as the default visibly changed nothing. The order is now: your own **Profile → Language** choice, then the **site default** when an administrator has set one, then the browser, then English. Leaving the default on *Follow each browser* keeps the old browser-based behaviour. The setting's help text says so (in English and Chinese).

---

## [2.62.1] - 2026-10-10 - Simplified Chinese (#130)

### Added

- **Simplified Chinese (`zh-CN`) interface translation**, contributed by @chongfenglaosiji (#130) — every key currently in the catalog: the navigation and its sections, the top bar and *Create* menu, the user menu, the command-palette search, the list-page titles and the language settings. Pick it under **Profile → Language**; browsers that ask for Chinese (`zh`, `zh-CN`, `zh-TW`, …) get it automatically. Parts of the interface not yet moved onto the catalog stay in English and will follow release by release. Thank you!

---

## [2.62.0] - 2026-10-09 - Interface languages: the localization plumbing (#128)

Requested by @chongfenglaosiji, who has offered to translate CaddyUI into Simplified Chinese.

### Added

- **CaddyUI can be shown in other languages.** Translations are flat JSON catalogs in `web/i18n/` — one per language, named by its code (`en.json`, `zh-CN.json`, …) and embedded in the binary — with stable dotted keys such as `nav.proxy_hosts`. **English is the source of truth and the fallback**: any key a translation lacks (or leaves empty) shows in English, so a partial translation never breaks a page, and a key missing everywhere shows as itself rather than blank. Texts can carry named placeholders like `{count}`.
- **Each person chooses their own language** under **Profile → Language**, available to every role; the default is *Use my browser's language*. Otherwise the browser's `Accept-Language` decides (a related variant such as `zh-TW` or plain `zh` uses the closest available catalog), then **Settings → General → Default language**, then English. Only languages that have a catalog can be chosen. The page's `<html lang>` follows the choice.
- **Templates and scripts share one catalog**: templates use `{{t $ "key"}}`, and keys starting with `js.` reach the browser as `window.CADDYUI_I18N` with a small `caddyuiT(key, vars)` helper.
- **Guard rails, as tests:** every key a template or script uses must exist in `en.json`, and every translation may only use English's keys and must keep the same placeholders — so a typo or drift fails the build instead of showing a raw key.
- **First strings on the catalog:** the navigation and its section titles, the top bar, the *Create* menu, the user menu, the command-palette search, the list-page titles for proxy hosts, redirections, advanced routes and certificates, and the new language settings. English output is unchanged. The rest of the interface moves onto keys over the next releases, the large proxy-host form last.
- **[docs/TRANSLATING.md](docs/TRANSLATING.md)** explains the format and how to send a translation as a data-only pull request.

### Notes

- This release ships English only; the first translation (Simplified Chinese) is coming from the community. New column `users.locale` and setting `default_locale` are created automatically.

---

## [2.61.3] - 2026-10-09 - Security: a wildcard host could bypass a specific host's IP allowlist (#129)

Reported by @hieronymousch: after upgrading, sites with an IP allowlist accepted every client, and attaching a middleware profile made no difference.

### Security

- **A wildcard proxy host could take over a more specific host's traffic, skipping its IP allowlist and every other protection on that host's route.** Caddy runs the first route that matches a request. CaddyUI emitted host routes in list order — manual sort order, then newest first — so a wildcard host such as `*.example.com` created *after* `app.example.com` came first, and requests for `app.example.com` were served by the wildcard's route. Everything configured on `app.example.com` itself was then skipped: its **IP allowlist**, Basic Auth, forward auth, the middleware profile attached to it and its WAF. Reproduced on a real Caddy: a client outside `app.example.com`'s allowlist got `200` instead of `403`.
- **Fix:** host routes are now ordered by specificity, the way Caddy's own Caddyfile does it: exact hostnames before wildcards, more specific wildcards (`*.a.example.com`) before broader ones (`*.example.com`), and a path-scoped route before the same host's catch-all. A route that also carries a wildcard counts as a wildcard route. Applied to the HTTPS server, the plain-HTTP server (where a forced host's HTTPS redirect now always beats a wildcard host) and the managed wildcard-certificate routes. Only routes that match on hostnames move, and only among themselves: global maintenance, an Advanced route without a host matcher and the fallback keep their exact positions, and the manual order still decides between routes that are equally specific. After the fix the same request gets `403`, and other names still reach the wildcard host.
- **Upgrade if you have both wildcard and specific proxy hosts**, especially when the specific ones rely on an IP allowlist, Basic Auth, forward auth or a WAF profile. The fix applies on the next sync (a restart with sync-on-start, or any save).

---

## [2.61.2] - 2026-10-08 - Certificate export: a permission problem is reported as one (discussion #127)

Reported by @devacc337: *Export failed — Caddy has not stored a certificate for \*.domain.com yet (looked in /caddy-data)*, with the certificate plainly present in the volume.

### Fixed

- **A permission error was reported as a missing certificate.** Caddy keeps its data directory private to the user it runs as — mode `0700`, owned by root in the official image — while the CaddyUI container runs as an unprivileged user (uid 10001), so it could not even list `caddy/certificates`. The lookup swallowed that "permission denied" and fell through to *"Caddy has not stored a certificate … yet"* (with `looked in /caddy-data` and no sign of the `certificates` directory — the tell-tale), sending people to look for a certificate that was sitting right there. Reproduced as uid 10001 against a root-only tree; the same lookup succeeds as root. The error now says what is wrong: *CaddyUI is not allowed to read Caddy's certificate storage (permission denied on …), CaddyUI runs as uid N — run the caddyui container as that user, with the official images `user: "0:0"`, the data volume can stay read-only.* A certificate that really is missing still reports as missing. The same lookup serves *Sync from current* for shared managed certificates, which gets the clearer message too.
- **Export-directory write failures get the same treatment.** A permission error creating or writing the export directory (a fresh Docker volume is root-owned, and CaddyUI runs unprivileged) now says CaddyUI is not allowed to write there and how to fix it.

### Docs

- To use **Export to a directory**, run the `caddyui` service as root — `user: "0:0"` — so it can read Caddy's private data volume (mount it read-only) and write to a fresh export volume. Added to the example `docker-compose.yml` (commented, next to the export mounts), the Data directory help on Caddy Fleet → edit server, and the Documentation page.

---

## [2.61.1] - 2026-10-08 - The Caddy `command` in the example compose files works now (#7)

Reported again on #7 by @devacc337.

### Fixed

- **The example `command` for the Caddy container crashed it.** The snippet added for #7 (`command: >- mkdir -p /config/caddy; [ -f … ] || echo '{}' > …; exec caddy run …`) is not run through a shell, so Compose started `mkdir` on its own and the container exited immediately with code 0 — with `restart: unless-stopped`, a restart loop, and Caddy never started. (Reproduced with `docker compose` on a clean volume.) It is now `command: [/bin/sh, -c, "…"]`, which seeds an empty `{}` `autosave.json` on first boot and leaves an existing one alone, then resumes from it; the same container starts and resumes normally. Fixed in `docker-compose.yml`, the README (both copies), `DOCKERHUB.md` and `docs/dockerhub.md`.
- **If you copied the old snippet** since it was published, replace the `command:` block of your `caddy` service with the new one and run `docker compose up -d --force-recreate caddy`. Setups that mount their own `autosave.json`, or that never used this snippet, are unaffected.
- The README note now explains why the shell wrapper is needed. No application code changed.

---

## [2.61.0] - 2026-10-07 - Coraza WAF in middleware profiles, and Layer4 on a shared port (#126)

### Added

- **Coraza web application firewall in middleware profiles.** A profile can now enable [Coraza](https://coraza.io) with the OWASP Core Rule Set for every host that uses it: **Detection only** (logs what it would block — visible under Server Logs — and blocks nothing; the recommended first step) or **Block** (answers 403), a **paranoia level** from 1 to 4, a switch for the Core Rule Set itself, and **custom SecLang directives** applied last (for example `SecRuleRemoveById 942100` to silence one rule). The WAF runs first in the host's route, ahead of redirects, forward auth and the upstream, and is added when the config is built — the host row never stores it, and detaching the profile removes it. Verified on a real Coraza build of Caddy 2.11.7: SQL injection and XSS probes got `403` in Block mode, passed (and were logged) in Detection mode, and a host without the profile was untouched. Hosts that share a profile share one rule set (memory stayed flat from 1 to 10 hosts).
- **`applegater/caddyui-caddy` now includes the Coraza module** (`github.com/corazawaf/coraza-caddy/v2` v2.6.x, `http.handlers.waf`) alongside the DNS providers, CrowdSec bouncer, rate limiting and `caddy-l4`. The image is about 5 MB larger. Existing installs keep working unchanged; **to use the WAF, pull the new image and recreate your Caddy** (the module only exists in the new build, so that is a brief restart of Caddy itself).
- **A Caddy without the module is refused up front.** Saving a WAF profile, editing one that is in use, or attaching one to a host first asks every affected server's Caddy whether it has the module (through `/adapt`, which applies nothing) and names the ones that do not, instead of letting Caddy reject that server's entire config and block every later sync. If a rejection still happens, the error now says what to do.
- **Layer4 on a shared port (#126).** A Layer4 proxy can ride a port that is already in use instead of binding its own — for example SSH for `ssh.example.com` over `:443` beside normal HTTPS. Pick *Share the HTTPS / HTTP port* on the Layer4 proxy form, then what to take: connections with given **TLS SNI** names (HTTPS port) or **HTTP hostnames** (HTTP port), or an **SSH**, **RDP** or **PostgreSQL** connection. CaddyUI writes a `caddy-l4` **listener wrapper** on the HTTPS (`srv0`) or HTTP (`caddyui_http`) server; everything that matches no shared proxy carries on to Caddy's normal TLS and HTTP handling. An SNI route can pass the TLS connection through to the upstream (default) or terminate TLS in Caddy and send plain TCP. TCP only — wrapping UDP is not offered. Shared proxies deploy to fleet targets, follow automatic deployment targets and the node-local switch like any other Layer4 proxy.

### Changed

- The wrapper is written in the order Caddy needs: any wrapper you configured yourself (PROXY protocol, for example) first, then CaddyUI's layer4 wrapper, then an explicit `tls` wrapper. Found on a real Caddy: with only the layer4 wrapper listed Caddy applies TLS *first*, so the matchers saw decrypted garbage. CaddyUI only ever replaces or removes the layer4 wrapper it wrote itself; a layer4 wrapper set any other way is left alone.
- The Layer4 form's error for ports 80/443 now points at sharing.
- `Client.Validate`'s documentation was wrong: Caddy ignores `validate_only`, so a config it accepts is also applied. The comment now says so; behaviour is unchanged.

### Notes

- Terminating TLS for a shared SNI route needs a certificate Caddy already holds for that hostname (a proxy host or managed certificate for the same name).
- The `caddy-l4` wrapper makes Caddy log `tls is enabled, but listener wrapper returns a connection that doesn't implement connectionStater` once per connection; HTTPS and HTTP/2 were unaffected in testing.
- Profiles cannot yet be set through the REST API.

---

## [2.60.0] - 2026-10-07 - Middleware profiles (#124) and a configurable fallback status (#123)

Two features requested by @kernaxis (#124, also filed as #125) and @tkkost (#123).

### Added

- **Middleware profiles** — a new admin-only **Middleware Profiles** page. A profile bundles HTTP policy that many hosts share:
  - **Security headers** — the standard bundle (HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy) plus X-Frame-Options, Referrer-Policy, Permissions-Policy and Content-Security-Policy values.
  - **Forward auth** — auth URL, method, copied response headers, header prefix and skip paths (works with the v2.59.5 generator).
  - **IP restrictions** — an allowlist and a blocklist (IP addresses or CIDR ranges, IPv6 included).
  - **Extra headers** — request and response header maps.
  Pick a profile on a proxy host (the **Middleware profile** selector; step 3 of the guided publish flow, always visible in the advanced editor). **A value set on the host itself wins** over the profile; empty host fields inherit it; forward auth is taken as one unit (a host with its own auth URL keeps only its own settings); the two header maps merge by name with the host winning. The profile is applied when the Caddy config is built — **the host row is never rewritten**, so detaching a profile restores exactly what the host had.
- **Editing a profile re-syncs every server that has a host using it**, so a change reaches Caddy without re-saving each host. Profiles are global to the controller, so hosts on different fleet servers share one definition; a host deployed to a fleet target carries its profile with it, and changing or removing it on the source updates the copy.
- A profile that is still attached to hosts **cannot be deleted** (the page says how many); deleting a host releases it. Cloning a host keeps its profile. Profile names are unique; entries are validated on save (URLs, CIDRs, header names and values).
- **Configurable fallback status** — **Settings → General → Fallback status code** (`400`–`599`, default `404`, blank = default). It is answered for a request that matches no proxy host, redirection or Advanced Route, on the HTTP **and** HTTPS servers and on the managed wildcard-certificate route, so every kind of unknown host behaves the same. *Custom 404 page HTML* is renamed **Custom fallback page HTML** and is sent with the chosen status (the stored setting is unchanged, so existing pages keep working).

### Notes

- Profiles are managed by administrators; any account that can edit a host can attach one. For a non-admin's host, the normal upstream guard still applies to the resulting route (for example a profile's forward-auth upstream may not point at a blocked address).
- Not part of this first version: WAF / Coraza (needs a Caddy module that the published image does not include), and setting a profile through the REST API (UI only).
- New tables `middleware_profiles` and `proxy_host_profiles` (created automatically on SQLite and MariaDB); nothing changes for a host until you attach a profile.

---

## [2.59.5] - 2026-10-07 - Forward Auth works now: `unknown module: http.handlers.forward_auth` (#124, #125)

Reported by @kernaxis while asking for reusable middleware profiles (#124, duplicated as #125): saving a Proxy Host with a Forward Auth URL failed with `unknown module: http.handlers.forward_auth`.

### Fixed

- **Forward Auth never worked.** `forward_auth` is a Caddyfile *directive*, not a JSON handler module, and CaddyUI has emitted `{"handler":"forward_auth"}` since v2.9.27, so Caddy rejected the whole config for any host that used it. CaddyUI now generates exactly what the directive expands to (checked against Caddy's own `/adapt` output): a `reverse_proxy` to the auth service that rewrites the method and URI, passes `X-Forwarded-Method` / `X-Forwarded-Uri` and the original `Host`, and — on a 2xx answer only — copies the configured response headers onto the request that continues to the real upstream. A non-2xx answer (401/403/redirect to a login page) is relayed to the client by reverse_proxy's own behaviour.
- **Copied headers cannot be spoofed.** Each copied header is deleted from the incoming request before the auth service's value is applied, and is only set when the auth service actually sent it, so a client can never supply `X-Authentik-Username` (or any other copied header) itself.
- The existing options now do what their labels say: *Forward Auth Method*, *Copy auth headers*, *Headers prefix* (applied to the header name placed on the upstream request) and *Skip paths*.
- The Forward Auth URL is validated when you save: it must be `http://` or `https://` with a host (for example `http://authentik:9000/outpost.goauthentik.io/auth/caddy`). If a stored URL is ever unusable, the host answers `503` instead of being served without authentication (fail-closed).
- Because the auth service is now a real upstream, a non-admin account can no longer point Forward Auth at an address the upstream guard blocks (loopback, link-local/metadata, the Caddy admin API).
- Verified end to end on a real Caddy 2.11 with a fake auth service: no cookie → `401` with the auth service's body; valid cookie → `200` and the upstream receives the copied header; a client-supplied copy of the header without valid auth → `401`; a skipped path reaches the upstream without an auth call; a prefix renames the copied header.

### Notes

- Upgrading fixes existing hosts on the next sync (restart with sync-on-start, or any save).
- Reusable Forward Auth / middleware profiles (#124) are a feature request and are tracked for the next feature release.

---

## [2.59.4] - 2026-10-07 - Unknown hosts get a 404 instead of an empty 200 (#123)

Reported by @tkkost: a request for a hostname that matches no Proxy Host, Redirection or Advanced Route got an empty `200 OK` over HTTP, while hosts under a managed wildcard certificate got a 404 over HTTPS.

### Fixed

- **Requests that match no host now always get `404 Not Found`, on both the HTTP (`:80`) and HTTPS (`:443`) server.** CaddyUI only generated a fallback route when custom 404 page HTML had been saved in Settings; otherwise Caddy's default for "no route matched" — an empty 200 — applied (reproduced on a real Caddy 2.11: unknown host → `200`, `Content-Length: 0`, on both listeners; the HTTPS 404 reported came from the managed-certificate route, which exists only on `:443` for the wildcard's own hosts). The fallback is now generated whenever the server has routes: the custom HTML when configured (unchanged: status 404), otherwise Caddy's error handler, which shows CaddyUI's branded 404 page on HTTPS and a plain empty 404 on `:80`.
- The fallback is always the **last** route. On `:80` it sits after the HTTPS-redirect route, so a Force-SSL host is still redirected rather than answered with the 404 — checked on a real Caddy together with an unknown host and a normal proxied host.
- A server with no routes at all is left alone as before: no fallback is added and CaddyUI does not take over an empty listener.

### Notes

- This is a visible behaviour change: anything that relied on `http://<server-ip>/` or an unknown hostname answering `200` (an uptime check pointed at the bare IP, for example) now sees `404`. Point such checks at a real host, or add a host for them.
- A configurable fallback status code and a generalised "custom fallback page" are tracked separately for the next feature release.

---

## [2.59.3] - 2026-10-07 - HTTP-only Advanced routes stay off HTTPS, and failed delete calls fixed (#121)

Reported by @tkkost: an Advanced Route written as `http://127.0.0.1 { respond /health "OK" 200 }` was also generated on the HTTPS listener, so Caddy served it over HTTPS and issued an internal certificate for `127.0.0.1`, which then showed up as a "Direct certificate" in the certificates view.

### Fixed

- **A route written with explicit `http://` addresses is now generated only on the plain `:80` server.** v2.58 stopped such a route from asking for a certificate or forcing HTTPS on save, but CaddyUI still copied it onto `:443` (every non-forced Advanced Route goes on both listeners). The HTTPS side — its routes, certificate skip list and DNS-01 certificate policies — now leaves them out, so the route is not reachable over HTTPS and Caddy no longer issues a certificate for its host. This is applied when the config is built, so existing routes are corrected by the next sync (a restart with sync-on-start, or any save) with no migration. Verified on a real Caddy: the route appears on `caddyui_http` only and no TLS policy mentions the host.
- An `http://` route that an older save left with **Force SSL** on is no longer turned into a redirect to HTTPS on `:80`; it is served as written.
- **Three delete calls to Caddy's admin API were sent to `/config/config/...`**, which real Caddy answers with HTTP 500 ("invalid traversal path"). They were the removal of CaddyUI's `:80` server when no `:80` routes remain, the removal of a stale Advanced-route server that has its own port, and clearing the HTTP/3 restriction when it is switched off. Depending on the call that failed a sync or was silently skipped. Fixed once, in the client, which now accepts the path with or without the leading `/config`.

### Notes

- If one Advanced Route's Caddyfile mixes `http://` and `https://` (or plain) site addresses it is not treated as HTTP-only and stays on both listeners; put the `http://` sites in their own route.
- A certificate Caddy already issued for such a host stays in Caddy's storage (and in the certificates view) until it is removed or expires; no new ones are requested.

---

## [2.59.2] - 2026-10-06 - Code-scanning clean-up (no behaviour change)

### Security

- Two CodeQL `go/clear-text-logging` alerts (high) are closed. Two log lines — the import path skipping a proxy host the non-admin upstream guard refuses, and the sync-time tenant route guard skipping a non-admin-owned route — included a reason string that is derived from a generated route, and CodeQL traced a proxy host's API-key value into it. The reasons only ever contained handler names, upstream addresses or placeholder text, never the stored key, so nothing was leaked; but they no longer appear in the log. The log now says the route was refused and names the resource; the full reason is still shown as a form error when the owner saves the resource. No behaviour change.

---

## [2.59.1] - 2026-10-06 - Deleting the last resource now clears the live Caddy (#120)

Reported by @tkkost right after v2.59.0: when deletion propagation removed the **last** host from a target, the resource disappeared from CaddyUI but its route stayed live in that Caddy.

### Fixed

- **The last proxy host, redirection or advanced route on a server was never removed from the live Caddy.** CaddyUI refuses to push a configuration when it holds no entries for a server (so a fresh or wiped database can never blank a live Caddy), and that guard also swallowed the sync after an explicit deletion — the database was empty, Caddy kept serving the old route. Reproduced on a real Caddy 2: after deleting the only host, a normal sync left both routes live. Deletions now sync with an explicit "empty is intended" switch, so the live config converges to the database. This applies to the target of a **propagated deletion** (v2.59.0) and equally to deleting the last resource by hand — the delete buttons, the bulk-delete actions and the REST API.
- The guard itself is unchanged: ordinary syncs (startup sync, auto-sync, any save) still refuse to push when there are no entries, and a regression test keeps it that way.
- The server form no longer says a target left empty keeps its last live routes.

---

## [2.59.0] - 2026-10-06 - Opt-in deletion propagation to automatic deployment targets (#120)

Requested by @tkkost as a follow-up to v2.57.0: let the source server act as the desired state for its **Automatic deployment targets**, deletions included.

### Added

- **Propagate deletions to automatic deployment targets** — a checkbox in the *Automatic deployment targets* section of a Caddy Fleet entry (**off by default**; nothing changes until an administrator ticks it). When on, deleting a **proxy host**, **redirection**, **advanced route** or **Layer4 proxy** on that server deletes the paired copies CaddyUI previously deployed from it to its automatic targets. This covers the single-delete button, the bulk-delete actions and the REST API.
- **It deletes only what it deployed.** Target-local resources, rows created independently on a target (that were never paired), copies on one-off **Also deploy to** servers that are not automatic targets, and a target row that another source resource is still paired with are all left alone. The deletion removes the copy from the target the same way deleting it there by hand would (including its managed DNS record) and then re-syncs that target's Caddy.
- **Unreachable targets converge later.** If a target's Caddy can't be reached (or its sync is held), the deletion is kept as a *pending deletion* — the pairing is not forgotten — and retried every minute in the background until the target has converged. Pending deletions are listed on the source server's edit page with the attempt count and last error, **Retry now**, and **Discard** (admin-only; for a target that is gone for good). They are also recorded in the Activity Log.
- New table `fleet_pending_deletions` and column `caddy_servers.propagate_deletions` (created automatically on SQLite and MariaDB); deleting a server drops its pending entries.

### Changed

- Deleting a source resource now always forgets that resource's pairings (previously they lingered, so a reused row ID could inherit one), whether or not propagation is on. The Layer4 delete confirmation only says "copies were not removed" when propagation is off.

### Notes

- A copy that was *adopted* by an earlier deployment (a target row with the same identity that the deployment then overwrote) counts as paired and is deleted too.
- Certificates keep their own per-certificate targets and are not part of this.
- As with any CaddyUI sync, a target left with **no** hosts at all is not pushed an empty config, so its last live routes stay until something else is configured there.

---

## [2.58.0] - 2026-10-06 - Layer4 Proxies: a dedicated section for TCP/UDP proxies (#122)

Suggested and thoroughly tested by @tkkost. Until now Layer4 meant pasting a raw `layer4 { ... }` block into a server's edit form. Layer4 proxies are now first-class resources, managed like Proxy Hosts.

### Added

- **Layer4 Proxies** (new sidebar entry, admin-only). Each proxy has a **name**, **protocol** (TCP or UDP), **listen address** (optional) and **port**, **upstream host** and **port**, an **enabled** switch, a **node-local** switch and notes. CaddyUI generates the `caddy-l4` configuration (`apps.layer4.servers.caddyui_l4_<id>`) and pushes it to the server selected in the top bar; per-proxy create, edit, enable/disable and delete. A Caddy that lacks the `caddy-l4` module rejects the config at validation time, so a proxy it cannot run is never saved — use `applegater/caddyui-caddy`, which includes the module.
- **Fleet behaviour like Proxy Hosts.** A saved proxy (and a quick enable/disable) is mirrored to the source server's **Automatic deployment targets** plus any one-off **Also deploy to** picks. A **node-local** proxy never leaves its server. Copies are idempotent and tracked in the same mapping table as hosts; a target that already has a proxy on the same protocol and listen socket adopts it instead of duplicating. **Sync from current** now carries Layer4 proxies too. As with hosts, **deleting a proxy does not delete its copies** on other servers.
- Safety checks: ports 80, 443 and 2019 are refused (they belong to Caddy), the same protocol + socket cannot be used twice on a server, hostnames are validated, and `{env.}` / `{file.}` style placeholders are not accepted as upstreams. TCP and UDP can share a port number.

### Compatibility

- The raw **Layer4 app** Caddyfile editor is unchanged and stays under **Caddy Fleet → edit server** (the new page links to it as the Advanced / raw mode). Both feed the same `apps.layer4`: CaddyUI merges the managed `caddyui_l4_*` servers into whatever the raw block produces, so existing raw configurations keep working untouched.
- Removing the last proxy (or disabling every one) on a server clears the generated servers from Caddy on the next sync.
- New table `layer4_proxies` (created automatically on SQLite and MariaDB); deleting a server also deletes its proxies.

### Fixed

- The test fixture for the Caddy admin API matched the layer4 `DELETE` on the wrong path, so clearing `apps.layer4` was never exercised; the real path is now covered.

---

## [2.57.1] - 2026-10-06 - Security hardening release, Caddy 2.11.7, and #121

A full security audit — independent reviews of authentication and authorization, of injection / SSRF / file access, and of secrets and data exposure, plus a manual review of the paths that turn user input into Caddy config — found a number of access-control and isolation gaps. **None was externally reported**; each was reproduced against the real router before being fixed, and every fix ships with a regression test that fails on the previous code. Most of them need a signed-in account below admin, so a single-operator install with no extra users is much less exposed than a multi-user one — but anyone running **user** or **view** accounts should upgrade. Admin behaviour is unchanged.

### Security

**Access control**

- **Any role could read the live Caddy config, which contains certificate private keys and DNS API tokens.** `/caddy-config`, Import from Caddy (`/import`) and the snapshot list / download sat in the read-for-any-role group, so a read-only viewer could read every uploaded certificate's private key and the DNS provider tokens. They, with **snapshot upload / restore / delete** and the auto-snapshot setting (a customer-level user could upload arbitrary JSON and restore it to take over Caddy) and the Porkbun certificate import (which fetched private keys for any domain on the admin's Porkbun account), are now **admin-only**.
- **A customer-level `user` account could download the whole database** (`/backup`: password hashes, TOTP secrets, every stored credential). It sat in the `requireWrite` group, which blocks only read-only viewers. Now admin-only.
- **`GET /api/v1/certificates` returned `key_pem` for every shared certificate to every role**, including read-only API tokens. Private keys and file paths are now returned only to a browser session or full-scope token of someone who can manage that certificate.
- **Missing per-row ownership checks** on the single-host export (`export.json` / `export.caddyfile`, which carry upstream basic-auth and API-key secrets), maintenance toggle, health page and expectation runner, and on certificate inspect. Any account could read or change another tenant's host by ID.
- **API token scope was enforced only inside one route group**, so a `proxy_write` token could create a full-scope token, create an admin account and change settings. Scope is now enforced for every route, and API tokens cannot manage API tokens.
- **A customer's fleet copy could overwrite another tenant's (or the admin's) host on a target server** by saving a host with the same domain and ticking *Also deploy to* — it adopted the unrelated row and reset its owner. A copy of a tenant-owned row now only updates the row CaddyUI created for it. Certificate export to a directory, certificate source-push and copying certificates between servers are admin-only.
- **REST create/update and the JSON import skipped the duplicate-domain check** the UI enforces (a duplicate sorts first and hijacks the existing host's traffic). The import also trusted uploaded DNS record / zone / certificate ids — a crafted record id made deleting the host delete that DNS record with the admin's credentials. A non-admin can no longer reference another tenant's private certificate id.
- Low-privilege roles saw other tenants' data: live traffic and its stream, the activity log and its CSV, the dashboard's recently-edited widget, every node's admin URL (`/api/v1/servers`) and the upstream list. All are now scoped to what the user may see. Helper endpoints that fetch or adapt user-chosen input (`test-upstream`, `preview`, `validate`) and the AI chat (which spends the admin's LLM key) now need a write-capable account.

**Config injection by non-admin users (the "tenant route guard")**

- **`{env.NAME}` and `{file./path}` in any tenant-controlled string are expanded by Caddy at request time** (verified on a real Caddy 2.11): a custom header, redirect target or static-response body could serve the Caddy process's environment — the shipped compose puts the DNS API token there — or any file the Caddy container can read, including its certificate storage. Caddyfile `{$ENV}` does the same while adapting, and an `import /path` reads files (a parse error echoes its first token).
- Existing guards covered individual fields on individual paths, and each audit found another miss (Advanced routes, additional upstream rules, forward-proxy / forward-auth URLs, the redirection advanced JSON). A single guard now inspects the **generated Caddy route** for every non-admin-owned resource, at save time (clear error) and again when the config is built (enforcement for rows already stored, or saved by any path — UI, REST, import, AI tool, clone): blocked upstreams, `file_server` / `templates` / `acme_server`, dynamic upstreams and process-reading placeholders are refused or neutralised. Caddyfile text from a non-admin is refused *before* it is sent to Caddy. The upstream guard also now understands `tcp/` prefixes, unix sockets, placeholders and integer / hex IP forms, blocks more cloud-metadata addresses, and treats **every registered node's** admin API as off limits, not just the primary's.
- CaddyUI's own probes build URLs from a host's first domain and a custom health check: a customer could set the domain to `10.8.0.2:2019` with a custom `POST` check and have CaddyUI send it to that address every minute. Non-admin domains must now be plain hostnames, custom checks are GET / HEAD only, and the direct upstream probe no longer follows redirects.

**Authentication**

- **The login lockout never fired**: it counted a column the failed-login row doesn't write to. `max_login_attempts` now works. Wrong two-factor codes are limited (5 per login attempt, and an account with 10 recent failures cannot start a new second-factor step — keyed on the account, so a shared proxy address cannot lock everyone out).
- A password change or reset now signs the account out everywhere (the profile change keeps only the current browser); disabling 2FA or regenerating backup codes needs the current password; first-run setup is serialized (two simultaneous requests could create two admins) and enforces the 8-character minimum server-side.
- Password-reset and invitation links were built from the request's `Host` header, so an unauthenticated request with a forged Host got a working reset link mailed to the victim. Links now use **`CADDYUI_PUBLIC_URL`**, else your OIDC redirect URL's origin; set it to close this completely.

**Data exposure, hygiene and stability**

- The request log no longer records query strings (reset and invite tokens, a newly created API token, pending 2FA tokens and the OIDC code all travel there); webhook / ntfy URLs and `CADDY_ADMIN_URL` passwords are redacted from other log lines. CSV exports neutralise spreadsheet formulas. Server data written into `innerHTML` is escaped (certificate names and upstream addresses are tenant-controlled). LIKE wildcards in host matching are escaped (a host of `*.%` matched everything). New password hashes use bcrypt cost 12, as `SECURITY.md` always said (existing hashes keep working).
- **`syncCaddy` swapped a shared client for its whole duration**, so concurrent syncs of different servers pushed each other's routes — certificate keys and basic-auth hashes included — to the wrong node (52 and 72 cross-pushes in 40 iterations in a reproduction). Syncs are now serialized.

### Fixed

- **An explicit `http://` Advanced route no longer needs a certificate or an HTTPS wait** ([issue #121](https://github.com/X4Applegate/caddyui/issues/121)): a route written as `http://127.0.0.1 { … }` now drops its certificate and Force SSL on save, skips the "deploying" page that waited for an ACME certificate that never comes, and the form disables both controls with an explanation. Reported by @tkkost.

### Changed

- Bundled **Caddy 2.11.7** (2.11.6 carries security fixes — a `forward_auth` / `reverse_proxy` upstream-connection mix-up (GHSA-6365-7ppr-5r92), path canonicalisation for `handle_path` / `uri strip_*`, `path_regexp` backslash normalisation — and 2.11.7 fixes regressions from 2.11.6). **Go toolchain 1.26.8**, `go-jose` 4.1.5 and other dependency updates; `govulncheck` finds no affected vulnerabilities. If you run your own Caddy, update it too — the image you pull for CaddyUI's Caddy is rebuilt with these.

### Upgrade notes

- **Non-admin accounts:** routes that use `{env.…}` / `{file.…}` placeholders, `file_server`, or an internal upstream are no longer deployed (the save is refused with a reason; an already-stored route is skipped or neutralised at sync and logged as `route skipped`). Read-only accounts lose snapshots, the live config view and the AI chat; user accounts lose the pages listed above. Admins are unaffected.
- Set `CADDYUI_PUBLIC_URL` if you use password reset or invitations.
- Passwords are re-hashed at cost 12 only when next changed.

### Not addressed here (tracked)

Admin-reachable and hardening items found by the same audit and deliberately left for a follow-up: the Tailwind CDN script on authenticated pages (and the `unsafe-inline` / `unsafe-eval` policy that follows from it); the unauthenticated log-ingest TCP listener on `:9019` (documented as relying on network isolation); DNS-rebinding of upstream host names (the guard is config-time); OIDC account linking by verified email only (no `iss`+`sub` binding or PKCE); upstream TLS verification being off by default for `https://` upstreams; the SMTP STARTTLS downgrade; rate limiting on `/forgot-password`; request-body size limits on JSON endpoints; an optional first-run setup token; per-tenant isolation of the post-sync "expectations" auto-rollback (one tenant's failing check can roll back the whole server's config); and AI-chat error bodies being read unbounded.

---

## [2.57.0] - 2026-10-06 - Automatic deployment targets for Caddy Fleet servers

### Added

- **Persistent default deployment targets** ([issue #120](https://github.com/X4Applegate/caddyui/issues/120)): the per-save **Also deploy to** picker only applied to the save it was ticked on, so a fleet where one Caddy is the configuration source for a fixed set of edge nodes had to re-select the same servers on every create and edit. A Caddy Fleet server's edit form now has an **Automatic deployment targets** section: tick the servers it feeds, and every proxy host, redirection and advanced route created or edited on that server in the web UI — by any user who can save there — is deployed to them on save. It uses exactly the same per-resource deployment as **Also deploy to** — idempotent, hostname changes stay attached to the right copy through the durable source-to-target mapping, target DNS records and custom certificate selections remain server-specific, and a managed wildcard certificate definition that covers the host travels with it — so nothing new has to be learned about how a deployment behaves. On the resource forms the targets appear as always-on rows labelled *default*; the **Also deploy to** picker stays available for one-off extra targets, and marking a resource **node-local** is the per-resource opt-out. Independent of the Layer4 **Also copy to** picker on the same server form, which has its own field. **Off by default and fully additive:** every existing server starts with no targets, so nothing deploys anywhere new until an operator picks some. Deleting a server also removes it from every other server's target list, so a reused ID can never start receiving another server's resources. **Deliberately not included:** deleting a resource does not delete its copies on the targets (propagating deletions is destructive, so it is left for an explicit opt-in); quick enable/disable toggles, bulk actions, Caddyfile and JSON import, and the REST API do not deploy; certificates keep their own per-certificate targets; and resources that already exist are deployed the next time they are saved — for a one-time bulk copy use **Sync from current** on the target. Deployment still happens as part of the save, exactly like **Also deploy to**, so a target that is unreachable can delay a save by up to ~10 seconds (the failure is recorded in the Activity Log); targets run one way, from the source to its edge nodes — a server that already deploys to this one cannot be added as its target, so two servers can never overwrite each other. Regression tests drive the real create and edit handlers for proxy hosts, redirections and advanced routes. Requested by @tkkost.

---

## [2.56.4] - 2026-10-06 - Fix: proxy host Advanced config could not import CADDYFILE_PATH snippets

### Fixed

- **`import <snippet>` in a proxy host's Advanced config was rejected with `File to import not found`** ([issue #119](https://github.com/X4Applegate/caddyui/issues/119)): snippet definitions — `(my_snippet) { ... }` — in the Caddyfile mounted at `CADDYFILE_PATH` were auto-loaded for Advanced routes and the Caddyfile paste importer, but a proxy host's own **Advanced config** was adapted without them, so a valid snippet in the mounted file could not be imported there and the save was refused with Caddy's error. All three paths now share a single snippet loader, so they can't drift apart again. As before, only `(name) { ... }` blocks are taken from the file — never its global options or site blocks — and a snippet the text defines itself wins over the mounted one. The `CADDYFILE_PATH` rows in the README and Docker Hub docs now describe this instead of calling it a paste-import reference only. Regression tests added (they fail without the fix, with the exact error from the report) and the fix was also confirmed against a real Caddy 2.11.4. Reported by @kernaxis.

---

## [2.56.3] - 2026-10-05 - Multi-arch Docker images (linux/amd64 + linux/arm64)

### Changed

- **`applegater/caddyui` and `applegater/caddyui-caddy` are now published as multi-arch images** ([issue #115](https://github.com/X4Applegate/caddyui/issues/115) follow-up): every tag (`:vX.Y.Z`, `:stable`, `:latest`) is now a manifest list covering `linux/amd64` and `linux/arm64`, so `docker pull` on an arm64 host (Raspberry Pi, Ampere, Graviton, Apple Silicon) no longer fails with `no matching manifest for linux/arm64`. Previously only the GitHub release archives had an arm64 build; the Docker images were amd64-only, which blocked arm64 edge nodes in a fleet from running the container at all. The `Dockerfile` and `Dockerfile.caddy` now build on the builder's native platform and cross-compile for the target (`GOOS`/`GOARCH`), so no QEMU emulation is involved and one `docker buildx build --platform linux/amd64,linux/arm64` produces both. The CaddyUI `Dockerfile` now also runs `go test ./web/` before compiling, so a builder that drops embedded `web/static/` assets fails the image build instead of shipping a UI that 404s on its font and stylesheet (issue #37). The old note that multi-arch builds were blocked by a BuildKit embed bug no longer reproduces and has been removed. No change to application behavior; amd64 users are unaffected.

---

## [2.56.2] - 2026-10-05 - Security: closed 4 more SSRF-guard gaps and 2 clone-IDOR gaps

### Security

- **Four more proxy-host creation paths skipped the non-admin upstream SSRF guard ([GHSA-r4wm-rgc5-q834](https://github.com/X4Applegate/caddyui/security/advisories/GHSA-r4wm-rgc5-q834) follow-up):** auditing every proxy-host creation path after v2.56.1's AI-exec-tool fix turned up four more that predate `validateProxyUpstreamsForUser` (added in v2.52.2) and were never updated to call it: uploading a JSON file via **Proxy Hosts → Import**, **Import from Caddy** (pulls the live config and classifies it), pasting a Caddyfile block via **Caddyfile Import**, and reclassifying an existing raw route into a proxy host when the classifier improves. All four are reachable by any non-admin write-capable account and could previously create a proxy host pointed at the Caddy admin API, loopback, or link-local/cloud-metadata addresses. Fixed by applying the same guard every REST and form path already enforces.
- **Clone endpoints were missing the ownership check every other access to the same resource enforces:** a non-admin account could clone — and thereby read the full configuration of, including upstream and advanced config — any other tenant's or the admin's proxy host or redirection host, simply by guessing its ID in `/proxy-hosts/{id}/clone` or `/redirection-hosts/{id}/clone`. Fixed with the same `canManageOwned` ownership check used on every other access to these resources.

Both found during an internal audit, not externally reported. Regression tests added for all six.

---

## [2.56.1] - 2026-10-05 - Security: AI tool-calling endpoint enforced write-role and SSRF guard

### Security

- **Read-only viewers could create proxy hosts and redirections via the AI tool-calling endpoint ([GHSA-5h8j-xxm3-7ggr](https://github.com/X4Applegate/caddyui/security/advisories/GHSA-5h8j-xxm3-7ggr)):** `POST /api/ai/exec-tool` was registered outside the `requireWrite`-protected route group that every other mutating route lives in, so an authenticated `viewer`-role account could call it directly and persist a new proxy host or redirection despite being explicitly blocked from every normal write path. The same handler's `create_proxy_host` action also skipped `validateProxyUpstreamsForUser`, the non-admin upstream guard added for GHSA-r4wm-rgc5-q834 — a non-admin account could use the AI tool as a side channel to point a proxy at the Caddy admin API, loopback, or link-local/cloud-metadata addresses even though the normal creation paths already block exactly that. Both gaps are closed: the route now lives in the same `requireWrite` group as every other mutating endpoint, and `create_proxy_host` now runs the same SSRF validation the REST and form paths already enforce. **Anyone running multi-user CaddyUI with `viewer` accounts and the AI assistant enabled should upgrade.** Reported by Sanidi Peiris ([@sanidipeiris-alt](https://github.com/sanidipeiris-alt)) and Sithum Shihara ([@zaara2004](https://github.com/zaara2004)).

---

## [2.56.0] - 2026-10-05 - Layer4 app support for TCP/UDP routing

### Added

- **Per-server layer4 app support** ([issue #113](https://github.com/X4Applegate/caddyui/issues/113)): Caddy servers running [`caddy-l4`](https://github.com/mholt/caddy-l4) — TCP/UDP-level routing such as SNI/protocol multiplexing and raw proxying — can now paste a complete `layer4 { ... }` Caddyfile block, including the wrapper, into a new field on the Caddy server edit form. CaddyUI sends it to that server's own admin API `/adapt` endpoint and merges only the resulting `apps.layer4` subtree into the config it pushes on every sync; any other key the paste happens to adapt to is discarded, so pasting something unrelated can't contaminate the rest of the config. The block is checked against the server's own admin API immediately when the form is saved — a typo, or a Caddy build without the `caddy-l4` module, is refused by the pre-save validation with Caddy's own error, instead of silently breaking the server's next scheduled sync. A server dedicated entirely to layer4 routing (no proxy hosts, redirects, raw routes, or certificates of its own) now syncs normally rather than being refused by the "nothing to push" guard. The same text can be copied to other fleet members via an **Also copy to** picker — the same UX family as the existing "Also deploy to" pickers — with each target validated against its own admin API independently, so a target whose Caddy build lacks the module is skipped rather than silently broken on its next sync. This pass intentionally covers layer4 specifically, not general Caddyfile global-options support (snippets, `trusted_proxies`, and the rest) — see the issue thread for why a fully general "paste any global option" box isn't safe on top of CaddyUI's generated server blocks. Empty by default on every existing server, so this is fully additive. Requires a Caddy build with `caddy-l4` compiled in — the published [`applegater/caddyui-caddy`](https://hub.docker.com/r/applegater/caddyui-caddy) image now includes it. Regression tests in `layer4_test.go`. Requested by @BenRLange.

---

## [2.55.0] - 2026-10-05 - Share one managed ACME certificate across fleet nodes

### Added

- **Opt-in "source push" fleet distribution for Managed ACME certificates** ([issue #115](https://github.com/X4Applegate/caddyui/issues/115)): the "Also configure on" picker on a Managed ACME certificate previously only cloned the DNS-01 *definition* to each target server, so every target independently obtained and renewed the same certificate — multiplying ACME orders against the CA's rate limits and requiring DNS API credentials on every edge node, for fleets that just want one shared wildcard. A new **"Push this certificate instead of letting each server obtain its own"** toggle (shown once a Managed ACME certificate has at least one target checked) switches selected targets to receiving the source's actual certificate and private key instead: the source server still performs the ACME order, and CaddyUI pushes the resulting PEM to the targets through the existing PEM fleet-copy machinery, so they need no DNS credentials and get no `apps.tls.automation.policies` entry of their own. Renewals are picked up automatically by the certificate lifecycle reconciler (within about an hour) without re-saving the certificate form; a first push attempted before the source has completed its own ACME order is skipped and simply retried on the next pass rather than pushing an empty certificate. Requires the source server's **Data directory** to be set (the same prerequisite as the existing "Export to a directory" feature), since reading a private key needs direct access to Caddy's on-disk certificate storage — a live TLS probe can only ever reveal the public certificate, never the key. **Off by default and fully additive:** every certificate that doesn't explicitly opt in keeps today's independent-ACME behavior with no change. Requested by @tkkost.

---

## [2.54.0] - 2026-10-05 - Configurable ACME DNS-01 resolver

### Added

- **Configurable DNS resolver for Caddy's own ACME DNS-01 challenge** ([issue #116](https://github.com/X4Applegate/caddyui/issues/116)): Caddy's DNS-01 solver checks TXT-record propagation using the container's default resolver, which breaks split-horizon DNS setups where the same zone is served privately inside the network and publicly (e.g. via Cloudflare) for ACME validation — the internal resolver returns the private view and the propagation check never sees the record it just created. **Settings → DNS → ACME DNS-01 resolvers** now points Caddy's propagation checks at public or otherwise-reachable resolvers (comma-separated `host:port`, `:53` assumed, IPv6 as `[::1]:53`), independent of the existing "Verification resolver" setting, which only affects CaddyUI's own deploy/readiness checks. Applies to every DNS-01 automation policy — Managed DNS proxy hosts, redirects, raw routes, and managed certificates alike. Leave blank to keep using Caddy's own default resolver. Requested by @tkkost.

---

## [2.53.0] - 2026-09-24 - Security: certificate file reads confined to allowlisted directories

### Security

- **Certificate file reads are now confined to allowlisted directories (review finding #8, defence in depth):** `safeAbsolutePath` rejected `..` and required an absolute path, but confined nothing — so an admin-configured certificate or key path could name *any* absolute file the CaddyUI process could read (`/etc/shadow`, another tenant's key), and its contents could surface through Inspect or be inlined into the database by fleet sync. Reads now go through `confinedReadPath`, which additionally requires the file to sit inside an allowed root: the directory holding CaddyUI's database, every Caddy node's mounted **Data directory**, the conventional locations (`/etc/caddy`, `/etc/ssl`, `/etc/letsencrypt`, `/certs`, `/data`), and any directory added in the new setting below. Symlinks are resolved on **both** sides before comparing, and the resolved path is what gets opened, so a symlink planted inside an allowed root cannot step out of it and there is no gap between the check and the read. A root of `/` is dropped rather than honoured, and with no usable roots nothing is readable (fails closed). Requires admin access to exploit, so this is hardening rather than a privilege boundary. Regression tests in `paths_test.go`.

  **This does not affect certificate serving.** Caddy loads certificate files itself, inside the Caddy container — CaddyUI only reads them as a convenience for the expiry column, Inspect, the probe fallback, and fleet copy-by-value. A certificate outside the allowed roots still serves exactly as before; it simply reports as unreadable in the UI, the same way a path that was never mounted into CaddyUI already does, and fleet sync copies it by path reference instead of inlining it as a PEM.

### Added

- **Settings → Security → "Extra certificate directories":** one absolute path per line, for deployments that mount certificates somewhere unconventional. Saved normalised (de-duplicated, unusable entries dropped), and the page lists the roots currently in effect so the confinement is never an invisible DB-only setting. Leave it empty unless CaddyUI reports a certificate it should be able to read.

---

## [2.52.6] - 2026-09-21 - Fix: per-host Basic Auth now enforced + configurable AI chat timeout

### Fixed

- **Per-host HTTP Basic Auth was never enforced ([#110](https://github.com/X4Applegate/caddyui/issues/110)):** enabling "Require Login" on a proxy host stored the bcrypt-hashed users and showed them in the form, but `BuildProxyRoute` never emitted Caddy's `authentication`/`http_basic` handler into the route JSON that is pushed to the live server — so requests passed straight through with no login prompt. CaddyUI now renders the `authentication` handler (bcrypt accounts + realm) as the last gate before `reverse_proxy`, so Basic Auth is actually enforced. Half-filled credential rows (blank username or hash) are skipped. **Anyone relying on per-host Basic Auth should upgrade and re-verify their protected hosts prompt for a login.** Reported by @Bappy1988. (The Caddyfile *export* still lists Basic Auth as a note rather than a directive — it is a lossy, non-round-tripping export; the live config is JSON.)

### Added

- **Configurable AI assistant request timeout ([#109](https://github.com/X4Applegate/caddyui/issues/109)):** the AI chat turn had a fixed 90-second deadline, which cut off slow local-inference rigs with `context deadline exceeded`. Settings → AI assistant now has a **Request timeout (seconds)** field (default 90, range 5–3600) so users running large local models with heavy CPU offload can give a turn the minutes it needs. Requested by @Bappy1988.

---

## [2.52.5] - 2026-09-21 - Session tokens hashed at rest + access-group collaborative management

### Security

- **Session tokens are now stored hashed (defence in depth):** the `sessions` table previously held the raw cookie token, so a database disclosure (backup leak, snapshot, or SQLi elsewhere) yielded directly replayable session cookies. Tokens are now stored as their SHA-256 (`auth.HashSessionToken`), mirroring the already-hashed `api_tokens` table; the raw token lives only in the user's cookie. Regression test in `auth_test.go`. **Upgrade note:** existing sessions are invalidated once — everyone signs in again after updating.

### Changed

- **Access-groups now grant collaborative management (review finding #7):** members of a shared access-group could already *see* each other's proxy hosts, redirection hosts, raw routes, and certificates in list views, but opening/editing/toggling/deleting one returned `403`. Group peers can now fully manage resources owned by users they share a group with (admins and direct owners unchanged; global/NULL-owner rows stay admin-only). All single-object REST and HTML handlers, the bulk handlers, and the list-view edit predicates now funnel through one authorization gate (`Server.canManageOwned`, backed by `models.UsersShareGroup`), so the "visible but not manageable" asymmetry is closed and future handlers cannot drift. Regression test in `group_management_test.go`.

---

## [2.52.4] - 2026-09-21 - Security: login rate-limit hardening + server package split

### Security

- **Login brute-force limiter no longer bypassable via header spoofing (Medium):** the per-IP failed-login lockout keyed on an IP taken from `X-Real-IP` / `X-Forwarded-For` that was trusted unconditionally, so a directly connected attacker could rotate a forged header per request and never trip `max_login_attempts`. The rate-limit key now comes from `rateLimitClientIP`, which only honours forwarding headers when the immediate peer is a trusted proxy — the admin-configured `trusted_proxies` CIDRs, or (when that setting is empty) loopback/private/link-local peers, i.e. the usual "CaddyUI behind a local reverse proxy" topology. When trusted, `X-Real-IP` wins, otherwise the right-most `X-Forwarded-For` entry (the hop appended by the closest proxy, which a client cannot forge); untrusted peers key on the direct connection address. Backed by a regression test (`ratelimit_ip_test.go`). Activity-log display is unchanged.

### Changed

- **`internal/server/server.go` split for maintainability:** the ~17k-line handler file was decomposed (no behavior change) into focused same-package files — `api_v1.go`, `proxy_hosts.go`, `certificates.go`, `raw_routes.go`, `upstream_health.go`, `upstream_health_notifier.go`, and `dns_handlers.go` — dropping `server.go` to ~7k lines. Purely a file reorganization; `go vet`, `gofmt`, and the full test suite pass unchanged.

---

## [2.52.3] - 2026-09-21 - Security: bulk proxy-host ownership + toolchain refresh

### Security

- **Bulk proxy-host toggle/maintenance per-row ownership (IDOR, High):** the HTML bulk endpoints `POST /proxy-hosts/bulk-toggle` and `POST /proxy-hosts/bulk-maintenance` did not enforce the per-row `owner_id` check that the single-object handlers and every other bulk handler (delete, certificate, raw-route toggle, redirection toggle) already apply. A non-admin `user`-role account could enable/disable or flip maintenance mode on **any** proxy host — including hosts owned by other tenants or admins — by submitting arbitrary `ids[]`, an availability/tampering vector on other tenants' routing. Both handlers now skip rows the caller does not own (admins remain unrestricted), matching the ownership model introduced in v2.52.1/v2.52.2. Backed by a new regression test (`bulk_ownership_test.go`). **Multi-account deployments should upgrade.** Found during an internal code review.
- **Go toolchain pinned to 1.26.6 (native binaries):** added a `toolchain go1.26.6` directive so the standalone release binaries build on Go 1.26.6, clearing 7 reachable Go standard-library advisories present in 1.26.5 (GO-2026-6218 `net/url`, GO-2026-6091 `html/template`, GO-2026-6090 `crypto/tls`, GO-2026-6089 / GO-2026-5026 `net/http`, GO-2026-6088 `encoding/xml`, GO-2026-5972 `encoding/asn1`). `govulncheck ./...` now reports no reachable vulnerabilities. The Docker image already builds on `golang:1.27-alpine` and was unaffected.

---

## [2.52.2] - 2026-09-20 - Security: proxy-host upstream SSRF guard

### Security

- **Proxy-host upstream SSRF guard for non-admin accounts** ([GHSA-r4wm-rgc5-q834](https://github.com/X4Applegate/caddyui/security/advisories/GHSA-r4wm-rgc5-q834), **High**): the third, lower-confidence finding noted (but not verified or fixed) in the v2.52.1 advisory is now confirmed and closed. A proxy host's `forward_host`/`forward_port`, its extra upstreams, and its upstream Host-header override flowed unvalidated into Caddy's `reverse_proxy` dial address. A low-privilege `user`-role account (per-row ownership was added in v2.52.1) could therefore create or edit a proxy host whose upstream pointed at the CaddyUI host's own loopback services, cloud metadata (`169.254.169.254`), or the Caddy admin API (`http://localhost:2019`) and reach those internal-only endpoints through the proxy (SSRF). Combined with the user-settable upstream Host-header override — which defeats the admin API's origin check — this exposed `GET /config/` (full config disclosure) and `POST /load` (RCE-grade config rewrite), reproduced end-to-end against a real Caddy. CaddyUI now validates every upstream on create **and** update, in both the REST `/api/v1` handlers and the HTML-form handlers: non-admin accounts may not target loopback, unspecified, or link-local addresses, or the configured Caddy admin endpoint. Admins remain unrestricted and private-LAN upstreams stay allowed, so delegated users can still front their own internal apps and the common single-admin "proxy to a localhost app" setup is unaffected. Backed by unit and end-to-end handler regression tests. **Deployments that grant non-admin `user`-role accounts should upgrade.** Reported by [@kta1kri](https://github.com/kta1kri).

---

## [2.52.1] - 2026-09-20 - Security: REST API v1 authorization fix

### Security

- **REST API v1 per-row ownership enforcement** ([GHSA-r4wm-rgc5-q834](https://github.com/X4Applegate/caddyui/security/advisories/GHSA-r4wm-rgc5-q834), **Critical**): the `/api/v1` JSON handlers for certificates, raw routes, redirection hosts, and the proxy-host toggle/maintenance endpoints omitted the per-row `owner_id` check that the HTML-form handlers already enforce. As a result, any authenticated account — including the read-only `view` role — could read any certificate's TLS private key via `GET /api/v1/certificates/{id}`, and any `user`-role account could read, overwrite, delete, or toggle other tenants' raw routes, redirection hosts, and proxy hosts. All per-row `/api/v1` handlers now pass through a single shared authorization gate (admins may access any row; other accounts only rows they validly own; NULL-owner rows are denied for non-admins), backed by a regression test. **Multi-account deployments should upgrade.** Reported by [@kta1kri](https://github.com/kta1kri).



### Added

- **Scheduled off-host database backups** ([issue #104](https://github.com/X4Applegate/caddyui/issues/104)): under **Settings → Backup**, enable automatic SQLite snapshots (`VACUUM INTO`) written to a directory on an interval, keeping the newest N. Point the directory at a mounted volume, network share, or object-store gateway to keep copies off the host. A **Back up now** button runs one on demand. (MariaDB installs continue to use their platform's own backup tooling.)
- **OIDC / SSO login** ([issue #106](https://github.com/X4Applegate/caddyui/issues/106)): sign in to CaddyUI through an external identity provider (Authelia, Authentik, Keycloak, Google, …) alongside local password + TOTP — configure it under **Settings → Security**. Uses the standard auth-code flow with `state` + `nonce`, and delegates ID-token verification (JWKS, signature, `iss`/`aud`/`exp`, nonce) to the vetted `go-oidc` library. A verified email is required; it matches an existing CaddyUI user by email, or — opt-in — provisions a read-only account on first sign-in. Local login always remains available.

## [2.51.0] - 2026-09-17 - Per-host rate limiting

### Added

- **Per-host rate limiting** ([issue #102](https://github.com/X4Applegate/caddyui/issues/102)): a proxy host can now cap requests — *allow N requests per M seconds, per client IP* — returning **429** on excess via Caddy's sliding-window `rate_limit` handler (keyed by client IP, so it honours Trusted Proxies). Configured under a host's **IP Allowlist / Blocklist** section. A natural companion to the v2.50.0 blocklist: soft-limit noisy or probing clients without a hard ban.

### Changed

- `Dockerfile.caddy` now builds the [`caddy-ratelimit`](https://github.com/mholt/caddy-ratelimit) module. To use rate limiting, run the batteries-included Caddy — enabling it on a Caddy build without the module is refused by the pre-save validation with Caddy's error.
- **Published custom Caddy image** [`applegater/caddyui-caddy`](https://hub.docker.com/r/applegater/caddyui-caddy) (`:stable`/`:latest`/`:v2.51.0`) — the prebuilt `Dockerfile.caddy` with all DNS providers, the CrowdSec bouncer and the rate-limit module, so fleet nodes pull one image instead of each running xcaddy. The Compose file now references it; uncomment the `build:` block to build locally instead.

## [2.50.0] - 2026-09-17 - Block an IP straight from analytics

### Added

- **Block a visitor from the analytics drill-down** ([issue #100](https://github.com/X4Applegate/caddyui/issues/100)): the per-visitor page now has admin-only **Block on <host>** and **Block everywhere (fleet-wide)** actions. "On host" appends the IP (as a `/32` or `/128`) to that host's existing IP blocklist; "everywhere" adds it to a new **global blocklist** applied as a top-level 403 route ahead of all host routing, on every non-external server. Both re-sync automatically. This closes the loop from the v2.47–2.48 drill-down: see who's probing, block them in one click.
- **Global IP blocklist** under **Settings → Security** — view and edit (unblock) the fleet-wide list; one IP/CIDR per line.

## [2.49.0] - 2026-09-17 - Configurable verification resolver

### Added

- **Configurable DNS resolver for verification lookups** ([issue #98](https://github.com/X4Applegate/caddyui/issues/98)): the deploy/readiness checks (proxy hosts and Advanced routes) resolve records over Cloudflare DNS-over-HTTPS by default, which stalls in environments where outbound DNS to Cloudflare is filtered. **Settings → DNS → Verification resolver** now overrides this: leave it blank for the Cloudflare DoH default, enter one or more plain DNS servers (`192.168.1.10:53`, comma-separated; `:53` assumed) to use trusted, internal, or split-horizon resolvers, or a DoH URL that supports the JSON API. Requested by @BenRLange.

## [2.48.0] - 2026-09-16 - Drill down by status class

### Added

- **Status-class drill-down** ([issue #94](https://github.com/X4Applegate/caddyui/issues/94)): the **Status mix** card and the **HTTP status breakdown** legend on a host's Analytics page are now clickable. Selecting a class (2xx/3xx/4xx/5xx/other) opens a view of the exact status codes within it, the top paths that produced them and the top visitors that received them — with the paths and IPs linking on into the per-path and per-visitor views. Same window/server scoping and top-N bounds as the rest of the drill-down. Requested by @BenRLange.

## [2.47.0] - 2026-09-15 - Deeper analytics drill-down

### Added

- **Per-visitor and per-path analytics drill-down** ([issue #94](https://github.com/X4Applegate/caddyui/issues/94)): on a host's Analytics page, client IPs and paths are now links. Clicking a **visitor** opens a view of that IP's top paths, status breakdown, exact error detail and user-agents — useful for telling a noisy/misconfigured client apart from someone probing or fuzzing. Clicking a **path** shows which visitors requested it and its status breakdown. Everything stays scoped to the selected window (1d/7d/30d) and server filter, and reuses the existing per-host access-event range scans.
- **Exact error detail** on the host page and both drill-downs: instead of only a "4xx" total, an **Error detail** table breaks errors down by exact status code + path (e.g. `404 /wp-login.php ×840`), so you can see what is actually failing or being probed.

---

## [2.46.0] - 2026-09-14 - Internal CA for local services

### Added

- **Serve a proxy host from Caddy's internal CA** ([discussion #91](https://github.com/X4Applegate/caddyui/discussions/91)): a new **Internal CA (self-signed)** option in a proxy host's TLS section issues that host's certificate from Caddy's built-in local CA instead of ACME/Let's Encrypt — the equivalent of `tls internal` — for services on a private network where a publicly trusted certificate isn't wanted or possible. On sync CaddyUI emits a `tls.automation` policy scoped to the host's domains with the `internal` issuer, and excludes the host from DNS-01 issuance. The `internal` issuer is a core Caddy module, so no special Caddy build is required; clients must trust Caddy's root CA. Applies only when the TLS certificate is left on **Auto** (a custom or DNS-01 managed certificate still takes precedence).

---

## [2.45.2] - 2026-09-10 - Security headers were never sent

### Fixed

- **Response-header handlers that both deleted and set the same header shipped no header at all.** Caddy applies header operations in the order add → set → delete, so the v2.10.4/v2.10.5 "delete-then-set" pattern used by the Security Headers bundle, the standalone Permissions-Policy, X-Robots-Tag (both toggles), `add_x_xss_protection_disabled` and `add_content_type_nosniff` deleted our own value right after setting it. Every host with Security Headers enabled was serving no `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options` or `Referrer-Policy` (Nextcloud's setup check flagged all four). Verified against Caddy 2.11.2. The handlers now `set` only — `set` already replaces any upstream value, so nothing stacks. Existing hosts are fixed on the next sync; no form changes needed.
- **Security Headers bundle now respects the per-host "Strip response headers" list**, the same way it already respected the global one. A host that strips `X-Frame-Options` with the bundle on used to get `SAMEORIGIN` back from the bundle's own set (masked until now by the delete bug above). Regression test added.

---

## [2.45.1] - 2026-09-10 - Gandi collision wording

### Fixed

- The Gandi provider's "record set already exists" message, its docs section and the v2.45.0 release note told users to pick "Override" on the collision warning — an action removed in v2.5.6. They now say what is true: CaddyUI never overwrites records it did not create; remove or change the existing set in the Gandi console, then save again. Caught by the new Claude pull-request review.

---

## [2.45.0] - 2026-09-10 - Gandi managed DNS

### Added

- **Gandi provider support** ([discussion #72](https://github.com/X4Applegate/caddyui/discussions/72)): CaddyUI drives Gandi's LiveDNS v5 API with a Personal Access Token — domain discovery for the zone picker, managed A-record creation, collision detection and cleanup for proxy hosts, redirections and Advanced routes, and the same token is handed to Caddy for DNS-01 certificate issuance (`github.com/caddy-dns/gandi`, now built into `Dockerfile.caddy`). LiveDNS keeps records as sets keyed by name and type, so CaddyUI references them as `name/type`, refuses to create over an existing set (CaddyUI never overwrites records it did not create — remove the set in the Gandi console first), and raises TTLs below the LiveDNS minimum of 300 seconds. Settings → DNS gets a Gandi card and the in-app guide a Gandi section.

### Changed

- **CI**: pull requests are now reviewed by Claude (`anthropics/claude-code-action`) instead of the Codex GitHub App — an automatic review on every non-draft, non-Dependabot pull request, and `@claude` in an issue or PR comment for questions and follow-up changes. Runs on the maintainer's Claude subscription via a `CLAUDE_CODE_OAUTH_TOKEN` repository secret; the jobs skip themselves when the secret is absent. No effect on the shipped image.

---

## [2.44.0] - 2026-09-09 - Settings is now a set of pages

### Changed

- **Settings is split into eight pages** — General, Notifications, DNS, Security, Analytics, Integrations, AI assistant, Backup — with a navigation column (a scrolling row on narrow screens) instead of one form with sixteen cards and a row of jump links. `/settings` opens General; each page lives at `/settings/<page>`, and old in-page links such as `/settings#settings-smtp` are redirected to the page that now holds the card.
- Each page saves only its own settings. The save handler now owns a table of which page holds which key and writes nothing else, so saving General cannot blank the SMTP host or the analytics target. DNS provider credentials and integration settings are only collected from their own pages. Saving Notifications, AI or Backup no longer triggers a Caddy sync, which they never affected.
- Links across the app and the docs that pointed at Settings anchors now open the right page directly.

---

## [2.43.1] - 2026-09-09 - The first big prune no longer slows every page

### Fixed

- The first analytics prune after upgrading to v2.43.0 — tens of millions of backlog rows on an install that had never pruned — made every page take several seconds for the whole run. CaddyUI's SQLite pool is a single connection, and the prune ran its 20,000-row batches back to back, so each request waited for the next batch to finish. Batches are now 5,000 rows with a 200 ms pause between them, so requests interleave; the run takes a little longer and the UI stays responsive. Progress is logged every million rows.

---

## [2.43.0] - 2026-09-09 - Analytics retention actually runs, is configurable, and space can be reclaimed

### Fixed

- **Raw analytics events were never pruned.** The 30-day prune loop has existed since v2.7.0, but nothing ever started it, so `access_events` grew without bound — one production database had reached 22 GB with 63 million rows older than 30 days. The loop now starts with the other background workers, runs an hour after start-up and hourly after that, and deletes in batches of 20,000 so the write lock is never held for long even on a first run against months of backlog.

### Added

- **Settings → Analytics → Keep raw events for N days** (default 30; 0 keeps forever). Per-day totals per host are kept in a separate rollup, so shortening the retention does not blank long-range charts.
- A **Storage** panel on the same card: database file size, space already freed inside the file, oldest and newest event, the last prune (rows removed and kept) and the last reclaim, with **Prune now** and **Reclaim space** buttons. Reclaim runs SQLite's VACUUM in the background — the only thing that actually shrinks the file after rows are deleted — and is refused when the data volume lacks room for a full copy; on MariaDB the panel points at `OPTIMIZE TABLE` instead. Both actions are recorded in the Activity log.
- The Docker image sets `SQLITE_TMPDIR=/data` so VACUUM has a working directory in the scratch-based image, which has no `/tmp`.

---

## [2.42.2] - 2026-09-08 - Advanced config: JSON-style transport names and misplaced transport options are repaired

### Fixed

- Saving a proxy host whose Advanced config used Caddy's JSON field names inside a transport block — `read_buffer_size 16384` / `write_buffer_size 16384`, as reported for a Nextcloud host — failed with `unrecognized subdirective read_buffer_size`. In a Caddyfile those options are spelled `read_buffer`, `write_buffer` and `max_response_header`; CaddyUI now respells them, and moves transport-only options typed directly under `reverse_proxy` (timeouts, buffers, keepalive, TLS, versions…) into the block's `transport http { … }`, merging with an existing one. The repairs also apply when an already-saved Advanced config is adapted for a sync, so such hosts start working on the next sync without being re-saved.
- When Caddy still rejects an unknown sub-directive, the message now says which name it is, how it is spelled in a Caddyfile, where transport options go, and that the same settings exist as dedicated form options (Upstream → timeouts and buffers, Streaming → Flush immediately).

---

## [2.42.1] - 2026-09-08 - Changes Caddy rejects are refused up front, failed syncs are visible

### Fixed

- **A proxy host, redirection or certificate that Caddy would not load was saved anyway** ([#74](https://github.com/X4Applegate/caddyui/issues/74)). The form said "saved", the sync failed only in the log, the live config stayed as it was — and every later sync for that server failed the same way. The reported case: a file-path certificate whose files exist on the host but not inside the Caddy container. Proxy hosts, redirections and certificates are now validated against Caddy before they are saved, as Advanced routes already were; a file Caddy cannot open comes back as "Caddy cannot open /path for certificate X … the file must exist inside the Caddy container — mount the directory into Caddy or paste the PEM instead".
- **A failed sync is now visible.** When a sync is rejected for any reason after a save, an amber banner on every page names the server and Caddy's error, with **Retry sync now** and **Dismiss**, until the next sync succeeds.
- The Caddyfile view of a host with a custom certificate rendered only a comment; a file-path certificate now renders as a real `tls <cert> <key>` line, and stored PEM / managed certificates say how Caddy gets them. The Caddyfile export does the same.
- The Caddyfile view and export printed an Advanced config `reverse_proxy { … }` block verbatim after the host's own `reverse_proxy` block, i.e. as a second one; its sub-directives now render inside the generated block, marked "from Advanced config".
- A reverse_proxy sub-directive typed bare in a host's Advanced config — `flush_interval -1` on its own — is now moved into a `reverse_proxy { … }` block automatically (merged into an existing block when there is one, multi-line sub-directives included) instead of being explained back to you.

### Security

- Two CodeQL findings from v2.38.0: the post-apply banner's "back" redirect no longer accepts a protocol-relative `//host` path, and expectation paths are normalised to exactly one leading slash.

---

## [2.42.0] - 2026-09-08 - Export a managed certificate to a directory

### Added

- **Export to a directory** on managed (ACME) certificates. Other services on the same host — a mail server is the usual case — need the certificate Caddy obtains, and need it again after every renewal. Mount the node's Caddy data volume into the CaddyUI container (read-only is enough, e.g. `caddy_data:/caddy-data:ro`), enter that mount path as the server's new **Data directory** under Caddy Fleet → edit, then give the certificate an export directory and file names (defaults `fullchain.pem` and `privkey.pem`). CaddyUI locates the newest certificate Caddy stored for the definition's domains — across issuers, wildcard names included — and copies the chain and key out atomically, the key readable by owner only. Exports run when the node reports an issuance or renewal (the certificate-event stream CaddyUI already receives), every 10 minutes as a safety net, after the certificate is saved, and on **Export now**; nothing is rewritten while the stored serial is unchanged. The form shows the last export (serial, expiry, files, or the error) and every export is recorded in the Activity log.
- With this, a wildcard that a certbot job maintained for a mail server can move to Managed ACME: Caddy renews it and CaddyUI drops the files where the mail server reads them.

### Changed

- Certificate file paths and export directories typed into forms are vetted before any file access: absolute, cleaned, no `..`.

### Fixed

- Editing a managed certificate showed the Paste PEM text areas above the managed settings; the PEM section is now hidden unless PEM is the selected source.

---

## [2.41.0] - 2026-09-08 - Fleet sync and "Also configure on" for PEM and file-path certificates

### Added

- **Custom certificates travel with the fleet.** Caddy Fleet → Sync configuration and the certificate form's **Also configure on** picker previously copied managed (ACME) definitions only, so a wildcard uploaded as PEM or referenced by file path had to be re-uploaded on every node by hand. Both now copy every certificate: a PEM certificate is stored on the target with its certificate and private key (save it again after replacing the PEM to push a renewal), and a file-path certificate is copied as stored PEM when CaddyUI can read both files — the target host cannot see the source's disk — or by path reference otherwise, in which case the sync summary and Activity log say so and the files must exist on the target at the same paths.
- Proxy hosts, redirections and Advanced routes that a sync or **Also deploy to** creates on a target now reference the copy of their certificate instead of silently falling back to Auto TLS; **Also deploy to** copies a host's custom certificate first so the reference resolves. Existing target hosts keep their own certificate choice, as before.

### Changed

- The fleet sync summary reads "certificates: N added, N updated" (formerly "managed certificates") and appends how many were copied by file path only. The picker's help text describes what travels for each source, and the docs Certificates section too.

---

## [2.40.0] - 2026-09-08 - Advanced config accepts a reverse_proxy block

### Added

- A proxy host's **Advanced config** can now carry a `reverse_proxy { … }` block with no upstream address. Its sub-directives — `flush_interval -1`, `header_up` / `header_down`, `transport http { … }`, `lb_policy`, active and passive health checks, `trusted_proxies`, and the rest — are adapted through Caddy and merged into the host's own generated `reverse_proxy` handler, so the Forward host / port and every option in the form still apply and nested settings (a `transport` with TLS already configured, upstream request headers) combine rather than replace. Blocks that name an upstream or sit behind a matcher are refused with a message saying why.

### Fixed

- Typing a reverse_proxy sub-directive bare in Advanced config — the reported case was `flush_interval -1` — came back from Caddy as `Caddyfile:2: unrecognized directive: flush_interval`, which says nothing about what to do. CaddyUI now catches every reverse_proxy sub-directive at the top level before adapting and explains that it belongs inside a `reverse_proxy { … }` block (with the block spelled out), and points at the dedicated form option where one exists (Streaming → Flush immediately for `flush_interval`).
- The form's help text listed `reverse_proxy` among the rejected directives; it now describes the block instead.

---

## [2.39.0] - 2026-09-08 - File-path certificates show expiry via a live TLS probe

### Added

- **Live TLS probe for custom certificates.** A *file path* certificate names files inside the Caddy container, which CaddyUI usually cannot read from its own container — so the Certificates page showed no expiry at all for them, and Inspect gave up. CaddyUI now opens a TLS connection to the Caddy node for the certificate's domain (the same handshake it already uses to confirm managed certificates) and reads what is actually served: expiry, days left, issuer, SANs, key type, serial and fingerprint. Probes run every 30 minutes, after a certificate is saved, when **Refresh status** is pressed, and before Inspect renders when the last result is stale. Results are kept in the database so they survive a restart.
- The Certificates list marks such rows *live TLS probe*, shows **Not served** when Caddy answered with a certificate for a different name, and **Unverified** when the node could not be reached (hover for the reason). Inspect gets a **Live check** card for every PEM and file-path certificate with a **Probe now** button.
- When CaddyUI *can* read the file (or the PEM is stored), the Live check compares it with what Caddy serves and says **Different certificate** when the serial numbers differ — the usual sign of a file renewed on disk that Caddy has not reloaded yet. The list shows the same warning inline.
- The Operations dashboard's "custom certificates expire soon / are expired" recommendations now count file-path certificates too, using the file when readable and the live probe otherwise. They previously counted stored PEMs only.

### Changed

- **Zero-code alternative documented:** mount the certificate directory into the CaddyUI container read-only at the same path Caddy sees (for example `- /certs:/certs:ro`), and CaddyUI reads the file directly. The docs Certificates section, the file-path form hint and a commented line in `docker-compose.yml` now say so.

---

## [2.38.1] - 2026-09-08 - Dependency updates

### Changed

- **Go modules**: `github.com/aws/aws-sdk-go-v2` 1.43.7 → 1.45.1 (with `credentials` 1.20.2 and `service/route53` 1.68.0), `github.com/go-sql-driver/mysql` 1.10.0 → 1.10.1, `golang.org/x/crypto` 0.55.0 → 0.56.0 and `modernc.org/sqlite` 1.57.0 → 1.58.0. The module's minimum Go version moved from 1.25 to 1.26; the Docker image already builds with Go 1.27, so nothing changes for the shipped binary beyond the newer libraries. No application code changed. (#71)

---

## [2.38.0] - 2026-09-04 - Expectations: post-apply checks with automatic rollback

### Added

- **Expectations** on proxy hosts: a table of checks — method, scheme, path, expected status (or any 2xx/3xx), optional Location prefix for redirects, maximum latency, valid-TLS requirement — that CaddyUI runs against the host's domain right after **every** config sync. If any check fails and **Settings → Post-apply checks → Roll back automatically** is on (the default), the previous live config is loaded straight back into Caddy, automatic syncs for that server are paused, and a banner on every page offers **Re-apply now** or **Keep the rolled-back config**. Off means report-only. Results show on each host's health page (with a **Run now** button) and every run, failure, rollback and re-apply is recorded in the Activity log. Suggested by Matt Holt on the Caddy forum: define the behaviour your sites must keep, and let the tool refuse a change that breaks it.

---

## [2.37.1] - 2026-09-04 - Live Traffic feed shows the date, and Clear sticks

### Fixed

- The Live Traffic feed stamped rows with the time only, like Server Logs did before v2.35.5; rows now show `YYYY-MM-DD HH:MM:SS` in CaddyUI's configured timezone, both for the rows rendered with the page and for those that stream in. (#60 follow-up)
- **Clear** on the Live Traffic feed only emptied the table, and every row came straight back on the next load. It now remembers, per browser and per server filter, the newest request seen when it was pressed: those rows stay hidden after a reload and the stream resumes after them. Nothing in the Analytics database is touched.

---

## [2.37.0] - 2026-09-04 - Each Caddy node ships its logs to a target it can reach

### Fixed

- Every node in the fleet was configured to send its access logs, certificate events and runtime logs to the one fleet-wide ingest target, which defaults to `caddyui:9019` — a Docker service name that only a Caddy on the same Docker network can resolve. Nodes on other hosts therefore shipped nothing, silently: an empty Analytics page for that server, no certificate issuance status, and no Server Logs capture. Each node now has its own **Log ingest target** on its Caddy Fleet entry (blank = the fleet-wide setting), applied to all three log streams.

### Added

- The Caddy Fleet list shows where each managed node ships its logs, and warns when a node reached at another host was handed a bare Docker service name it cannot resolve; the Analytics page shows the same for the node in scope when it has no traffic, instead of an unexplained empty page. Settings → Analytics now says when the fleet-wide default is not enough.

---

## [2.36.2] - 2026-09-04 - Certificates page lists Advanced routes

### Fixed

- The **Caddy-managed (ACME)** section of the Certificates page listed the domains of proxy hosts and redirects but never those of Advanced routes — even though Caddy issues certificates for their host matchers in exactly the same way, and CaddyUI's certificate lifecycle tracking already followed them. Enabled Advanced routes without a custom certificate now appear there too, with the same wildcard mapping and issuance status as everything else. (#65)

## [2.36.1] - 2026-09-04 - Advanced routes on custom ports get their own listener

### Fixed

- An Advanced route pasted as `:7070 { … }` never listened on port 7070. The Caddyfile adapter puts each site address on its own server, but CaddyUI flattened every server's routes into one list — dropping the port — and nested them all under its :443/:80 servers. Advanced routes now remember their listen address(es), and every sync emits one `apps.http.servers.caddyui_listen_<port>` entry per distinct port set: routes sharing a port share a server, stale entries are removed when a port changes or the route is deleted, and servers the operator added by hand under other names are never touched. The port is captured automatically from the Caddyfile block on paste, import and edit; JSON-only routes get a **Listen on** field. Routes on the standard ports keep exactly today's placement, and validate-before-save now includes the new servers, so a port conflict is refused at save time instead of breaking the next sync. (#64)
- A block on a custom port that looks like a plain reverse proxy (`example.com:7070 { reverse_proxy … }`) now stays an Advanced route on paste and import instead of being auto-classified into a proxy host, which has no notion of a port and would have silently lost it.

## [2.36.0] - 2026-09-04 - Health checks can use any HTTP method

### Added

- **Custom monitoring → Method** now offers POST, PUT, PATCH, DELETE and OPTIONS alongside GET and HEAD. A route that only accepts one method — a POST-only API endpoint, say — answers `405` to a GET or HEAD probe from Caddy itself, so the request never reaches the backend and "expected status 405" only ever proved that Caddy was up. Choosing the method the route accepts lets the probe get through to the service. Both HTTP probes (the App/Port check and the Public check) honour it. Methods other than GET/HEAD are sent with an empty body; the form warns that they can have side effects, so point them at an endpoint that tolerates an empty request. Blank or unrecognised values still fall back to GET; TRACE and CONNECT are deliberately not offered. (#59)

## [2.35.5] - 2026-09-04 - Server logs show the date, and Clear now clears

### Fixed

- The Server Logs page stamped every entry with the time only. CaddyUI's runtime-log buffer keeps the last 1000 entries for as long as the process runs, so on a quiet node it spans days and the times read out of order. Entries now show `YYYY-MM-DD HH:MM:SS` in CaddyUI's configured timezone — the same layout the Activity log already uses. (#60)
- **Clear screen** only emptied the table; every entry came straight back on the next page load because the buffer behind it was untouched. The button is now **Clear logs**: it discards the buffered entries for the selected server as well (nothing on disk is involved — runtime logs are never persisted) and records the purge in the Activity log. New endpoint `POST /api/server-logs/clear`. (#60)

## [2.35.4] - 2026-09-04 - One rendering per Advanced route

### Fixed

- `/raw-routes` drew every Advanced route twice at tablet-to-laptop widths (768–1024 CSS px — which is also where a zoomed desktop browser lands): the desktop table became visible at the `md` breakpoint, but the mobile card list only hid from `lg`. Both now switch at `lg`, matching `/certificates` and `/snapshots`. The second copy was the same database row rendered again, not a duplicate route — which is why deleting "one" of them removed "both".
- A template guard test now asserts the table and card-list breakpoints on `/raw-routes` stay paired, so the mismatch can't silently come back.

## [2.35.3] - 2026-09-02 - Go 1.27 build toolchain

### Changed

- **Go toolchain**: the Docker build stage now compiles with Go 1.27 (`golang:1.27-alpine`, up from 1.25). No application code changed — the shipped binary is the same source built on the newer toolchain. (#56)
- **CI**: GitHub Actions workflows moved to `actions/checkout@v7`. No effect on the shipped image. (#57)

## [2.35.2] - 2026-08-31 - SSL Verify Upstream docs fixed, HTTPS-only condition surfaced

### Fixed

- The Caddyfile → form-field mapping table in the docs referred to the "Verify Upstream TLS Certificate" checkbox by its internal field name, "SSL Verify Upstream", instead of its actual UI label — making the field hard to find (#54).
- The checkbox only affects the generated config when Forward Scheme is `https`; toggling it under the default `http` scheme was silently a no-op, and that precondition lived only in a small form hint, not the docs table. The docs table now states it, and the form itself shows an inline warning when the toggle is currently inert for the selected scheme.

## [2.35.1] - 2026-08-21 - An always-present button to the Public health page

### Fixed

- The "Public" health dot on the proxy hosts list was the only way to reach `/proxy-hosts/{id}/health`, and it stops being a clickable link precisely when there's the least data to look at — monitoring off, or no check recorded yet. That was a dead end right where it mattered most. A small, always-present history icon now sits next to the dot regardless of its state, visible to any viewer (it's read-only status, not an edit action).

## [2.35.0] - 2026-08-21 - Monitoring "Off" now covers all three probes

### Fixed

- The v2.28.0 monitoring section promised that setting a host to **Off** would stop "all outbound probes for this host." It didn't. A third probe — the persisted "Public" health check behind `/proxy-hosts/{id}/health` and the left-most dot on the proxy hosts list, which runs every 5 minutes and keeps 24 hours of history — was never wired to it, and kept probing every enabled host regardless of `MonitorMode`.
- The same gap meant **Custom** mode's path, method, and expected status only ever applied to the App and Port dots. A host with a non-default health path or an unusual expected status could still show the Public dot red, because that check always requested `/` and only accepted 2xx/3xx/401/403.
- Both are fixed: the Public checker now reads the same `MonitorSettings` as the other two, is skipped entirely when a host is Off, and paces a custom interval against its own persisted history so pacing survives a restart.
- The proxy hosts list and the health detail page no longer show a stale "up" or "down" status left over from before a host was switched to Off — both check the current `MonitorMode` first and show a neutral "monitoring off" state instead.
- The monitoring section's copy on the proxy host form now names all three probes it drives and links to the Public check's history page, instead of only mentioning the App and Port dots.

`NodeLocal` is deliberately not consulted by the Public checker — it describes where a host's *upstream* resolves, not whether its *public domain* should be checked from the internet-facing side, which is what this probe does.

## [2.34.0] - 2026-08-21 - One place for the update notice

### Removed

- The **"↑ vX.Y.Z available"** pill in the sidebar footer. The Operations dashboard already announces the same update in context and links straight to the release, so the pill was a second place to notice it and a second place to dismiss it. The running version stays in the sidebar, where it is useful on every page.
- The `badge-pulse` animation and `#update-badge` rule that existed only for the pill.

The dashboard banner is unchanged.

## [2.33.0] - 2026-08-21 - Node-local proxy hosts and advanced routes

### Added

- Proxy hosts and advanced routes can be marked **node-local**, which excludes them from full fleet syncs and from **Also deploy to**. Use it when the upstream only means something on the node that owns it — a Docker service name like `immich_server`, a VPN address, a loopback port. Copying such a host to another Caddy produced a route pointing at nothing.
- Fleet sync reports what it left behind: *"skipped as node-local: 3 proxies, 1 advanced routes"*. Skipped resources are counted rather than silently dropped, so a sync summary can be read at face value.
- The proxy host form warns when the upstream looks node-local but the host isn't marked as such — a single-label hostname with no dot, matching the rule CaddyUI already uses to decide it can't resolve a backend itself. Marking the host node-local dismisses the warning and hides the deploy picker.
- Node-local hosts carry a badge in the proxy host list, next to the upstream that pinned them.

### Notes

- Fleet sync copies a host's upstream verbatim, which is correct for **edge replication** — several Caddy nodes fronting the same backends — and wrong for **federated nodes**, where each Caddy fronts its own local stack. `preserveProxyTargetPolicy` already treated certificates, DNS records and keys as node-specific; the upstream address was the field most likely to differ and was still being copied. This closes that gap without introducing per-node upstream overrides.
- The flag is opt-in and defaults to off, so existing hosts sync exactly as before.

## [2.32.0] - 2026-08-20 - Fix bulk-action bar covering the last row

### Fixed

- The floating "N selected" bulk-action bar no longer covers the last row of a long list. It is `position: fixed` to the bottom of the viewport and never reserved space for itself, so once a list needed scrolling — a shorter window, or simply enough proxy hosts / redirections / advanced routes / certificates — the last row's Edit and Delete buttons sat directly under it, overlapping into an unreadable jumble as soon as any rows were selected and you scrolled to the bottom.
- The scroll container now reserves exactly the bar's own rendered height (which can grow if it wraps to two lines on a narrow window) as bottom padding whenever the bar is visible, and releases it when the selection is cleared. Fixed centrally, so it applies to every page using this bar without per-page changes.

## [2.31.0] - 2026-08-20 - Analytics performance at scale

### Fixed

- The Analytics page no longer slows down as proxy hosts are added to a node. Measured on 84,000 access events across 21 hosts, it went from **1.18 s to 0.31 s** end-to-end; the query responsible went from 1068 ms to 109 ms.
- The cause was the server-scoped "top hosts" aggregation (`WHERE ts >= ? AND server_id = ? GROUP BY host`). No index could supply group order for it, so SQLite built temporary B-trees for the grouping, the distinct-visitor count and the sort, and fetched every matching row from the table to read `host` and `client_ip`. A covering index on `(server_id, host, ts, client_ip)` supplies the group order directly and carries every column the query reads.
- Only the server-scoped view was affected, which is why this appeared as "it got slow once I had about twenty hosts". The fleet-wide view already had an index giving it group order and was never slow.
- The index is created automatically on upgrade. Building it takes well under a second on a database of this size, and adds roughly two microseconds per ingested event.

### Added

- Regression tests asserting the query plan still uses the covering index and still avoids a temporary B-tree for `GROUP BY`, so this cannot silently regress.

## [2.30.0] - 2026-08-20 - Deterministic config, visible migrations, CSP

### Fixed

- Generated Caddy config is now byte-identical for identical input. Three handlers built a JSON array by iterating a Go map — the security-headers `delete` list, and the request and response header `delete` lists — and Go randomises map iteration. A host with **Security Headers** enabled produced 5 distinct payloads across 300 identical calls. Because Caddy compares configuration structurally, every sync of an unchanged host looked like a real change: an avoidable config reload each time, and a spurious entry in every config snapshot diff. The emitted configuration is semantically unchanged; only its ordering is now stable.
- Schema-upgrade steps report their failures. 324 of them were written as `_, _ = db.Exec(...)`, so a failed `ALTER TABLE` left the column missing and the application failed later at query time, far from the cause — the shape of [#30](https://github.com/X4Applegate/caddyui/issues/30). Failures are now logged individually and summarised once at the end of the upgrade.

### Security

- CaddyUI's own responses now carry a `Content-Security-Policy` and a `Permissions-Policy`. `X-Frame-Options`, `X-Content-Type-Options` and `Referrer-Policy` have been sent since v2.10.3; CSP was the missing piece, and it matters because authenticated pages load the Tailwind runtime from a CDN. The policy allows exactly the origins the templates use and nothing else. `form-action 'self'` and `connect-src 'self'` are the directives doing the real work.
- `CADDYUI_CSP` overrides the policy: unset uses the default, `off` disables the header, any other value is sent verbatim. A subtly wrong CSP breaks the UI for everyone at once, so the escape hatch does not require waiting for a patch release.

### Added

- Golden-file coverage for `BuildProxyRoute`, which generates the route JSON pushed to Caddy. It is the highest-consequence code in the project and previously had no tests. Regenerate intentional changes with `go test ./internal/caddy -update-golden`.
- A determinism test that fails if any handler is ever added that builds a JSON array from a map without sorting.
- Tests for `internal/auth` — password hashing, session issue/expire/delete, and cookie flags. Coverage went from none of its own to 87.8%.
- `.github/dependabot.yml`. Security updates already worked without it, which is why Dependabot PRs had been merged before; *version* updates need explicit configuration, so routine dependency bumps were never opened.
- CI now fails on unformatted code. Four files had drifted out of `gofmt`; they are reformatted here (whitespace only).

### Changed

- `parseProxyHostForm` and its helper moved verbatim into `internal/server/proxy_host_form.go`. At ~660 lines it was the largest function in the codebase, inside a 16,600-line file. No behaviour changed.

## [2.29.0] - 2026-08-20 - CSRF protection

### Security

- State-changing requests authenticated by session cookie now require a CSRF token. Session cookies were already `SameSite=Lax`, which blocks the classic cross-site form POST in current browsers, but that was a single layer resting on a browser default; this adds a synchroniser token as defence in depth across all 94 authenticated `POST`/`DELETE` routes.
- The token is `HMAC-SHA256(secret, sessionToken)`, so it needs no storage of its own and is bound to one session. Logging out or logging in again rotates it, and a token from a closed session is rejected. The secret is generated once and persisted, so tokens survive a restart rather than 403-ing every logged-in user on deploy.
- Requests authenticated by API bearer token are exempt and unchanged. A browser does not attach an `Authorization` header to a cross-site request on its own, so those calls are not CSRF-reachable.

### Changed

- Pages render into a buffer before being written. This is what lets the hidden token input be stamped into every POST form from a single place, and as a side effect a mid-template error now produces a clean `500` instead of a truncated page followed by an error string.
- `window.fetch` is wrapped in `app.js` to attach the `X-CSRF-Token` header to same-origin requests using an unsafe method, so scripted callers are protected by default. Cross-origin requests are untouched — the token is never sent to a third-party host.

## [2.28.0] - 2026-08-20 - Configurable status monitoring

### Added

- Proxy hosts now control how CaddyUI's own status probes behave, via a **CaddyUI status monitoring** section on the host form. Three modes: **Automatic** (unchanged behaviour), **Custom** (probe path, method, expected status, interval and timeout), and **Off**. ([#39](https://github.com/X4Applegate/caddyui/issues/39))
- Setting a host to **Off** stops CaddyUI issuing any probe for it — both the 60-second public-domain check behind the App dot and the direct upstream check behind the Port dot. Intended for backends that are deliberately unreachable from the CaddyUI container (split-horizon DNS, firewalled networks), where the probes reported a misleading "down" and added recurring noise to firewall logs.
- Hosts with monitoring off show a neutral grey dot labelled "monitoring off for this host" rather than a red "down" — no probe ran, so no verdict is claimed.

### Changed

- The host form now states which system each health setting belongs to. CaddyUI's own monitoring and Caddy's active upstream health checks are separate mechanisms that were easy to confuse; the existing `health_check_*` options configure Caddy and are unchanged.
- Custom probe intervals are floored at 60 seconds and round up to a multiple of the poller's 60-second tick. Timeouts are clamped to 1–120 seconds and expected status to 100–599; an out-of-range entry is pulled to the nearest bound rather than failing the save.

### Fixed

- `ListProxyHostSummaries` now projects `monitor_mode`, which `/api/upstream-health` reads. Without it the Port dot would have resolved every host to "automatic" and ignored the off switch.

## [2.27.0] - 2026-08-20 - Self-contained assets and advanced-route cross-deploy

### Fixed

- Two-factor enrolment now renders its QR code server-side as an embedded PNG instead of loading a script from `cdn.jsdelivr.net`. That CDN path began returning 404 and was additionally blocked by CORB, so no QR code appeared during 2FA setup. ([#37](https://github.com/X4Applegate/caddyui/issues/37))
- The Inter variable font is now committed to the repository rather than downloaded during the Docker image build. Because the font was fetched only at image-build time, binaries built from a source checkout — including every published GitHub release archive — embedded no font file and served 404s for it. ([#37](https://github.com/X4Applegate/caddyui/issues/37))
- Turnstile and reCAPTCHA secret keys are no longer rendered into the settings form. `type="password"` masked them visually, but the plaintext remained readable through the DOM. They now follow the same keep-blank-to-preserve pattern already used for the SMTP password and AI provider keys.

### Added

- Advanced routes now offer the **Also deploy to** picker that proxy hosts and redirections already had. Mirroring an advanced route onto another fleet node previously required a full sync of the destination server, which overwrote unrelated configuration there. ([#38](https://github.com/X4Applegate/caddyui/issues/38))
- Regression coverage asserting that every asset referenced by a template is committed and embedded, that no template loads a third-party script, and that captcha secrets never reach the DOM.

### Removed

- htmx is no longer vendored or loaded. It was added in v2.12.39 and shipped on every authenticated page, but no template ever carried an `hx-*` attribute — every form is a plain `<form method="post">`. This removes a ~48 KB script from every page load, one build-time network fetch, and the vestigial `HX-Trigger` response header on the Caddy reload endpoint.

## [2.26.0] - 2026-08-18 - Live route configuration preview

### Added

- Proxy-host forms now provide an in-browser Caddyfile excerpt alongside the generated Caddy route JSON, both updated from unsaved form changes and copyable without downloading a file. ([#33](https://github.com/X4Applegate/caddyui/issues/33))
- A **Configured** form mode hides option sections with no configured values while keeping the live configuration preview available.

### Fixed

- The existing route JSON preview now opens and refreshes correctly; its client-side lookup previously referenced an ID that was not present in the form.

## [2.25.4] - 2026-08-18 - Operations fleet-node scoping

### Fixed

- Operations traffic totals and sparklines now filter by the selected fleet node as well as hostname, so shared domains no longer merge traffic from multiple Caddy servers.
- The Operations Caddy-version lookup and upstream telemetry now use the selected node's Admin API and saved Basic Auth credentials instead of the bootstrap Caddy client or an unauthenticated request.
- The System health panel now clearly separates CaddyUI-host uptime/load/memory from selected-node Caddy request/upstream telemetry, and the certificate tile is labeled as selected-node certificate definitions.

## [2.25.3] - 2026-08-15 - Certificate and log-stream review follow-up

### Fixed

- The persistent certificate monitor now receives Caddy's DEBUG `events/cert_obtained` records through a dedicated named logger while filtering unrelated event and TLS debug traffic out of the in-memory Server Logs ring.
- Startup certificate reconciliation probes and verifies every identifier independently. A valid certificate for one name in a multi-domain managed definition can no longer mark unverified sibling names as Issued.
- Server Logs retention now evicts the oldest entry ID when the 500-row display limit is reached, regardless of the active visual sort order.

### Changed

- Added regression coverage for all three late automated review findings on PR #31.

## [2.25.2] - 2026-08-14 - Observability reliability follow-up

### Fixed

- Analytics and fleet access-log forwarding no longer select a CaddyUI-owned logger as an HTTP server's default. Existing console, journal, file, and per-host logger configuration is preserved, while legacy v2.25.0/v2.25.1 overrides are repaired automatically.
- Certificate lifecycle success can no longer regress to **Obtaining** when Caddy emits its post-issuance `releasing lock` cleanup line. Structured certificate events are also recognized as authoritative lifecycle signals.
- Managed certificates with missing or stale obtaining/renewing history are reconciled at startup and periodically from the certificate actually served by each managed Caddy node. Retry, error, and revoked states remain visible until Caddy reports a real recovery.
- Server Logs now shows whether its live stream is connected or reconnecting and provides a one-click **Refresh / reconnect** action.

### Added

- Sortable columns on the Server Logs, custom certificate, and Caddy-managed certificate tables.
- A **Refresh status** action on the Certificates page.
- Regression coverage for existing Caddy logging preservation, lifecycle cleanup ordering, startup certificate reconciliation, and the new operational UI controls. ([#26](https://github.com/X4Applegate/caddyui/issues/26))

## [2.25.1] - 2026-08-14 - SQLite upgrade hotfix

### Fixed

- Existing SQLite installations now add the new analytics `server_id` and `server_name` columns before creating the fleet-attribution index. This fixes the CaddyUI startup crash introduced by v2.25.0 while preserving existing analytics rows as legacy/unattributed data.
- Added a regression test that opens and migrates the pre-v2.25.0 analytics schema, verifies the original event data, and confirms the new index is created.

## [2.25.0] - 2026-08-14 - Fleet observability and certificate lifecycle

### Added

- **Certificate lifecycle visibility** projects Caddy's structured TLS logs into per-node states such as obtaining, renewing, retry scheduled, issued, revoked, and issuance error. Managed-certificate lists and live server probes now show the latest actionable message instead of an unconditional green status. Only the compact latest state is persisted; raw logs are not. ([#26](https://github.com/X4Applegate/caddyui/issues/26))
- **Ephemeral Server Logs** gives administrators an in-app, structured runtime stream for a selected managed Caddy node with level and text filters. Full capture leaves Caddy's normal logs unchanged, stays in memory, and automatically disables after 15 minutes. ([#27](https://github.com/X4Applegate/caddyui/issues/27))
- **Authoritative fleet attribution** stamps every analytics event with the Caddy node that handled the request. Live Traffic, Analytics, host drill-downs, and CSV exports can distinguish and filter nodes even when load-balanced servers share the same hostname. ([#28](https://github.com/X4Applegate/caddyui/issues/28))

### Changed

- CaddyUI installs additive named log streams for analytics, certificate events, and temporary runtime capture. Existing Caddy container, journal, and file log outputs remain unchanged.
- Existing analytics rows migrate as legacy/unattributed data instead of guessing a source server from current route ownership.
- SQLite and MariaDB schemas now store access-event server identity and the latest certificate lifecycle projection, with parity and migration coverage for both backends.

## [2.24.0] - 2026-08-13 - Detailed Prometheus metrics

### Added

- **Fleet-scoped Prometheus metrics controls** in Settings enable Caddy HTTP metrics, per-host labels, and `observe_catchall_hosts` on explicitly selected managed servers. The latter is validated against each target and requires Caddy 2.11 or newer. ([#25](https://github.com/X4Applegate/caddyui/issues/25))
- The Metrics card shows the private `/metrics` scrape target derived from each selected server's protected Admin URL and warns against exposing Caddy's unauthenticated admin port publicly.
- Metrics can be configured even on a fresh Caddy server with no CaddyUI-managed routes or certificates.

### Fixed

- Routine CaddyUI route syncs now have an explicit regression guarantee that global/app-level metrics loaded from a Caddyfile or written through the admin API remain untouched unless the administrator selects that server for CaddyUI metrics management. Detailed `per_host`, `observe_catchall_hosts`, and externally managed fields such as `otlp` are preserved.

### Changed

- The repository's custom Caddy image is pinned to Caddy 2.11.4 so the shipped Compose build supports catch-all host metrics deterministically.

## [2.23.2] - 2026-08-13 - Persistent guidance toast fix

### Fixed

- Permanent Settings guidance for Ollama model sizing, Porkbun API access, Route 53 IAM permissions, and CrowdSec modules now remains inline instead of being recreated as warning toasts on every page load.
- Toast auto-conversion now uses explicit `data-toast` markers rather than inferring notification intent from presentation colors. Transient success, warning, and error feedback still appears as toasts without swallowing informational cards, status pills, or documentation callouts.

## [2.23.1] - 2026-08-12 - Route 53 DNS-01 reliability

### Fixed

- Route 53 DNS-01 automation now pins Caddy's provider configuration to the exact public hosted zone selected in CaddyUI. This prevents `_acme-challenge` TXT records from landing in a similarly named or split-horizon zone. ([#24](https://github.com/X4Applegate/caddyui/issues/24))
- Managed DNS automation policies now replace stale policies for the same certificate subjects while preserving unrelated and catch-all policies.
- DNS-01 provider configuration is included in Caddy's preflight validation, so a missing provider module or invalid configuration is reported before route subtrees are changed.
- Saving managed DNS with public A-record creation enabled now gives an actionable form error when the selected Caddy server has no public IP, instead of failing later at the provider.

### Added

- Proxy hosts, redirections, and advanced routes can disable **Create public A records** while continuing to use the selected provider and zone for ACME DNS-01. This supports internal and split-DNS services without publishing a WAN address.
- DNS-01-only mode is persisted across SQLite and MariaDB, preserved as target-specific policy during fleet sync, and shown explicitly in deployment status.

## [2.23.0] - 2026-08-12 - Amazon Route 53 managed DNS

### Added

- **Amazon Route 53 provider support** for public hosted-zone discovery and managed A-record creation, collision detection, retargeting, and cleanup across proxy hosts, redirections, and advanced routes. Existing records are never overwritten automatically. ([#24](https://github.com/X4Applegate/caddyui/issues/24))
- Route 53 credentials in Settings support long-lived IAM access keys plus optional STS session tokens and partition-specific regions. The access-key pair is also emitted to Caddy for ordinary and wildcard DNS-01 certificate issuance.
- The custom Caddy image now builds `github.com/caddy-dns/route53` v1.6.2, with regression tests covering provider configuration, pagination, aliases, and exact record-set deletion.
- The in-app guide includes a scoped IAM policy template covering the CaddyUI record lifecycle and Caddy's DNS-01 challenge flow.

### Security

- Private Route 53 hosted zones are intentionally excluded from the managed-DNS picker because public ACME resolvers cannot query them and split-horizon duplicate names are easy to select accidentally.
- Record cleanup preserves the complete Route 53 record-set shape for the exact-delete semantics required by AWS. CaddyUI refuses to delete Traffic Flow-managed records so it cannot leave a billable traffic-policy instance orphaned.

### Changed

- DNS credential descriptors can now mark region/session fields optional, and blank non-secret settings can be cleared without disturbing saved secret values.

---

## [2.22.0] - 2026-08-12 - Idempotent fleet configuration sync

### Added

- **One-click full routing sync** on Administration → Caddy Fleet merges every proxy host, redirection, advanced route, and managed certificate definition from the environment selected in the application shell into another managed Caddy server. Target-only routes remain intact, while target-specific DNS records and custom certificate choices are preserved. ([#23](https://github.com/X4Applegate/caddyui/issues/23))
- Fleet deployments now persist source-to-target resource mappings so later source edits—including hostname, label, and managed-certificate subject changes—update the same target rows.

### Fixed

- **“Also deploy to” is now idempotent.** Repeating a proxy, redirection, or managed-certificate deployment updates the existing target resource instead of inserting a duplicate.
- Cross-deploy validates managed source/target environments and applies the same proxy/redirect domain-collision safeguards as ordinary resource creation.
- Fleet copies no longer carry source DNS record IDs or custom certificate IDs into another server's configuration.

### Changed

- Added regression coverage for repeated deployment, tracked hostname changes, target-policy preservation, domain collisions, full routing sync, and SQLite/MariaDB schema parity.

---

## [2.21.2] - 2026-08-10 - Resilient analytics log forwarding

### Added

- **Analytics log forwarding can no longer make Caddy depend on CaddyUI at startup.** Settings → Analytics now exposes Caddy's network-writer `soft_start` option and enables it by default, so Caddy loads its config when the CaddyUI ingest listener is unavailable and sends logs to stderr until the connection recovers. ([#22](https://github.com/X4Applegate/caddyui/issues/22))
- **Configurable analytics connection timeout** limits network-writer connection attempts to 1–60 seconds and defaults to 5 seconds.

### Changed

- Enabled analytics loggers are reconciled across managed fleet servers when CaddyUI starts, allowing upgrades to apply the safer writer defaults without requiring an administrator to re-save Settings.
- Added regression tests for generated `soft_start` / `dial_timeout` JSON, upgrade defaults, explicit overrides, and startup reconciliation.

---

## [2.21.1] - 2026-08-10 - Proxy advanced config fleet validation

### Fixed

- **Proxy-host Advanced Config now validates against the selected Caddy Fleet server** instead of always adapting snippets through the default bootstrap client. Hosts saved while a non-primary server is selected no longer fail Advanced Config validation just because that environment uses a different admin URL or module set. ([#21](https://github.com/X4Applegate/caddyui/issues/21))
- Added a regression test covering request-scoped Advanced Config validation so future fleet changes keep using the active server's admin API during proxy-host save operations.

---

## [2.21.0] - 2026-08-01 - Fleet access logging and CrowdSec protection

### Added

- **Independent Caddy file access logs** in Settings, with fleet-server targeting, HTTP/HTTPS scope, native JSON or console encoding, absolute file path, maximum size, retained-file count, and retention-period controls.
- **Analytics-safe logging composition** preserves CaddyUI's existing network analytics logger when file logging is enabled; disabling either destination leaves the other destination intact.
- **CrowdSec bouncer integration** configures the `crowdsec` Caddy app and injects `http.handlers.crowdsec` before every protected CaddyUI-generated proxy, redirect, advanced, and plain-HTTP route.
- **CrowdSec fleet controls** include selected servers, masked keep-existing API keys, streaming mode, refresh interval, hard-fail policy, exact-host exclusions, path-pattern exclusions, pre-save module validation, and a live LAPI connection test.
- **Configurable client IP headers** complement trusted proxy ranges so CrowdSec and access logs can use Caddy's resolved client IP behind Cloudflare or another load balancer.
- The repository's custom Caddy build now includes `github.com/hslatman/caddy-crowdsec-bouncer/http`, and the Compose stack persists `/var/log/caddy` in a named volume.

### Fixed

- Trusted proxy and client-IP-header settings are now written to both CaddyUI-generated HTTP servers during sync and stale values are removed when cleared.

---

## [2.20.2] - 2026-07-30 - Fleet API and TLS/version reliability

### Fixed

- **Version checks now follow every Docker Hub tag page** and select the highest semantic version across the complete repository. Installations no longer report an old `v2.9.x` release after newer tags move beyond the first page.
- **Port-qualified proxy and redirection domains now use port-free Caddy host matchers and certificate identities**. A host such as `project.sub.example.com:8000` correctly reuses a managed `*.sub.example.com` wildcard instead of attempting an invalid exact certificate order containing `:8000`.
- DNS-01 automation subjects, custom-certificate exclusions, wildcard discovery, and cross-server wildcard deployment now share the same normalized hostname behavior.

### Added

- **Read-only fleet API**: authenticated clients can call `GET /api/v1/servers` with a session or API token to retrieve server IDs, names, admin URLs, management types, health, Caddy versions, tags, and last-contact timestamps without scraping the Caddy Fleet page.
- The fleet response intentionally excludes admin credentials and public IP configuration. It is available to every authenticated role, matching the fleet switcher already rendered in the signed-in application shell.

---

## [2.20.1] - 2026-07-29 - Actionable unused-certificate cleanup

### Fixed

- **Unused certificate recommendations now identify the certificates** instead of linking to an unfiltered list with only a count.
- **Managed ACME definitions are no longer reported as unused**. Standalone managed and wildcard certificates are intentionally automated by Caddy and are not attached through a resource `certificate_id`.
- Certificate usage is checked against every proxy host, redirection, and advanced route in the current environment, preventing tenant-scoped views from incorrectly labeling a shared certificate as unused.

### Added

- **Filtered cleanup view**: the Operations recommendation opens `/certificates?usage=unused`, where only unassigned PEM/file-path certificates appear and every row carries an **Unused** marker.
- **Named dashboard detail**: the recommendation includes the first affected certificate names before the operator leaves Operations.
- **Persistent dismissal**: administrators can dismiss the cleanup recommendation for the selected Caddy environment. The exact unused-certificate set is remembered; the recommendation automatically returns if a different certificate becomes unused later.
- **Cleanup guidance** explains that assigning or deleting the listed certificates clears the condition.

---

## [2.20.0] - 2026-07-29 - Enterprise workflows and guided operations

### Added

- **First-run account wizard**: new installations begin with a clear four-stage operating journey—create the administrator, connect Caddy, secure the account, and publish the first service.
- **Live readiness guide**: **Getting Started** derives progress from the actual selected Caddy environment, TOTP state, DNS profiles, and proxy inventory instead of storing a dismissible tutorial flag. Administrators can return to it whenever an environment changes.
- **Guided service publishing**: new proxy hosts now use a focused Hostname → Upstream → Policy → Review workflow. The final review shows the effective hostname, upstream, HTTPS policy, DNS automation, and initial state before CaddyUI writes configuration.
- **Advanced-editor escape hatch**: experienced operators can open the complete proxy-host editor with one click. Existing hosts continue to use the full editor, and guided creation preserves every established advanced default.
- **Global create menu**: the persistent application bar provides direct entry points for publishing a service, creating a redirection, adding a certificate, or building an advanced route.
- **Environment readiness on Operations**: incomplete environments receive a compact, actionable readiness summary that links back to the live guide.

### Changed

- **Semantic color contract** is now explicit and consistent: blue means action/current context, green means healthy/enabled/completed, amber means pending/degraded/maintenance, red means failure/offline/destructive, violet means TLS/automation/managed policy, and gray means disabled/unknown/informational.
- **Caddy fleet workflow** now presents registered environments as an operational inventory with environment, health, admin endpoint, management policy, last contact, and scoped actions.
- **Caddy connection form** now follows an Identify → Connect → Authorize sequence and explains safe admin-API connectivity before configuration is saved.
- **Proxy Hosts** has an enterprise page header, workflow language, and a primary **Publish service** action.
- **Required readiness** uses four foundations. DNS automation remains visible as an optional capability and never prevents an environment from reaching 100% readiness.
- **Navigation terminology** now uses **Caddy Fleet** and **Publish service** consistently where those labels better describe the operator's goal.

### Accessibility

- Guided steps expose current-state semantics, native form validation, predictable Back/Continue controls, keyboard focus targets, and a review stage before submission.
- Setup, onboarding, publishing, fleet, and connection workflows have dedicated compact layouts for narrow screens and retain the existing reduced-motion behavior.
- The enterprise workflow system supports light, dark, Carbon Orange, Forest, Rose, and Indigo themes through shared semantic tokens.

---

## [2.19.0] - 2026-07-29 - MariaDB and large-installation performance

### Added

- **Optional MariaDB backend**: set `CADDYUI_DB_DRIVER=mariadb` and `CADDYUI_DB_DSN` to run CaddyUI on MariaDB while SQLite remains the default.
- **Automatic MariaDB schema and migrations**: fresh databases receive the complete CaddyUI schema, including all current proxy-host fields and performance indexes.
- **Read-only SQLite → MariaDB migration command**: `caddyui migrate-db --from-sqlite /data/caddyui.db` preserves IDs and relationships, copies in bounded transactions, rejects non-empty destinations, and supports `--skip-analytics` for oversized traffic histories.
- **MariaDB deployment overlay and CI**: `docker-compose.mariadb.yml` provides a health-checked MariaDB 11.4 service; CI validates schema parity, core resource queries, and cross-database migration.

### Performance

- **Proxy Hosts traffic lookup** now queries only domains visible on the page. SQLite uses the existing `(host, ts)` covering index instead of scanning the complete analytics history.
- **Post-render upstream checks** start after the browser's initial paint and pause while the tab is hidden.
- **List-page indexes** cover proxy ordering, advanced routes, certificate options, and last-sync activity lookups.
- **Portable daily rollups** use timestamp ranges instead of engine-specific date conversion, improving index use on both SQLite and MariaDB.

### Changed

- Sessions, login throttling, activity retention, settings upserts, and analytics rollups now use portable SQL shared by both database backends.
- Settings explains that MariaDB backups belong to the database platform; Caddy configuration snapshots continue to work normally.

---

## [2.18.0] - 2026-07-29 - Enterprise operations UI

### Added

- **Enterprise operations center**: the dashboard now organizes active-server identity, route inventory, host health, traffic, system telemetry, recommendations, fleet status, recent changes, and live upstream reachability into one operational hierarchy.
- **Semantic design system**: reusable surface, border, text, brand, status, spacing, radius, shadow, panel, button, metric, table, and empty-state primitives establish a consistent foundation for future page migrations.
- **Persistent command search**: desktop users can open the existing resource search directly from the top bar; the button uses the same reset, fetch, focus, and keyboard navigation workflow as `Ctrl/⌘+K`.
- **Workflow-first actions**: Create proxy host, Sync Caddy, and Manage servers are visible at the point of use. The create action remains hidden for read-only viewers.

### Changed

- **Application navigation**: destinations are regrouped into Overview, Traffic, Observe, Configuration, Developer, and Administration sections without changing routes or role-based access.
- **Environment context**: the active Caddy server and status are promoted in both the sidebar and persistent top bar, with faster switching in multi-server installations.
- **Mobile shell**: the previous stacked mobile toolbars are consolidated into one compact bar with navigation, environment, search, theme, and account controls.
- **Dashboard density**: redundant cards are consolidated into structured panels and responsive data grids that scale from a phone to a wide operations display.
- **Dashboard documentation**: the README screenshot now reflects the enterprise operations layout.

### Accessibility

- **Keyboard focus visibility** is standardized across links, buttons, inputs, selects, textareas, and disclosure controls.
- **Reduced-motion support** disables nonessential application-shell transitions and animations when requested by the operating system.
- **Responsive validation** covers 390 px mobile and 1440 px desktop layouts without horizontal page overflow.

---

## [2.17.3] - 2026-07-29 - Visible certificate selection for Auto TLS

### Added

- **Certificate identity in the Caddy-managed table**: the Certificates page now shows which certificate each Auto TLS domain uses. Hosts covered by a managed wildcard display that certificate's CaddyUI name; hosts without wildcard coverage display **Direct certificate**.
- **Responsive certificate identity**: the same wildcard/direct distinction appears in both the desktop table and mobile certificate cards.

---

## [2.17.2] - 2026-07-29 - Enforced wildcard reuse and live renewal visibility

### Fixed

- **Auto TLS now reuses managed wildcards**: exact proxy, redirect, and advanced-route hostnames covered by a standalone managed wildcard are added to Caddy's `automatic_https.skip_certificates` list. HTTPS remains enabled, but Caddy no longer obtains an unnecessary exact-host certificate and instead serves the wildcard already managed in its cache.
- **Safe wildcard boundaries**: only exact hostnames covered by a one-label wildcard are skipped. The wildcard subject itself remains eligible for DNS-01 issuance; apex and multi-level names still obtain their own certificate unless separately covered.

### Added

- **Live per-server managed certificate status**: editing a managed certificate now shows every configured Caddy server, whether the definition is deployed there, the certificate actually served, issuer, expiration timestamp, days remaining, and renewal problems such as expired, mismatched, or unreachable certificates.
- **Wildcard-safe certificate probing**: CaddyUI uses a synthetic wildcard-covered SNI name and connects directly to each Caddy server, so a standalone wildcard can be inspected without creating public DNS for a fake hostname.
- **Managed wildcard documentation**: the GitHub README and Docker Hub overview now include the complete setup, multi-server deployment, Auto TLS reuse, provider-module requirement, and renewal-status workflow.

---

## [2.17.1] - 2026-07-29 - Multi-server wildcard certificate workflow

### Added

- **Managed certificate cross-deploy**: Certificates → New/Edit can copy a managed ACME DNS-01 definition to selected Caddy servers. Each server obtains and renews its own certificate and private key; secrets and certificate material are not copied between Caddy instances.
- **Automatic wildcard discovery during proxy cross-deploy**: when “Also deploy to” is selected on a proxy host, CaddyUI finds managed certificates on the source server that cover the hostname and ensures equivalent definitions exist on every target. This works for servers added later without permanent cross-server certificate links.
- **Wildcard matching safeguards**: automatic reuse follows WebPKI semantics—`*.example.com` covers `app.example.com`, but not the apex or multi-level `deep.app.example.com`.

### Fixed

- **Managed certificate expiry display**: standalone ACME rows now show **Auto-renewed** in the Expires column instead of an unexplained blank value.
- **Multi-server form guidance**: certificate and proxy forms now explain which configuration is replicated, that each Caddy instance owns its own key/order, and how managed wildcards are reused.

---

## [2.17.0] - 2026-07-29 - Standalone managed wildcard certificates

### Added

- **Managed ACME source on Certificates**: create `*.example.com`, `*.sub.example.com`, or ordinary SAN certificates using any saved DNS credential profile. Caddy obtains and renews them through DNS-01; CaddyUI never stores or exports the private key.
- **Certificate-only wildcard routes**: managed entries emit a terminal 404 fallback host route, which instructs Caddy Automatic HTTPS to manage the requested subjects without requiring a fake proxy upstream. Real proxy and redirect routes retain priority and reuse the wildcard certificate.
- **Guided setup**: the certificate form and built-in documentation explain the Settings → DNS prerequisite, provider-module requirement, expected 404 fallback, and how Caddy reuses the certificate.

### Changed

- **Certificate selectors stay unambiguous**: managed ACME entries do not appear in the custom-certificate dropdown because they are automatically selected by SNI rather than attached as uploaded PEM material.

---

## [2.16.10] - 2026-07-28 - DNS automation sync compatibility

### Fixed

- **Fresh Caddy DNS-01 sync**: Managed DNS automation policies now create the missing `apps.tls` configuration branch before writing `apps.tls.automation`. This prevents `sync_apply_automation_failed` with Caddy's `invalid traversal path at: config/apps/tls/automation` error on installations that do not already have a TLS app.
- **Existing TLS settings preserved**: installations that already have `apps.tls` continue using the narrow automation-only update, preserving unrelated TLS configuration and avoiding unnecessary TLS module reprovisioning.

---

## [2.16.9] - 2026-07-26 - Caddy HTTP listener compatibility

### Fixed

- **Default port-80 sync failure**: CaddyUI now owns one explicit HTTP server for both open-HTTP hosts and Force SSL redirects, while disabling Caddy's competing automatic redirect listener. Sync works with Caddy's default `http_port` and no longer requires moving that port as a workaround.
- **Force SSL routing**: proxy hosts, redirections, and advanced routes with Force SSL enabled receive a CaddyUI-managed permanent HTTPS redirect; routes with Force SSL disabled continue serving normally over both HTTP and HTTPS.
- **Safe listener transitions**: sync disables Caddy's automatic redirect listener before creating the CaddyUI listener, and reverses that order when removing it, so live subtree updates never attempt to bind port 80 twice.

---

## [2.16.8] - 2026-07-25 - Faster Proxy Hosts page

### Fixed

- **Proxy Hosts page load time**: the list now selects only the 19 fields it renders instead of loading and scanning every optional proxy-host field, including large advanced-config, header, rule, and custom-page blobs.
- **Duplicate live Caddy request**: the separate Live upstream status panel no longer starts a second Caddy admin request automatically when the page opens. Row health continues loading normally; the detailed panel refreshes on demand.
- **Health endpoint query size**: live row-health checks reuse the lightweight proxy-host summary query.

---

## [2.16.7] - 2026-07-25 - DNS-01 certificate support and Caddy sync compatibility

### Added

- **DNS-01 for every Managed DNS provider**: proxy hosts, redirections, and advanced routes with Managed DNS selected now reuse those credentials for Let's Encrypt DNS-01 issuance. Supported providers are Cloudflare, Porkbun, Namecheap, GoDaddy, DigitalOcean, and Hetzner; the connected Caddy build must include the matching `caddy-dns` module.
- **All-provider Caddy build**: `Dockerfile.caddy` now includes the six DNS provider modules supported by CaddyUI.

### Fixed

- **Caddy sync `skip_redirects` rejection**: CaddyUI no longer emits the unsupported `automatic_https.skip_redirects` field. Hosts with Force SSL disabled are served through an explicit CaddyUI-owned `:80` server, matching Caddy's native Caddyfile adaptation while retaining HTTPS on `:443`.
- **Affected config cleanup**: sync removes any stale `skip_redirects` key before validation, so existing installations recover on their next sync.

---

## [2.16.6] - 2026-07-24 - MCP community integration and token-scope hardening

### Added

- **Community MCP integration docs**: added a README link to the community-maintained [CaddyUI-MCP](https://github.com/loryanstrant/CaddyUI-MCP) project, with guidance to use dedicated users and narrow API token scopes for agent automation.
- **API token scope documentation**: the REST API reference now explains `read_only`, `proxy_write`, and `full` token behavior, including the expectation that integrations managing redirections, raw routes, or certificates need a full-access token from an appropriately limited user.

### Fixed

- **`proxy_write` API token enforcement**: `proxy_write` bearer tokens are now limited to writes under `/api/v1/proxy-hosts`. Other write routes remain read-only for that token scope instead of behaving like full access.

> `:preview`, `:stable`, `:latest` updated. Pinned tag `:v2.16.6` published.

---

## [2.16.3] - 2026-07-21 - Dashboard recommendations and CI gate

### Added

- **Dashboard recommended actions**: the dashboard now surfaces a compact advisor panel for actionable operational issues, including down upstreams, maintenance mode, SSL-disabled enabled hosts, incomplete managed DNS, missing DNS profile references, expired or soon-expiring custom PEM certificates, stale or missing syncs, missing snapshots, disabled 2FA enforcement, and an empty admin IP allowlist.
- **Basic Go CI gate**: added a GitHub Actions workflow that runs `go test ./...`, `go vet ./...`, and `go build ./cmd/caddyui` on pushes and pull requests to `main`.
- **Dashboard advisor tests**: added focused unit tests covering operational recommendations, admin hardening recommendations, certificate expiry detection, and recommendation noise limits.

> `:preview`, `:stable`, `:latest` updated. Pinned tag `:v2.16.3` published.

---

## [2.16.2] - 2026-07-21 - Proxy Hosts loading speed hotfix

### Fixed

- **Proxy Hosts page slowdown after v2.16.1**: the new bulk certificate selector now loads lightweight certificate options (`id`, `name`, `domains`) instead of full certificate PEM/key payloads. This avoids dragging private key blobs into the proxy-host list render path.

> `:preview`, `:stable`, `:latest` updated. Pinned tag `:v2.16.2` published.

---

## [2.16.1] - 2026-07-21 - Bulk proxy certificate assignment

### Added

- **Bulk apply certificates for proxy hosts**: the proxy-host bulk action bar now includes a certificate selector. Select multiple proxy hosts, choose a custom certificate or `Auto / ACME`, and apply once.

### Changed

- **Single sync after bulk certificate changes**: CaddyUI updates the selected proxy hosts and syncs Caddy once with TLS refresh, avoiding the old one-host-at-a-time workflow when rotating renewed certificates across many containers.

> `:preview`, `:stable`, `:latest` updated. Pinned tag `:v2.16.1` published.

---

## [2.16.0] - 2026-07-21 - Multiple DNS credential profiles

### Added

- **Multiple Cloudflare DNS credential profiles**: Settings → DNS now supports additional named Cloudflare profiles, each with its own API token, proxy mode, and zone allow-list. This lets one CaddyUI install manage domains split across multiple Cloudflare accounts or tokens.
- **Per-host DNS profile selection**: proxy hosts, redirection hosts, and raw routes can pick a specific DNS credential profile while the legacy provider-wide settings continue to work unchanged.

### Changed

- **Managed DNS lifecycle**: zone loading, existing-record checks, record create/delete, public-IP retargeting, and wildcard DNS-01 automation now resolve credentials from the selected profile.
- **Safety guard**: if a saved row references a deleted/missing DNS profile, provider calls no-op instead of falling back to the global token and risking changes in the wrong account.

> `:preview`, `:stable`, `:latest` updated. Pinned tag `:v2.16.0` published.

---

## [2.15.3] - 2026-07-21 - Security dependency refresh

### Security

- **Dependabot crypto alerts**: updated `golang.org/x/crypto` from `v0.45.0` to `v0.52.0`, resolving the open GitHub Dependabot alerts for the module.
- **Go toolchain**: updated the module and Docker build stage to Go 1.25 so the patched crypto module can be used.
- **Transitive modules**: refreshed `golang.org/x/sys` from `v0.38.0` to `v0.45.0` via `go mod tidy`.

> `:preview`, `:stable`, `:latest` updated. Pinned tag `:v2.15.3` published.

---

## [2.15.2] - 2026-05-25 - Simple mode keeps DNS & TLS visible

### Fixed

- **Proxy form Simple mode**: DNS and TLS sections (`ph-dns`, `ph-tls`) now stay visible in Simple mode — those are the two most essential sections for any proxy host. Previously Simple mode hid everything including those, making it unusable. All other advanced sections (Security, Headers, Path routing, Rewrites, etc.) remain hidden until Advanced mode is selected.

> `:preview`, `:stable`, `:latest` updated. Pinned tag `:v2.15.2` published.

---

## [2.15.1] - 2026-05-25 - Cache-bust static assets so new themes load immediately

### Fixed

- **Static asset cache-busting**: `app.css`, `app.js`, and `htmx.min.js` URLs now include `?v={{.AppVersion}}` so browsers always fetch the latest version after an upgrade instead of serving the 24h-cached old file. This was why the Forest / Rose / Indigo themes appeared as blue on first load — the new CSS never arrived.

> `:preview`, `:stable`, `:latest` updated. Pinned tag `:v2.15.1` published.

---

## [2.15.0] - 2026-05-25 - Major UI overhaul: toasts, sparklines, themes, cert bars, quick-mode form

### Added

- **Toast notifications**: all form success/error/warning banners now slide in as auto-dismissing toasts (bottom-right, spring animation). Errors stay until dismissed. Maintenance banners remain inline. `window.caddyuiToast(msg, type, duration)` exposed for programmatic use.
- **Dashboard sparklines**: the three stat cards (Requests / Visitors / Bandwidth) now show a 7-day trend sparkline inline with the number. Fetched from new `/api/dashboard-sparklines` endpoint after first paint.
- **Certificate expiry progress bars**: each certificate now shows a thin horizontal bar below the name — green (≥ 60 d), yellow (< 60 d), amber (< 30 d), red (< 15 d / expired). Visual urgency at a glance in both mobile cards and desktop table.
- **3 new color themes**: Forest Green, Rose / Crimson, Deep Indigo — each with full light + dark palette. Theme picker in Settings now offers 5 options (+ existing Default Slate Blue and Carbon Orange).
- **Proxy form Simple / Advanced mode**: a pill toggle above the proxy host form hides all `<details>` expansion sections in Simple mode, showing only Domain, Forward Host/Port, and SSL — perfect for new users. Preference persisted to `localStorage`. Defaults to Simple on `/new`, Advanced on edit.
- **Toast container** (`#toast-container`) added to layout — `pointer-events: none` wrapper so it never blocks clicks.

### Fixed

- **Dark mode inconsistency in Settings**: all `dark:*-gray-*` Tailwind utility classes in `settings.html` replaced with the canonical `ink-*` token system used everywhere else. Resolves card background mismatches in dark mode (e.g., `dark:bg-gray-900` vs the `.dark .bg-white` override).

### Backend

- **`GET /api/dashboard-sparklines`**: new authenticated endpoint returning 7 days of daily `{ views, visitors, bandwidth }` totals scoped to the active server's hostnames. Used by JS sparkline renderer.
- **Color theme validation**: `postMyColorTheme` now accepts `forest`, `rose`, `indigo` in addition to `default` and `orange`.

> `:preview`, `:stable`, `:latest` updated. Pinned tag `:v2.15.0` published.

---

## [2.14.3] - 2026-05-15 - Fresh-install Caddy crash-loop fix

### Fixed

- **Fresh install**: `docker-compose.yml` command now bootstraps an empty `{}` config on first boot so Caddy starts cleanly when `autosave.json` doesn't exist yet on a fresh volume. Previously Caddy would crash-loop with `open /config/caddy/autosave.json: no such file or directory`. Existing installs are unaffected — the one-liner is guarded by `[ -f ... ] ||` and skips entirely when the file already exists. ([#7](https://github.com/X4Applegate/caddyui/issues/7))

### Docs

- `README.md` Quick Start and Agent mode compose examples updated with the bootstrap command.
- `DOCKERHUB.md` compose example updated with the bootstrap command and a fresh-install callout note.

> `:preview`, `:stable`, `:latest` updated. Pinned tag `:v2.14.3` published.

---

## [2.14.2] - 2026-05-13 - Porkbun API spec full compatibility

### Fixed

- **Porkbun domain struct**: added `securityLock`, `apiAccess`, and `notLocal` fields to the `Domain` struct - previously missing, silently dropped during decode. All three use the flexible `pbInt` type to handle string-or-int like the other integer fields.
- **Porkbun SSL import**: `publickey` field from `/ssl/retrieve` is now captured and returned in the `SSLBundle`.
- **Porkbun DNS create**: `id` field in the create-record response is now decoded as `string` (matching the v3 spec) instead of `json.Number`.

> `:preview`, `:stable`, `:latest` updated. Pinned tag `:v2.14.2` published.

---

## [2.14.1] - 2026-05-13 - Porkbun whoisPrivacy / autoRenew type fix

### Fixed

- **Porkbun JSON type mismatch**: Porkbun's `/domain/listAll` returns `whoisPrivacy` and `autoRenew` as quoted strings instead of bare integers. Added a private `pbInt` type with a custom `UnmarshalJSON` that accepts both forms. Resolves the "cannot unmarshal string into Go struct field Domain.domains.whoisPrivacy of type int" error on the Import from Porkbun and DNS pages. (Reported: issue #6)

> `:preview` updated. Pinned tag `:v2.14.1` published.

---

## [2.14.0] — 2026-05-13 · Porkbun SSL certificate import

### Added
- **Import from Porkbun**: new button on the Certificates page (visible when Porkbun API credentials are configured) that opens a domain picker and pulls the SSL bundle directly from your Porkbun account into CaddyUI as a stored PEM certificate. Uses the  Porkbun API v3 endpoint.
-  method added to the internal Porkbun client ().
- New page at  with domain dropdown (lists all Porkbun domains via ).

## [2.13.0] — 2026-05-10 · REST API v1 — full coverage for raw routes and certificates

> `:preview` updated. Pinned tag `:v2.13.0` published.

### Added

- **v2.13.0 — REST API v1 for raw routes.** Full CRUD + toggle: `GET /api/v1/raw-routes`, `GET /api/v1/raw-routes/{id}`, `POST /api/v1/raw-routes`, `PUT /api/v1/raw-routes/{id}`, `DELETE /api/v1/raw-routes/{id}`, `POST /api/v1/raw-routes/{id}/toggle`. Create/update accept `label`, `json_data`, `caddyfile_src`, `enabled`, `certificate_id`, `force_ssl`, `block_common_exploits`. Responses include the same fields plus `owner_email`, `created_at`, `updated_at`. Caddy is synced after every write. Requires write-scoped token or admin/write role for mutations.
- **v2.13.0 — REST API v1 for certificates.** Full CRUD: `GET /api/v1/certificates`, `GET /api/v1/certificates/{id}`, `POST /api/v1/certificates`, `PUT /api/v1/certificates/{id}`, `DELETE /api/v1/certificates/{id}`. Create/update accept `name`, `domains`, `source` (`pem` or `path`), `cert_pem`, `key_pem`, `cert_path`, `key_path`. Delete is blocked with HTTP 409 if the certificate is still referenced by any proxy host, redirection host, or raw route. Respects the existing per-user ownership model — non-admin users see only their own uploads plus global (admin-owned) certs.
- **v2.13.0 — `models.ToggleRawRoute`.** Added `ToggleRawRoute` to the models package (mirrors `ToggleProxyHost` / `ToggleRedirectionHost`) to support the new API toggle endpoint cleanly.

---

## [2.12.54] — 2026-05-10 · REST API v1 — full proxy host field coverage + docs fixes

>  `:preview` updated. Pinned tag `:v2.12.54` published (multi-arch `linux/amd64` + `linux/arm64`).

### Added / Fixed

- **v2.12.54 — PUT /api/v1/proxy-hosts/{id} now applies all 42 fields.** The update handler previously merged only 16 of the 42 fields accepted by the create endpoint — CORS settings, compression, security headers, TLS minimum version, health-check URI/interval/method, maintenance message, upstream timeout, keepalive connections, sticky sessions, load-balancer policy, strip-response headers, blocked agents, upstream SNI, HSTS preload, max connections per host, upstream retries, force-HTTP/1, proxy protocol, extra upstreams, basic-auth enabled, and certificate ID were all silently ignored on PUT. Every field in `apiProxyHostInput` is now applied on update (strings: merge if non-empty; booleans/ints: always applied).
- **v2.12.54 — API docs corrected field names.** The `/api/docs` reference page used wrong field names in several examples: `domain_names` → `domains`, `forward_domain_name` → `forward_domain`, `http_code` → `forward_http_code`. Examples now show the actual JSON keys the API returns and include the full set of response fields.

---

## [2.12.53] — 2026-05-03 · Multi-provider AI + Lighthouse 99/100/100/100 + Caddyfile export + bug fixes (cumulative)

> **Patch wave on top of v2.12.35.** Pinned tag `:v2.12.53` (multi-arch `linux/amd64` + `linux/arm64`). `:latest` + `:stable` retag from v2.12.35 → v2.12.53. `:preview` rolls on every dev push.

Eighteen patch versions in one cumulative entry, covering the multi-provider AI assistant (v2.12.36), the long performance + accessibility wave that took PageSpeed from ~30 to **99 desktop / 76 mobile / 100 a11y / 100 SEO / 100 best-practices** on `/login`, the new Caddyfile export, and a critical SQL-INSERT column-count fix that affected fresh installs of v2.12.48–v2.12.52.

### Critical fix (v2.12.53)

- **v2.12.53 — proxy host INSERT had 331 placeholders for 330 columns.** Introduced in v2.12.52 when `disable_upstream_compression` was added and an unrelated field was partly reverted, leaving one stray `?` in the `VALUES (...)` line. Reproducible on a fresh DB: any "New Proxy Host" submit failed with `SQL logic error: 331 values for 330 columns (1)`. Reported via [issue #5](https://github.com/X4Applegate/caddyui/issues/5). Fixed by regenerating the `VALUES` line via Python so the count is provably correct, plus an audit script in the commit message that catches this kind of regression across every INSERT in `models.go`.
- **v2.12.53 — friendly bind-mount permission error.** Bind-mount users on docker-compose / podman-compose used to hit cryptic SQLite "unable to open database file (1)" errors when the host directory wasn't owned by uid 10001. The binary now probes `/data` writability at startup and prints an actionable multi-line error pointing at the three reasonable fixes (chown / `--user 0:0` / named volume).

### Caddyfile export (v2.12.49 + v2.12.50)

- **v2.12.49 — Caddyfile export, full-server.** New `GET /proxy-hosts/export-all.caddyfile` endpoint + UI button next to "Export JSON". Exports every enabled proxy host, redirection, and raw route on the active server as a Caddyfile, round-trippable through the existing `/caddyfile-import` paste flow for the directives it contains. Same RBAC scoping as the JSON exports — admin gets the full server config, non-admin only their own resources. Stable sort by hostname for diffability. Per-host `# Notes:` block lists settings that don't fit cleanly into Caddyfile syntax (maintenance windows, basic-auth users, scheduled blocks, IP allow/deny, URL rewrites, path-based upstreams, blocked agents) so users see what was elided rather than silently losing it on round-trip.
- **v2.12.50 — Caddyfile export, per-host.** Single-host download from the proxy-host edit page. Same renderer as the full-server export.

### Notification channels (v2.12.51)

- **v2.12.51 — ntfy.sh notification channel + sendNotification fan-out wrapper.** Adds [ntfy.sh](https://ntfy.sh) alongside the existing webhook + email notification channels. Useful for self-hosted push notifications without running a Discord/Slack workspace. Configure in **Settings → Notifications**: ntfy server URL (default `https://ntfy.sh`), topic name, optional auth token. The new `sendNotification` wrapper fans out cert-expiry / upstream-down events to every enabled channel in one call.

### Performance + accessibility wave (v2.12.38 → v2.12.48)

| Version | Change | Mobile | Desktop |
|---|---|---|---|
| ~v2.12.37 baseline | Pre-tuning | ~30–40 | ~50–60 |
| v2.12.38 | `Cache-Control: max-age=86400` on `/static/*` + custom request/response header `+ Add` buttons (the buttons existed but had no JS click handler) | ~40 | ~70 |
| v2.12.39 | Self-host Inter variable font + htmx (drop fonts.gstatic.com + unpkg.com from cold loads); service-worker rewrite (auto-purges stale caches per release) | ~50 | ~80 |
| v2.12.40 | Preload Inter font, preconnect cdn.tailwindcss.com | ~55 | **91** |
| v2.12.41 | Externalize 28 KB inline JS to `/static/app.js` (cached across navigations); TBT 2,230 ms → 690 ms | ~55 | ~95 |
| v2.12.42 | Preload `app.js`, defer non-critical `/api/version-check` + `/api/ai/status` past Lighthouse's measurement window; TBT 690 ms → 0 ms | 55 | ~96 |
| v2.12.43 | `auth.css` for `/login` (24 KB precompiled, drops 124 KB Tailwind CDN runtime on the page Lighthouse always tests) | **76** | ~99 |
| v2.12.44 | Section anchor pills on the proxy host form, ordered by usage frequency | 76 | 99 |
| v2.12.45 | Physical reorder of proxy host form sections to match the pill priority | 76 | 99 |
| v2.12.46 | `aria-current="page"` on active nav link, `aria-label`s on icon-only buttons, skip-to-main-content link | 76 | 99 |
| v2.12.47 | `<label for>` ↔ `<input id>` associations on every unauth page (login, setup, forgot/reset-password, accept-invite) | 76 | 99 |
| v2.12.48 | `<meta name="description">` on every page for SEO 100 | **76** | **99** |

End state on `/login`: **Performance 99 · Accessibility 100 · Best Practices 100 · SEO 100** with FCP 0.5 s, LCP 0.9 s, TBT 0 ms, CLS 0.001. Mobile 76 with the same metrics shape (FCP/LCP higher only because of Lighthouse's simulated 4× CPU + 1.6 Mbps mobile network — a residential ISP can't beat that without Cloudflare in front).

### Multi-provider AI assistant (v2.12.36 → v2.12.37)

- **v2.12.36 — AI assistant supports any backend.** New provider selector in **Settings → AI assistant**: Ollama (local) / Ollama Cloud / Anthropic Claude (Haiku 4.5 / Sonnet 4.6 / Opus 4.7) / any OpenAI-compatible API (also drives OpenRouter, Groq, Together, vLLM, LM Studio). Each provider has its own URL/key/model fields with show/hide JS. Three Go adapter funcs (`aiCallOllama`, `aiCallAnthropic`, `aiCallOpenAI`) translate messages + tool definitions to each provider's schema and normalize back to the existing `{reply, tool_calls}` contract so the chat panel didn't need to change. Adapters handle the per-provider quirks: Anthropic puts `system` at the top level (not in messages), tools use `input_schema` (no `function` wrapper), tool calls come as `tool_use` content blocks. OpenAI returns tool-call arguments as a JSON-encoded **string**, not an object — needs an extra `Unmarshal` pass.
- **v2.12.37 — F12 leak fix for AI provider keys.** v2.12.36 rendered saved Anthropic / OpenAI / Ollama Cloud keys directly into `<input value="...">` on the Settings page; `type="password"` masked them visually but DevTools → Elements showed each in plaintext. Fixed by matching the existing SMTP-password pattern: input always renders `value=""`, conditional placeholder `•••••••• (key set)` when stored, save only persists when the user types a fresh value (empty submit keeps existing key). `getSettings` passes only `*KeySet` booleans to the template — never the actual keys.

### Other v2.12.x patch-wave items

- **v2.12.36 + v2.12.37** also shipped a major README + landing-page rewrite with the AI multi-provider explainer + AI auto-fill walkthrough, and a docs/index.html cleanup (orphan files removed).
- **v2.12.41** also removed the Tailwind self-host attempt that produced a 3.76 MB tailwind.css due to opacity-modifier auto-expansion across the default theme.colors palette. Reverted; `cdn.tailwindcss.com` stays for authenticated pages where the JIT runtime makes sense (the `auth.css` work in v2.12.43 covered the unauth pages where it doesn't).
- **v2.12.52 — per-host "Disable upstream compression" toggle.** Emits `transport http { compression off }` so Caddy doesn't ask the upstream to send compressed responses. Useful when the host has the existing Compression toggle on (`encode zstd gzip`) — pairs cleanly so Caddy is the single source of truth for compression. Caddy JSON: `transport.http.compression: false`. Caddyfile: `compression off` inside the `transport http { ... }` block. Round-trips through `/caddyfile-import`.

### Upgrade

```
docker pull applegater/caddyui:v2.12.53  # pinned (this release)
docker pull applegater/caddyui:latest    # rolling, retagged from v2.12.35 → v2.12.53
docker pull applegater/caddyui:stable    # alias of :latest
docker pull applegater/caddyui:preview   # rolling dev push
```

In Portainer: **Recreate** → enable **Re-pull image**. Migrations run automatically. No downtime beyond the container restart.

> **One-time service-worker cleanup** if upgrading from v2.12.38 or earlier: F12 → **Application** → **Service Workers** → **Unregister** next to your CaddyUI domain, then Ctrl+Shift+R. The new SW (v2.12.39+) auto-purges old caches per release, so this is needed only once.

Multi-arch on Docker Hub (`linux/amd64` + `linux/arm64`, scratch base, non-root UID 10001).

### Per-version detail

The eighteen patch versions in this wave each have their own commit message with full per-version detail. See `git log v2.12.35..v2.12.53` for the chronological narrative, or the GitHub releases for v2.12.37, .39, .40, .43, .53 for the headline cuts.

---

## [2.12.35] — 2026-04-29 · Carbon Orange theme + UI modernization + AI assistant overhaul + sync/header fixes (cumulative)

> **Patch wave on top of v2.12.12.** Pinned tag `:v2.12.35` (multi-arch). Rolling Docker tags (`:latest`, `:stable`) untouched in this release; `:preview` reflects the latest dev push as usual.

23 patch versions in one cumulative entry, headlined by a new Carbon Orange color theme that syncs across devices, a UI modernization pass, and a deep AI-assistant overhaul that makes the chat panel actually understand CaddyUI's own surface area.

### Added

- **v2.12.34 — AI assistant gets full CaddyUI app knowledge.** Added a `CADDYUI APP KNOWLEDGE` section to the default system prompt mapping every sidebar page (Dashboard, Proxy Hosts, Redirections, Advanced, Certificates, Import, Caddyfile, Analytics, Live Traffic, Snapshots, Activity, Caddy Config, API, API Tokens, Servers, Users, Groups, Settings), every Settings section with field inventory, multi-server architecture, RBAC roles, cross-cutting features, and the proxy-host form's section structure. The model now points users at the exact page → section → field instead of guessing. Users with a custom system prompt won't inherit this — clear the field to pick up the new default.
- **v2.12.33 — AI assistant defaults to production-grade Caddyfiles.** Rewrote the prompt's example library from 3-line stubs to production-shape templates (encode zstd gzip, `@blocked` path filter, security header bundle, full `header_up` trio for `reverse_proxy`). Richer per-app templates for Nextcloud (with the well-known CalDAV/CardDAV redirects), HTTPS upstream + custom Host header + transport block, WebSocket/SSE/streaming backends with `flush_interval -1`, 301/302 redirects, and wildcard DNS-01 certs. New rule: model follows each Caddyfile with 3–6 bullets mapping each directive to its CaddyUI form field.
- **v2.12.28 — Server picker dropdown in the top bar.** The current server's status dot + name + URL in the persistent top bar is now a button that opens a dropdown listing every Caddy server with its status, name, admin URL, and a checkmark on the current selection. Submission goes to `/servers/{id}/select` (same endpoint the sidebar picker uses) so behaviour is identical — just reachable from every breakpoint. Single-server installs still get the read-only label.
- **v2.12.27 — Color theme syncs across devices via per-user DB column.** New `users.color_theme` column (`''` = default, `'orange'` = carbon orange) populated server-side so the layout renders `<html data-color-theme="...">` before any script runs (no paint flash). Bootstrap script reconciles localStorage with the server value. New `POST /api/me/color-theme` endpoint validates the theme name. Picker is fire-and-forget on change so the visual update is instant.
- **v2.12.25 — UI modernization pass.** (1) Avatar dropdown menu collapses Profile / 2FA / Sign out under the avatar+chevron, dropping the persistent top bar from 8 visible items to 4 on mobile. (2) Card shadows simplified from a double-stack to a single 1px lift, with a `shadow-card-hover` variant for elevated states. (3) Typography: `font-optical-sizing: auto` (Inter has a variable opsz axis), `font-feature-settings ss03+cv11`, tighter `-0.022em` letter-spacing on display sizes. (4) Spacing: Settings form `space-y-6` → `space-y-8`, dashboard `mb-6` → `mb-8` between section cards. (5) Sidebar section labels (Routes / Config / System) now render as inline caps + a thin trailing hairline divider instead of standalone uppercase text.
- **v2.12.22 — Carbon Orange color theme + per-device picker in Settings.** Adds an orange/black palette as an alternative to the default slate-blue, combinable with the existing light/dark/auto toggle. CSS overrides target Tailwind utility classes via `[data-color-theme="orange"]` attribute selectors layered after the `.dark` rules. Brand blue → orange (`#e8890a`/`#b86d08`/`#f4a85e`); dark+orange swaps the slate background for warm carbon blacks (`#0c0b09`/`#131210`/`#1a1814`) with cream text. Bootstrap script in `<head>` reads `localStorage('caddyui-color-theme')` synchronously before first paint to avoid flash. `window.caddyuiSetColorTheme()` exposed for programmatic use. Palette inspired by the BNN Label Automation page that prompted this work.
- **v2.12.14 — Global strip-response-headers setting.** New Settings → General → "Globally stripped response headers" field — comma-separated header names that get deleted from every proxy host's upstream response. Useful for apps that ship with `helmet` middleware adding `X-Frame-Options` / `X-Powered-By` etc. that you want gone fleet-wide. `syncCaddy` reads the setting once per sync and prepends the global list to each proxy host's `StripResponseHeaders` field before `BuildProxyRoute`. Per-host `strip_response_headers` still works independently — both lists concatenate.

### Fixed

- **v2.12.35 — Silenced `syncCaddy` errors + removed dead Upstream Network field.** ~23 handlers were calling `s.syncCaddy()` and silently dropping the error — proxy/redirect/cert/raw-route create+update+delete, AI tool calls, and several bulk actions all flipped state in the DB but never logged when Caddy rejected the new config. The v2.12.20 `network` field validation bug was undetectable in production for weeks because of this. New helper `trySyncCaddy(serverID, forceTLS)` does the call + logs on error; bulk-replaced every silent call site. Also removed the dead "Upstream Network" form field (DB column + model field kept for back-compat); replaced with a comment pointing to the legitimate "DNS Resolver" field.
- **v2.12.32 — AI chat input is a textarea (wraps + auto-grows + Enter-to-send).** Previously a single-line `<input type="text">` — pasting a multi-line Caddyfile compressed it to one horizontally-scrolling line. Now a `<textarea>` with `rows=1` default (matches the previous single-line look), auto-grow up to 8rem (~6 lines) on input, internal scroll past that, whitespace wrapping by default. `Enter` submits, `Shift+Enter` / `Ctrl+Enter` inserts a newline. Form's flex alignment changed from `items-center` to `items-end` so the Send button sits at the bottom-right of a tall textarea.
- **v2.12.31 — AI chat code blocks wrap long lines, no more horizontal overflow.** `<pre>` switched to `whitespace-pre-wrap break-all` so long lines wrap at any character instead of overflowing. Removed `overflow-x-auto`; added `max-w-full`. Bubble widened from `max-w-[85%]` to `max-w-[95%]` for code-heavy replies. `spellcheck="false"` suppresses the red-squiggle artifacts browsers drew on Caddyfile keywords like `keepalive_idle_conns`.
- **v2.12.30 — Proxy host form search hides empty `<details>` sections.** The form has 36 collapsible sections covering 300+ options. The existing field-search hid non-matching fields but left every `<details>` header visible — typing "X-Frame" produced a list of empty section labels with the actual hit buried inside. Now: any `<details>` that doesn't contain a matched field is hidden entirely; sections with matches stay visible AND auto-open as before. Empty query restores everything.
- **v2.12.29 — Carbon dropdown panels in dark+orange + toggle sync error logging + AI prompt feature inventory.** (1) User-menu and server-menu dropdowns in dark+orange were inheriting `dark:bg-slate-800` (bluish-slate) inside the otherwise warm orange theme; now explicitly painted with the carbon palette (`#131210` background, `#2a2720` borders). (2) The proxy host enable/disable toggle's auto-sync now logs sync errors instead of silently swallowing them — past bugs (the v2.12.20 `network` field) were invisible because of this. (3) AI assistant system prompt's UI feature inventory expanded so the model stops sending users to the non-existent "manual Caddyfile editing" path for things that ARE UI-supported (security headers bundle, path blocking, compression, custom headers, upstream TLS, keepalive, timeouts, `flush_interval`, etc.).
- **v2.12.26 — Green status dot + orange-accented top bar in orange theme.** (1) Server online status dot was using `bg-brand-500` (orange in the orange theme), conflicting with offline (red). Switched to `bg-emerald-500` — online = green is a universal UI convention we shouldn't break for theme aesthetics. (2) Persistent top bar now reads as part of the orange palette: `data-topbar` hook attribute, bottom border switches to orange `#e8890a` + 1px inset shadow, dark+orange uses warmer carbon `#1a1408` for the bar background.
- **v2.12.24 — Hide duplicate moon on mobile + polish top-bar icon buttons.** Two top bars stack on mobile (the dedicated `<header lg:hidden>` and the sticky persistent top bar visible at all widths). Both contained a theme-toggle moon, so squeezing the viewport showed two moons. Persistent top-bar moon now `hidden lg:inline-flex` — mobile keeps exactly one, desktop keeps exactly one. Search + theme buttons in the persistent top bar redone as consistent rounded-full pills (`w-8 h-8`) with subtle `bg-ink-100` hover.
- **v2.12.23 — Orange theme repaints `blue-*` utility classes too.** v2.12.22 only overrode `brand-*` color classes, but the codebase uses raw Tailwind `blue-*` utilities directly in places — notably `text-blue-400` on the active sidebar nav-item icon. Added overrides for `bg-blue-{50,100,400,500,600,700,900}`, `text-blue-{400,500,600,700}`, `ring-blue-500`, `bg-slate-700/60` (active nav background → semi-transparent orange tint), and `hover:bg-slate-800` (subtle orange hover for inactive items).
- **v2.12.21 — Defer all `response.delete/set` to actually catch upstream headers.** Caddy's `headers` handler runs request-side by default. Without `deferred: true`, a `response.delete` fires BEFORE `reverse_proxy` is called — the header doesn't exist yet, the delete is a no-op, and upstream's value flows through unchanged. Concrete bug: Settings → "Globally stripped response headers" with `X-Frame-Options` was leaking upstream's `SAMEORIGIN` value through to the client even with the strip handler in the route. Fix: a single loop in `BuildProxyRoute` post-hoc applies `deferred: true` to every response op rather than re-wiring 30+ emit sites in `client.go`.
- **v2.12.20 — Drop invalid `network` field from `reverse_proxy` transport.** Caddy's `http.reverse_proxy.transport.http` schema has no `network` field. v2.9.63 emitted `transport["network"] = p.UpstreamNetwork` to force IPv4/IPv6 — older Caddy silently ignored the unknown key, so it looked like it worked. Current Caddy versions reject the config at `/load` with `json: unknown field "network"`, breaking every Sync Caddy. Stop emitting the field. The `UpstreamNetwork` model field + Settings UI stay (so existing preferences aren't wiped) but the field is a no-op until a real implementation lands (`dial_address` with explicit-family resolver or a custom dialer module).
- **v2.12.19 — Sync Caddy button no longer triggers a "reload" file download.** `/caddy/reload` was returning `204 No Content` + an `HX-Trigger` response header — assuming the dashboard's Sync Caddy form was HTMX-driven. It isn't; it's a plain form POST. Recent Chromium versions treat a `204` from a plain form POST with no `Content-Type` as "save the URL's last segment as a file" — users were seeing repeated downloads of a zero-byte file named `reload`. `reloadCaddy` now redirects (303 See Other) back to the `Referer`, completing the form submit cleanly. `HX-Trigger` preserved for any future HTMX wiring.
- **v2.12.18 — Revert `stripHeaderWriter` (broke streaming/Content-Type) + auto-sync after Settings save.** (1) Reverted the `stripHeaderWriter` from v2.12.15 — it didn't implement `http.Flusher` / `http.Hijacker`, and some response paths (Caddy-served static, template streaming) lost their `Content-Type` handshake, causing `/admin` pages to come down as downloads. The conditional `stripped[...]` skips on the three explicit `Set` calls cover the actual case the global-strip was trying to address. (2) `postSettings` now spawns `syncCaddy(serverID, false)` as a goroutine before the redirect-back-to-`/settings` so changes affecting live Caddy config (`global_strip_response_headers`, `catch_all_404_html`, `global_maintenance`) take effect on save without manual Sync Caddy clicks.
- **v2.12.17 — Analytics page scope includes redirection hosts.** `scopedHostsForAnalytics` was iterating proxy hosts + raw routes but silently skipping redirection hosts. Result: when an admin scoped to a specific server in the analytics picker, traffic to redirect-only hostnames didn't contribute to today's totals, the 24h chart, or top-hosts. Now the scope-builder also lists `ListRedirectionHosts(serverID, ...)` and feeds each row's `DomainList()` into the allowed-hosts set — same treatment proxy hosts already get. Dashboard cards already counted redirections (v2.12.8); this brings the analytics page in line.
- **v2.12.16 — SecurityHeaders bundle skips headers in the global-strip list.** v2.12.14 + v2.12.15 stripped headers from upstream responses + from CaddyUI's own pages, but the per-host `SecurityHeadersEnabled` bundle was still emitting `response.set X-Frame-Options: SAMEORIGIN`. The bundle's set fires LAST in the response chain, so the strip's deletion was being undone. Fix: `BuildProxyRoute` filters the bundle map against `p.GlobalStripHeaders` before emitting — headers in both lists are removed from the bundle entirely. Empty bundle → handler block skipped entirely. New in-memory-only `GlobalStripHeaders` field on `ProxyHost` (`json:"-"`, not persisted); `syncCaddy` populates it once per sync.
- **v2.12.15 — Global strip-headers also strips CaddyUI's own response headers.** v2.12.14 only stripped from upstream proxy-host responses; the `securityHeaders` middleware on CaddyUI's own pages (login redirect, admin UI, `/api/*`) was still unconditionally setting `X-Frame-Options: SAMEORIGIN`. Now `securityHeaders` reads the global-strip list at request time and skips the unconditional `Set` for any header in the list. (Also added a `stripHeaderWriter` to drop matching headers downstream handlers tried to set on their own — *reverted in v2.12.18* after it broke streaming.)
- **v2.12.13 — `/analytics` defaults to active server (cross-fleet is opt-in).** Bare `/analytics` was hitting the cross-fleet hot path — single `AccessTotalsSince("")` query plus per-host iteration across every hostname any registered server routes. Slow on multi-server installs and almost never what the user wants. When `?server=` is absent, it now scopes to the picker-active server (`s.currentServerID(r)`, the same cookie that drives the rest of the UI). Cross-fleet still available — pick "All servers (slow)" in the page picker, which sends `?server=all` explicitly. `?server=0` still works as the cross-fleet alias for back-compat.

---

## [2.12.12] — 2026-04-28 · AI tool calling + dashboard scoping + 13 CodeQL fixes (cumulative)

> **Patch wave on top of v2.12.4.** Republishes `:latest`, `:stable`, `:preview`, and `:v2.12.12` (multi-arch). `:latest` retags from v2.12.4 → v2.12.12.

Eight patch versions in one image, headlined by a real LLM tool-calling pipeline that can actually create proxy hosts and redirections from a chat prompt.

### Added
- **v2.12.11 — AI tool calling.** The chat panel now exposes `create_proxy_host` and `create_redirection` as Ollama tools. The model decides when to emit a `tool_call` (vs. a Caddyfile snippet); the frontend renders a confirmation card with the exact arguments; the user clicks Apply, and the resource is actually created. Every exec writes an `ai_tool_call` activity-log row. Works on qwen2.5 / llama3.1+ / gemma2; older models silently ignore the tools field.
- **v2.12.10 — AI conversation memory + custom system prompt.** `/api/ai/chat` now accepts `{messages:[{role,content},...]}` for multi-turn context — "make one here" actually refers back to what was discussed. New "New chat" button in the modal header clears context. New Settings → AI assistant → Custom system prompt textarea overrides the built-in CaddyUI prompt without writing an Ollama Modelfile.
- **v2.12.7 — Markdown rendering in AI chat bubbles.** Llama / Qwen output `**bold**`, fenced code blocks, ` `inline code` `, lists. Tiny in-line renderer (no CDN, no library) handles them safely (HTML-escape first, then regex-replace markers).
- **v2.12.6 — Per-section Save buttons on Settings.** General / AI assistant / DNS IPs / Captcha sections now have Save buttons inline so users don't have to scroll to the page bottom for every toggle change.

### Fixed
- **v2.12.12 — 13 CodeQL js/xss-through-dom alerts** silenced by rewriting bulk-action-bar hidden-input building (`/proxy-hosts`, `/redirection-hosts`, `/raw-routes`, `/certificates`) and the path-based-upstream-rules row builder (proxy_host_form) from `innerHTML` string concat to DOM API (`createElement` + `.value` + `replaceChildren`). No behaviour change; just safer construction that CodeQL can verify.
- **v2.12.9 — Wildcard hostnames count traffic in dashboard + analytics.** Proxy hosts with `*.example.com` in Domains were being passed as a literal `host = '*.example.com'` filter to `AccessTotalsSince` / `BandwidthSince` — never matched. New `hostMatchClause` helper detects the `*.` prefix and translates to `host LIKE '%.example.com'`. Wildcard-routed traffic now contributes to per-server cards.
- **v2.12.8 — Dashboard cards scoped to active server.** Requests / Visitors / Bandwidth Today were summing across the whole fleet instead of the active picker selection. Now loops over the active server's hostnames and sums per-host (same pattern `/analytics?server=<id>` already used).
- **v2.12.5 — AI assistant beefed-up system prompt + model-size hint.** llama3.2:3b was hallucinating Caddy v1 trivia and inventing directives. Concrete Caddyfile examples in the prompt + an explicit "say I don't know" rule. Settings now warns about 3B-class models and recommends qwen2.5:14b / qwen2.5-coder:14b / gemma2:9b / llama3.1:8b for actually-correct answers.

---

## [2.12.4] — 2026-04-28 · Managed DNS on redirections + multi-domain checks (cumulative)

> **Patch wave on top of v2.12.0.** Republishes `:latest`, `:stable`, `:preview`, and `:v2.12.4` (multi-arch). `:latest` retags from v2.12.0 → v2.12.4.

This block consolidates four small releases that landed right after v2.12.0:

### Added
- **v2.12.1 — per-hostname DNS-record pre-flight on multi-domain routes.** The Managed-DNS form now iterates *every* hostname in the route's `match.host` (or the proxy host's Domains CSV) and shows a per-hostname status checklist: `⚠ already exists, will skip` vs `✓ will be created`. Backend has been creating records per hostname since v2.5.9; the form now matches.
- **v2.12.2 — Managed DNS for redirection hosts.** Closes the long-standing gap where proxy hosts and raw routes had Managed DNS but redirections didn't. New `dns_provider` / `dns_zone_id` / `dns_zone_name` / `dns_record_id` columns on `redirection_hosts`; new picker on the redirection edit form (right under TLS Certificate); `dnsCreateRecordForRedirection` mirrors the proxy-host helper. A record per hostname auto-created on save, deleted on row removal.

### Fixed
- **v2.12.3** — closed an unbalanced `{{if .AnyDNSEnabled}}` block in `redirection_host_form.html` that surfaced as `template: redirection_host_form.html:486: unexpected EOF` in the server log on every redirection-form render after v2.12.2.
- **v2.12.4** — redirection-host zone picker was checking `data.zones` but `/api/dns-zones` returns a flat `[{id,name},...]` array, so Cloudflare zones never populated. Picker now accepts both shapes.

---

## [2.12.0] — 2026-04-28 · UX & navigation polish — major release

> **Major release.** Published as `applegater/caddyui:v2.12.0`, `:preview`, `:stable`, and `:latest` (multi-arch `linux/amd64` + `linux/arm64`). Consolidates the v2.11.0 → v2.11.18 preview cycle into the new GA tag. **`:latest` now points at v2.12.0**, replacing the previous v2.11.7.

### What's included

The v2.11 preview cycle was the largest UX-only release in CaddyUI's history — 18 numbered preview builds spanning navigation, search, form ergonomics, bulk operations, and live-edit tooling. v2.12.0 ships all of it as one stable cut.

#### Navigation & search
- **⌘K / Ctrl+K command palette** searching every proxy host, redirection, raw route, and certificate (v2.11.5).
- **Live filter inputs** on `/raw-routes`, `/certificates`, `/redirection-hosts` (matching the existing `/proxy-hosts` pattern; v2.11.0).
- **Tri-state theme toggle** (auto / light / dark) tracking system preference by default (v2.11.0).
- **Quick-nav chord shortcuts** (`g d` / `g p` / `g r` / `g c` / `g a` / `g n`) (v2.11.0).
- **Keyboard-shortcut overlay** (`?`) listing every binding (v2.11.0).

#### Proxy-host edit form (top-down reorder)
After v2.11.0 → v2.11.8, the form reads:
1. Domain names
2. Forward Scheme + Host + Port + Test upstream
3. Enabled / Auto SSL / Force SSL
4. Managed DNS
5. TLS Certificate
6. Path matching + tags + notes (collapsed)
7. Upstream TLS & advanced settings (collapsed)
8. Options & Forwarded Headers (collapsed, ~70 fields)

Plus: configured-field count badges on every collapsed `<details>`, sticky save bar, live route-JSON preview.

#### Bulk operations on every list page
- `/proxy-hosts` (existing) — Enable / Disable / Delete / Maintenance bulk
- `/redirection-hosts` (v2.11.6) — Enable / Disable / Delete bulk
- `/raw-routes` (v2.11.9) — Enable / Disable / Delete bulk
- `/certificates` (v2.11.10) — Delete bulk (honours in-use guard)

#### Drag-to-reorder
Per-row ⠿ handles on `/proxy-hosts` and `/redirection-hosts` — UI-only, writes `sort_order = index*10` (v2.11.11).

#### Dashboard widgets
- **Recently edited** strip — last 8 CRUD events across all resource types (v2.11.12).
- **Caddy fleet status grid** — one card per registered server with status, host count, version, last seen (v2.11.16). Renders only when more than one server is registered.

#### Operational features
- **Live route-JSON preview** on the proxy-host form — shows the exact Caddy JSON the form would push, refreshing as you edit. Lenient on missing required fields (v2.11.13, fixes in v2.11.17 and v2.11.18).
- **Notifier covers ACME / Let's Encrypt managed live certs** — daily TLS dial against each enabled SSL-on proxy host, fires webhook + email when expiry is within threshold (v2.11.14).
- **AI assistant powered by local Ollama** — opt-in floating chat button. Settings: enable toggle, Ollama URL (default `http://ollama:11434`), model name (default `llama3.2:latest`). Runs locally, no cloud calls (v2.11.15).
- **Wildcard cert auto-issuance via DNS-01** — `*.example.com` in Domains now triggers an automatic `apps.tls.automation.policies` entry that drives Caddy's DNS-01 challenge using the Cloudflare token already configured for managed DNS. Frontend shows a live callout when wildcards are detected in the form. Cloudflare-only for v2.12.0; other DNS providers can be added incrementally (v2.11.19).

### Upgrade

```
docker compose pull && docker compose up -d
# or in Portainer: Recreate → enable Re-pull image
```

`:latest`, `:stable`, `:preview`, and `:v2.12.0` all point at the same multi-arch manifest. Migrations run automatically on startup. No downtime beyond the container restart.

### Per-version preview cycle

The v2.11.0 → v2.11.18 entries below remain for traceability — every preview build's individual changes are documented in this changelog.

---

## [2.11.19] — 2026-04-28 · Wildcard SAN auto-detection + DNS-01 ACME automation

> Preview build folded into v2.12.0.

### Added
- **Wildcard auto-detection on the proxy-host form.** When the Domains field has a `*.foo.bar` entry, a live callout under the field explains that DNS-01 ACME challenge will be used and asks for / confirms the Managed DNS provider selection.
- **Auto-emitted `apps.tls.automation.policies` for wildcard hosts.** `syncCaddy` now scans every enabled SSL-on proxy host, groups wildcard subjects by their Managed-DNS provider, and pushes a per-provider automation policy via the existing `pushAutomationPolicies` plumbing. The DNS provider's existing credentials (e.g. `cf_api_token`) are reused — no duplicate-entry friction.
- Cloudflare is the only provider mapped for v2.12.0. Other DNS providers slot into `caddyDNSProviderConfig` as their caddy-dns plugin schemas are confirmed.

### Caveats
- Caddy must include the `caddy-dns/<provider>` plugin (xcaddy build). Default `caddy:2-alpine` has no DNS plugins; users hitting "unknown module" errors should switch to a custom xcaddy build.
- The auto-emit is non-fatal: if Caddy rejects the policy, routes + apex certs are still applied. The failure surfaces as `sync_apply_automation_failed` in the activity log.

---

## [2.11.16] — 2026-04-28 · Multi-server health widget on the dashboard

> Preview build (`applegater/caddyui:v2.11.16` and `:preview`). `:latest` still pinned at v2.11.7.

### Added
- **Caddy fleet status grid on `/`.** One card per registered Caddy server with online/offline/unknown status, host count, Caddy version, and "last seen" relative timestamp. The active server (matching the picker) gets a brand-tinted ring; non-active rows show a "Switch to this server" button. External (read-only) servers carry a `read-only` tag so users remember they can observe but not push config there.
- Renders only when more than one Caddy server is registered. Single-server installs see no widget.

---

## [2.11.15] — 2026-04-28 · AI assistant powered by local Ollama

> Preview build (`applegater/caddyui:v2.11.15`).

### Added
- **Floating AI chat button** (bottom-right) that proxies prompts to a local Ollama instance. Useful for "explain this proxy host", "convert this Caddyfile snippet", "suggest headers for Nextcloud", etc. Runs locally on your GPU — no cloud calls.
- **New settings section** (Settings → AI assistant): enable toggle, Ollama base URL (default `http://ollama:11434`), model name (default `llama3.2:latest`).
- New endpoints `GET /api/ai/status` (so the floating button hides when AI is off) and `POST /api/ai/chat` (proxies to Ollama's `/api/chat` with a CaddyUI-flavoured system prompt that steers generic models toward Caddy / TLS / DNS answers).
- 60-second context-deadline on the upstream call so a slow / hung Ollama doesn't park a request handler indefinitely.
- MVP scope: single-shot Q&A, no server-side history. `Esc` closes the modal; `Enter` sends.

---

## [2.11.14] — 2026-04-28 · Notifier covers Let's Encrypt / ACME-managed live certs

> Preview build (`applegater/caddyui:v2.11.14`).

### Added
- **Cert-expiry alerts now cover Caddy-managed (ACME / LE / ZeroSSL) certs.** The existing notifier only inspected custom certs stored in CaddyUI's DB — production deployments using auto-issuance got no warning when those expired. v2.11.14 adds a daily TLS dial against `{first_domain}:443` for every enabled SSL-enabled proxy host, reads the peer cert chain, and fires the same webhook + email channels when expiry is within the configured threshold.

### Internal
- Reuses `notifierState.lastNotified` for 24h dedup; entries are keyed `proxy:<domain>` so they don't collide with custom-cert dedup keys.
- Wildcard SANs are skipped (can't dial `*.example.com` directly). Failed dials are silently retried tomorrow.

---

## [2.11.13] — 2026-04-28 · Live route-JSON preview on the proxy-host edit form

> Preview build (`applegater/caddyui:v2.11.13`).

### Added
- **Live route-JSON preview pane** at the bottom of the proxy-host edit form. Collapsed by default; expanding it shows the exact Caddy route JSON the form would push, refreshing ~500ms after the last keystroke or toggle. Useful for debugging why a header isn't being added or why a path matcher isn't firing.
- Reuses the same `parseProxyHostForm` + `caddy.BuildProxyRoute` path as `createProxyHost`, so what the user sees here is exactly what gets pushed on save. Lenient on missing fields — shows `⚠ strconv.Atoi: parsing "": invalid syntax` instead of breaking the pane.

### Internal
- New endpoint `POST /api/proxy-hosts/preview`. Skips fetches while the `<details>` is collapsed so background traffic stays minimal.

---

## [2.11.12] — 2026-04-28 · "Recently edited" widget on the dashboard

> Preview build (`applegater/caddyui:v2.11.12`).

### Added
- **Recent-CRUD activity strip on `/`.** Last 8 successful create / update / delete events across proxy hosts, redirects, raw routes, certificates, groups, and API tokens, plus `caddyfile_import` and `raw_reclassify`. Skips login / logout / sync_applied / snapshot / profile noise so the widget reads as "what just changed in CaddyUI".
- Each row shows a colour-coded resource pill matching the brand colours used elsewhere (Proxy / Redirect / Advanced / Cert / Group / API key), the actor, the verb (created / updated / deleted), the target, and a relative timestamp.

### Internal
- Adds `hasPrefix` and `hasSuffix` to the template `FuncMap` so action-string classification stays in the template.

---

## [2.11.11] — 2026-04-28 · Drag-to-reorder rows on /proxy-hosts and /redirection-hosts

> Preview build (`applegater/caddyui:v2.11.11`).

### Added
- **HTML5 drag handle (⠿)** in the leftmost cell of every desktop-table row on `/proxy-hosts` and `/redirection-hosts`. Drag the handle to reflow the row immediately; the new order POSTs to the matching `/reorder` endpoint and persists. Skips Caddy sync — list ordering is UI-only and doesn't change the generated config.

### Internal
- New endpoints `POST /proxy-hosts/reorder` and `POST /redirection-hosts/reorder`. Each accepts `ids[]` in desired display order and writes `sort_order = (index * 10)` per row. The `*10` multiplier leaves room for future single-row Sort Order edits to wedge between drag-saved rows without a full re-renumber.
- Non-admins can only reorder rows they own; foreign rows in the list are silently ignored.

---

## [2.11.10] — 2026-04-28 · Bulk delete on /certificates

> Preview build (`applegater/caddyui:v2.11.10`).

### Added
- **Floating bulk-action bar on `/certificates`** — Delete only since certs have no enable/disable state. Per-row checkbox is gated by `.CanEdit` so non-admins only see checkboxes on certs they own.

### Internal
- New endpoint `POST /certificates/bulk-delete`. Honours the same ownership + in-use guards as the single-row `deleteCertificate` handler — non-admins can only delete their own certs AND only when no other user's site still references the cert. A successful batch triggers a single `syncCaddy(forceTLS=true)` call so hosts that referenced any deleted cert revert to auto-issuance.

---

## [2.11.9] — 2026-04-28 · Bulk multi-select on /raw-routes

> Preview build (`applegater/caddyui:v2.11.9`).

### Added
- **Floating bulk-action bar on `/raw-routes`** — same pattern as `/proxy-hosts` and `/redirection-hosts`. Per-row checkbox, select-all in the header, **Enable / Disable / Delete** buttons that operate on every selected row in one shot.

### Internal
- New endpoints `POST /raw-routes/bulk-toggle` (action=enable|disable) and `POST /raw-routes/bulk-delete`. Both honour per-row ownership; each successful batch triggers a single `syncCaddy` call.

---

## [2.11.8] — 2026-04-28 · Proxy-form: hoist Forward Scheme / Host / Port + Test upstream to under Domain

> Preview build (`applegater/caddyui:v2.11.8`).

### Changed
- **Forward Scheme + Host + Port + Test upstream** moved to directly under the Domain row. Pairs naturally with the Domain field — no reason to scroll past Enabled / Auto-SSL / Managed-DNS / TLS-Cert / collapsed-metadata to set them.

### New top-of-form order
1. Domain names + www redirect + trailing slash
2. **Forward Scheme + Host + Port + Test upstream** ← v2.11.8
3. Enabled / Auto SSL / Force SSL ← v2.11.4
4. Managed DNS ← v2.11.7
5. TLS Certificate ← v2.11.7
6. *Path matching, query string, tags & notes* (collapsed)
7. *Upstream TLS & advanced settings* (collapsed)
8. *Options & Forwarded Headers* (collapsed)

---

## [2.11.7] — 2026-04-28 · Proxy-form: hoist Managed DNS + TLS Certificate to top, collapse path/metadata + upstream TLS

> **`:latest` retag.** Published as `applegater/caddyui:v2.11.7`, `:preview`, `:stable`, and `:latest` (multi-arch `linux/amd64` + `linux/arm64`). Fifteen features past v2.10.0 — the cadence rule (retag `:latest` every ~8 features) has been overdue since v2.11.0, and v2.11.7 is the moment.

### Changed
- **Managed DNS** and **TLS Certificate** sections moved to the top of the proxy-host edit form, directly under the v2.11.4 essentials row (Enabled / Auto SSL / Force SSL). They previously lived ~700 lines below, between the big Options block and the path-based upstream overrides — too far down for sections picked on almost every host. Both still carry `data-keep-open` so they stay open on both create and edit.
- **Path matching, query string, tags & notes** is now a single collapsed `<details>` covering Path prefix, Strip prefix, Strip query string, Delete query params, Add query params, Tags, Notes, Color label, and Sort Order. The v2.11.0 section badges count configured fields inside, so users can spot what's set without expanding.
- **Upstream TLS & advanced settings** is a new collapsed `<details>` covering Upstream TLS SNI, minimum TLS version, Forward proxy URL, Upstream path prefix, Strip path suffix, and Upstream Host header. Most users never touch any of these.

### Top of form now reads (top-down)
1. Domain names + www redirect + trailing slash
2. Enabled / Auto SSL / Force SSL
3. **Managed DNS** (visible)
4. **TLS Certificate** (visible)
5. *Path matching, query string, tags & notes* (collapsed)
6. Forward Scheme + Host + Port + Test-upstream button
7. *Upstream TLS & advanced settings* (collapsed)
8. *Options & Forwarded Headers* (collapsed, existing)

---

## [2.11.6] — 2026-04-28 · Bulk multi-select on /redirection-hosts

> Preview build (`applegater/caddyui:v2.11.6` and `:preview`). `:latest` still pinned at v2.10.0.

### Added
- **Bulk action bar on `/redirection-hosts`** — same floating bottom-bar pattern `/proxy-hosts` has had. Per-row checkbox, select-all in the header, and Enable / Disable / Delete buttons that act on every selected row in one shot. Each successful batch triggers a single `syncCaddy` call instead of one-per-row.

### Internal
- New routes: `POST /redirection-hosts/bulk-toggle` (action=enable|disable) and `POST /redirection-hosts/bulk-delete`. Both honour per-row ownership — non-admins can only toggle / delete their own rows.
- Mobile card view stays checkbox-free; bulk select is rare on a phone screen and matches the `/proxy-hosts` decision.

---

## [2.11.5] — 2026-04-28 · ⌘K / Ctrl+K command palette — global resource search

> Preview build (`applegater/caddyui:v2.11.5` and `:preview`).

### Added
- **Global command palette.** Press `⌘K` (macOS) or `Ctrl+K` (everywhere else) on any page to open a modal that searches across every proxy host, redirection, raw route, and certificate visible to the current user on the active server. `↑/↓` navigates results, `Enter` opens the highlighted item, `Esc` or backdrop-click closes.
- **Type pills** colour-code results: <span style="color:#1d4ed8">Proxy</span> · <span style="color:#0369a1">Redirect</span> · <span style="color:#7e22ce">Advanced</span> · <span style="color:#047857">Cert</span> — same brand colours used elsewhere in the app.
- **Keyboard-shortcut overlay (`?`)** updated to list the new binding.

### Internal
- New endpoint `GET /api/search` returns a flat list of `{type, id, label, sub, url}` items, scoped through the same viewer / peer / admin permission filtering the list pages already use.
- Frontend caches the response per palette open with a 60-second freshness window — reopening the palette is instant; a stale cache silently re-fetches in the background.

---

## [2.11.4] — 2026-04-28 · Proxy-form: hoist Enabled / Auto SSL / Force SSL to top

> Preview build (`applegater/caddyui:v2.11.4` and `:preview`).

### Changed
- **Three essential toggles** (`Enabled`, `Auto SSL (Let's Encrypt)`, `Force SSL (HTTPS redirect)`) now sit in their own always-visible row directly under the Domain names input — alongside Managed DNS and TLS Certificate as the form's "essentials" area. Previously they were buried inside the collapsed `Options & Forwarded Headers` section after v2.11.2, so flipping them required expanding a 50-field block first.

### Kept
- The `Options & Forwarded Headers` section keeps the rest (Verify Upstream TLS, X-Forwarded-* headers, blocking toggles, ~50 fields) collapsed by default — same `data-keep-open` / collapse pattern as before.

---

## [2.11.3] — 2026-04-27 · Proxy-form: collapse on edit too

> Preview build (`applegater/caddyui:v2.11.3` and `:preview`). `:latest` still pinned at v2.10.0.

### Changed
- **All `<details>` sections start collapsed on edit too**, not just create. Section badges (added in v2.11.0) carry the field-count summary so users can see what's configured without expanding. Avoids the form auto-expanding 8+ sections at once when opening a configured host.

### Kept
- **Managed DNS** and **TLS Certificate** remain auto-open on both create and edit via `data-keep-open` — the two sections users almost always need.

---

## [2.11.2] — 2026-04-27 · Proxy-form: wrap the Options/X-Forwarded block in `<details>`

> Preview build (`applegater/caddyui:v2.11.2`).

### Fixed
- **Options & Forwarded Headers block is now collapsible.** The ~50-field block of TLS settings, X-Forwarded-* toggles, and blocking flags was a plain `<div>`, so the v2.11.1 collapse-on-create logic didn't apply. Wrapped in a `<details>` so it follows the same pattern as every other section.

### Changed
- **Managed DNS + TLS Certificate marked `data-keep-open`** — they stay open regardless of the global collapse rule because they're picked on almost every host.

---

## [2.11.1] — 2026-04-27 · Proxy-form: collapse all sections on create

> Preview build (`applegater/caddyui:v2.11.1`).

### Changed
- On **create**, every `<details>` section starts collapsed so the user can expand one feature, edit it, collapse back, and move to the next without the form scrolling for pages.
- On **edit**, sections with configured fields still auto-open so users immediately see what's set. (Edit-side auto-open was later reverted in v2.11.3 — badges replaced it.)

---

## [2.11.0] — 2026-04-27 · UX & navigation polish — 8-feature batch

> Preview build (`applegater/caddyui:v2.11.0` and `:preview`). `:latest` still pinned at v2.10.0. Eight features that round off the v2.10 import-classification arc with nav, search, and form-ergonomics improvements.

### Added
- **Live filter on `/raw-routes`** — search input above the table, JS filters by host / label / Caddyfile content. Honours `?q=…` deep-links. Matches the `/proxy-hosts` and `/redirection-hosts` pattern.
- **Live filter on `/certificates`** — same pattern; matches by name, domain SAN list, or owner email.
- **Tri-state theme toggle** (`auto` / `light` / `dark`). Was a binary toggle — once a user clicked it, system preference was permanently overridden. New default is `auto` which actively tracks `prefers-color-scheme` via a `matchMedia` listener; explicit choices override. Cycles through the three states; icon + tooltip update to show the active mode.
- **Sticky save bar on `proxy_host_form`.** With ~70 per-host options plus the form-search, the in-form Save button is often offscreen. `IntersectionObserver` shows a floating Save / Cancel pill at the bottom of the viewport whenever the in-form actions row scrolls out of view. Re-uses the same `<form>` via the `form=` attribute so there's no duplicate state.
- **Section badges on `proxy_host_form`.** Each `<details>` section gets a small brand-coloured pill in its `<summary>` showing how many fields inside it are configured (non-default). Defaults: `input.value !== ''` for text, `.checked` for checkboxes, `selectedIndex > 0` for selects. Sections with set fields originally auto-opened (changed in v2.11.3 — badges-only).
- **Keyboard-shortcut overlay (`?`).** Press `?` on any page to open a modal listing every global shortcut. `Esc` closes; clicks outside dismiss. Bindings ignore key presses while typing in inputs / textareas / contenteditables so `/` etc. don't fire mid-edit.
- **Quick-nav chord shortcuts** (Vim-style `g` + letter):
  - `g d` → / (dashboard)
  - `g p` → /proxy-hosts
  - `g r` → /redirection-hosts
  - `g c` → /certificates
  - `g a` → /raw-routes
  - `g n` → /analytics
  - 1.2s window for the second key; out-of-window resets the chord.
- **Richer empty states on `/proxy-hosts` and `/redirection-hosts`.** Replaces the bare "No proxy hosts yet · + Create your first" with a card that explains what the resource IS, offers three on-ramps (manual / paste Caddyfile / import live config), and links to the docs. Brand-tinted (proxy = brand, redir = sky) so the visual identity matches the rest of the app.

---

## [2.10.0] — 2026-04-27 · Per-host options expansion + analytics speedup + path-routing + multi-upstream

> **Major release.** Published as `applegater/caddyui:v2.10.0` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`). Consolidates the entire v2.9.1 → v2.9.267 preview cycle into one released entry — the numeric tags in that range were internal-only builds during development. **`:latest` now points at v2.10.0**, replacing the previous v2.9.0 GA build.

### Added

This batch is a sustained expansion of the **per-host configuration surface** introduced in v2.9.0. Every option below is a column on `proxy_hosts`, a field on the proxy-host edit form, and a Caddy-JSON builder branch in `internal/caddy/client.go`. Defaults are off / empty so existing rows behave identically until you opt in. Grouped by category for readability.

#### Request headers forwarded to upstream
- **`add_x_real_ip`** (v2.9.149) — `X-Real-IP: {http.request.remote.host}`.
- **`add_x_real_scheme`** (v2.9.191) — `X-Real-Scheme: {http.request.scheme}`.
- **`add_x_forwarded_scheme`** (v2.9.143) — `X-Forwarded-Scheme: {http.request.scheme}`.
- **`add_x_forwarded_uri`** (v2.9.199) — `X-Forwarded-URI: {http.request.uri}`.
- **`strip_incoming_x_forwarded_for`** (v2.9.150) — drop client-supplied `X-Forwarded-For` before Caddy adds its own.
- **`add_x_request_path` / `add_x_request_method` / `add_x_request_query` / `add_x_request_hostname` / `add_x_request_referer` / `add_x_request_origin`** (v2.9.181, .188, .189, .201, .197, .198) — toggle individual `X-Request-*` debug/trace headers populated from `{http.request.*}` placeholders.
- **`add_x_request_start`** (v2.9.140) — `X-Request-Start: t={time.now.unix_ms}` for upstream latency tracing.
- **`add_origin_header`** (v2.9.159) — set a static `Origin` request header.
- **`add_x_forwarded_user` / `add_x_forwarded_email` / `add_x_forwarded_groups` / `add_x_forwarded_roles`** (v2.9.190, .194, .193, .195) — static identity headers for trusted-network impersonation patterns.
- **`add_x_request_remote_port` / `add_x_request_protocol`** (v2.9.212, .213) — toggle `X-Request-Remote-Port: {http.request.remote.port}` (client TCP source port) and `X-Request-Protocol: {http.request.proto}` (HTTP/1.1, HTTP/2, etc.).
- **`add_x_environment`** (v2.9.217) — static `X-Environment` value (`production` / `staging` / `dev`) for upstream-side env detection.
- **`add_x_trace_id` / `add_x_session_id`** (v2.9.218, .220) — `X-Trace-ID` and `X-Session-ID` populated from `{http.request.uuid}` so distributed-tracing pipelines have a stable per-request correlation key.
- **`add_x_request_local_addr` / `add_x_request_local_port`** (v2.9.222, .223) — Caddy's *listening* IP and port (vs the client-side remote IP/port) so multi-listener installs can route by which interface the request hit.
- **`add_x_request_path_info`** (v2.9.224) — `X-PathInfo: {http.request.uri.path}` for CGI-style backends that consume `PATH_INFO`.

#### Response headers (security & cache)
- **`add_x_permitted_cross_domain_policies` / `add_document_policy` / `add_origin_agent_cluster`** (v2.9.167, .156, .192) — modern cross-origin / isolation hints.
- **`add_x_xss_protection_disabled` / `add_x_download_options` / `add_x_no_archive` / `add_x_dns_prefetch_control`** (v2.9.202, .177, .200, .163) — security-hardening toggles.
- **`add_x_powered_by` / `add_x_clacks_overhead` / `add_x_ua_compatible`** (v2.9.154, .182, .183) — custom branding / legacy-IE / GNU-tradition headers.
- **`add_cors_vary_header`** (v2.9.152) — `Vary: Origin` on every response (CDN-correctness for CORS).
- **`add_link_preload`** (v2.9.145) — `Link: …` resource hints.
- **`add_accept_ranges`** (v2.9.164) — `Accept-Ranges: bytes` to advertise byte-range support.
- **`add_content_disposition` / `add_content_language`** (v2.9.165, .175) — content metadata headers.
- **`response_cache_ttl_sec`** (v2.9.144) — emits `Cache-Control: max-age=N`.
- **`add_age_zero` / `add_pragma_no_cache` / `add_surrogate_control` / `add_warning_header`** (v2.9.185, .179, .186, .187) — cache-bypass / CDN-only / RFC-7234 advisory directives.
- **`add_server_timing_header`** (v2.9.161) — `Server-Timing: upstream;dur=…` for browser DevTools timing.
- **`add_clear_site_data`** (v2.9.162) — `Clear-Site-Data` value for logout / data-purge endpoints.
- **`add_request_id_to_response`** (v2.9.147) — copy the request trace ID into the response.
- **`add_accept_ch` / `add_critical_ch`** (v2.9.173, .176) — Client Hints negotiation.
- **`add_alt_svc`** (v2.9.174) — advertise alternative services (HTTP/3 upgrade, etc.).
- **`add_service_worker_allowed`** (v2.9.172) — expand SW scope beyond script URL.
- **`add_report_to` / `add_nel_header`** (v2.9.169, .170) — Reporting API + Network Error Logging.
- **`strip_response_headers`** (v2.9.168) — comma-separated list of response headers to delete from upstream replies.
- **`add_save_data_vary`** (v2.9.214) — appends `Save-Data` to the `Vary` response header so caches keep separate copies for clients sending the `Save-Data: on` client hint.
- **`add_x_response_trace_id`** (v2.9.221) — sets `X-Response-Trace-ID` on the response to Caddy's per-request UUID so clients can correlate responses with server-side trace logs.

#### Request blocking (returns 403 / 405)
- **`deny_path_regexp`** (v2.9.146) — 403 when path matches a regexp.
- **`block_query_params`** (v2.9.155) — 403 when any of the named query parameters are present.
- **`block_query_param_regexp`** (v2.9.196) — 403 when the raw query string matches a regexp.
- **`deny_user_agent_regexp`** (v2.9.178) — 403 when User-Agent matches a regexp.
- **`block_http_methods`** (v2.9.171) — 405 with `Allow:` header for listed methods.

#### Active health checks
- **`health_check_tls_server_name`** (v2.9.148) — SNI override for probe connections.
- **`health_check_tls_insecure_skip_verify`** (v2.9.151) — skip cert verification on probes.
- **`health_check_user_agent`** (v2.9.180) — custom User-Agent for probe requests.
- **`health_check_query_params`** (v2.9.219) — query string appended to the active probe URL (e.g. `?token=abc&deep=1`) so endpoints requiring auth tokens or mode flags can be probed without baking them into `health_check_uri`.

#### Upstream TLS
- **`upstream_tls_alpn`** (v2.9.153) — ALPN protocol list for upstream TLS.
- **`upstream_tls_ca_pem_inline`** (v2.9.160) — inline PEM CA bundle for upstream verification.
- **`upstream_tls_server_name_from_host`** (v2.9.166) — derive upstream SNI from the incoming `Host` header (dynamic).

#### Forward auth
- **`forward_auth_skip_paths`** (v2.9.184) — comma-separated path prefixes that bypass `forward_auth` (health, metrics, public assets) by wrapping the auth handler in a `not { path … }` subroute.

#### Load balancing & connections
- **`lb_random_choose_count`** (v2.9.142) — number of upstreams sampled by the `random_choice` LB policy.
- **`upstream_keepalive_max_lifetime_sec`** (v2.9.158) — `transport.keep_alive.maximum_connection_lifetime`.

#### Maintenance window
- **`maintenance_window_timezone`** (v2.9.141) — evaluate the configured maintenance window in a specific IANA tz instead of the host clock.
- **`maintenance_redirect_url`** (v2.9.157) — when set, the maintenance handler returns a 302 redirect instead of the default 503 HTML page.

### Internal
- **DB migrations are additive only.** Each v2.9.x option lands as an `ALTER TABLE proxy_hosts ADD COLUMN <name> … DEFAULT <off>` guarded by `columnExists2`, so upgrading is a no-op for existing rows. Downgrade is supported (older builds simply ignore the new columns).
- **`scanProxyHost` / `proxyHostBaseCols` / `CreateProxyHost` / `UpdateProxyHost` extended uniformly.** No schema fan-out or feature-table indirection — every option is a flat column read by the same scan path. Cuts query overhead for list views to a single `SELECT`.

### Added — major new features (v2.9.228 → v2.9.267)

#### Advanced (raw routes)
- **Caddyfile / JSON tabbed editor on the raw-route form.** Either field can be filled; Caddyfile wins on save (re-runs through Caddy's `/adapt` to regenerate the JSON). New routes default to the Caddyfile tab — far more readable than the JSON shape. Existing rows open on whichever tab already has content. The plumbing was there since the import-Caddyfile feature shipped; v2.9.228 just exposed it as a UX-first toggle on every form. (v2.9.228)
- **Validate button on raw routes.** New endpoint `POST /api/raw-routes/validate`. For Caddyfile mode it round-trips through `/adapt` (true read-only validation). For JSON mode it parses + structurally checks (must have non-empty `handle[]`); deeper semantic errors surface at sync time. (v2.9.228 — initial broken implementation; **v2.9.233** rewrote it because the original POSTed to `/load?validate_only=true` which Caddy *ignores* — the synthetic config was actually applied to running Caddy. The fix avoids `/load` entirely.)

#### Redirections
- **Path-based redirect rules on redirection hosts.** New JSON column `redirect_rules`; each rule is `{path, code, destination}`. When non-empty, per-rule path matchers fire BEFORE the host-wide redirect catch-all, enabling partial-migration patterns (`/old-blog/* → newblog.com/{uri}`) without affecting the rest of the host. Empty destination + 410 = "Gone" for retired URLs. UI is a dynamic add/remove/edit table; a hidden input keeps the JSON array in sync for the form post. (v2.9.229)
- **`redirect_strip_path_prefix`** — drop a leading prefix from the captured path before composing Location. Mirrors the proxy-host `strip_path_prefix` lifted to redirects. (v2.9.230)
- **`redirect_wildcard_subdomain`** — substitute the matched subdomain label into the destination via `{http.request.host.labels.0}`. Enables `*.old.com → *.new.com` per-tenant migrations. (v2.9.231)
- **`sunset_at`** — ISO-8601 date column. Once today (UTC) is on or after the configured date, the redirect short-circuits to **410 Gone** with body "This URL has been retired." Compliance/cleanup helper for "redirect old → new until 2027-01-01, then drop." (v2.9.232)

#### Proxy hosts — multi-path routing
- **`proxy_redirect_rules`** — same JSON-array pattern as redirection hosts but on proxy hosts. Each rule's path matcher fires BEFORE the reverse_proxy. Drives the common Caddyfile pattern: `@root path / + redir @root /webmail 302` alongside a regular reverse_proxy. (v2.9.266)
- **`additional_upstream_rules`** — path-based upstream overrides. Each entry is `{path, scheme, host, port, strip_prefix, add_x_real_ip}`. Lets a single proxy host route different paths to different upstreams — what the user's Nextcloud Caddyfile needed (`/push/* → notify_push`, `/exapps/* → AppAPI`, everything else → Nextcloud, all on one host). `strip_prefix` mirrors Caddyfile's `handle_path`; `add_x_real_ip` is a per-rule override of the host-wide flag. UI is a dynamic table with two checkboxes per row for those flags. (v2.9.267)

### Added — per-host options expansion (continued from v2.9.234 onwards)

#### Identity / blocking / preload / health auth (v2.9.234-241)
- **`add_x_authenticated_user`**, **`add_x_remote_user`** — static auth identity request headers (Apache/Nginx CGI conventions). (v2.9.234, .237)
- **`block_path_extensions`** — comma-separated file extensions returning 403 (matches `*.<ext>` via path globs). Good for blocking `.php` / `.git` / `.bak` on non-PHP backends. (v2.9.235)
- **`add_link_modulepreload`** — `Link: <…>; rel=modulepreload` response header for ES module preloading. (v2.9.236)
- **`add_x_forwarded_path`** — `X-Forwarded-Path: {http.request.uri.path}` request header. (v2.9.238)
- **`add_x_geo_country_code`** — static `X-Geo-Country` header (CDN convention). (v2.9.239)
- **`add_x_request_priority`** — `X-Request-Priority` response header (RFC 9218). (v2.9.240)
- **`health_check_basic_auth`** — `user:pass` sent as Basic auth on every active health-check probe; encoded once at config-build time. (v2.9.241)

#### TLS visibility / debugging / blocking / reporting (v2.9.242-249)
- **`add_x_real_ssl_protocol` / `add_x_real_ssl_cipher`** — forward TLS version + negotiated cipher to upstream so backends can record / log / decide on the original handshake details. (v2.9.242, .243)
- **`add_x_cache_status`** — static `X-Cache-Status` response header. (v2.9.244)
- **`deny_referer_regexp`** — return 403 when Referer matches a regexp; symmetric with `deny_user_agent_regexp` / `block_query_param_regexp`. (v2.9.245)
- **`add_x_request_user_agent`** — echo UA to upstream as a separate header (debug / multi-proxy-chain visibility). (v2.9.246)
- **`add_reporting_endpoints`** — `Reporting-Endpoints` response header per RFC 8942 (modern successor to Report-To). (v2.9.247)
- **`add_x_request_byte_count`** — forward Content-Length as `X-Request-Byte-Count` for upstream bandwidth accounting. (v2.9.248)
- **`add_x_request_received_at`** — forward `{time.now}` as `X-Request-Received-At` for request-trace latency attribution. (v2.9.249)

#### Strip request headers / forwarding / tracing (v2.9.250-257)
- **`strip_request_headers`** — comma-separated request header names to delete before forwarding (symmetric with `strip_response_headers` from v2.9.168). (v2.9.250)
- **`add_x_forwarded_method`** — `X-Forwarded-Method: {http.request.method}`. (v2.9.251)
- **`add_x_request_original_host`** — preserve pre-rewrite Host header. (v2.9.252)
- **`add_x_request_dnt`** — forward DNT (Do Not Track) signal as `X-Request-DNT`. (v2.9.253)
- **`add_x_geo_region`** — static `X-Geo-Region` (ISO 3166-2 region code). (v2.9.254)
- **`add_x_request_secure`** — `X-Request-Secure` with TLS version (empty if plain). (v2.9.255)
- **`add_x_request_query_count`** — raw query string copied as `X-Request-Query-Count` (debug header). (v2.9.256)
- **`add_x_request_id_header_response`** — echo Caddy's request UUID to the response so clients can correlate API calls with server logs. (v2.9.257)

#### Canonical host / bot+admin blocking / Link hints / CSP / method override (v2.9.258-265)
- **`force_canonical_host`** — canonical Host for SEO consolidation. Any request whose Host doesn't equal this value gets a 301 redirect (path + query preserved). Common pattern: `www.example.com → example.com`. (v2.9.258)
- **`add_x_robots_noindex_quick`** — one-click `X-Robots-Tag: noindex, nofollow` toggle. (v2.9.259)
- **`block_bot_user_agents`** — built-in regex blocklist for AhrefsBot, SemrushBot, Bytespider, MJ12bot, DotBot, PetalBot, DataForSeoBot, YandexBot, BLEXBot, SerpstatBot. Doesn't touch Google/Bing. (v2.9.260)
- **`block_admin_paths`** — 404 on `/wp-admin`, `/wp-login`, `/.git`, `/.env`, `/phpmyadmin`, `/myadmin`, `/.svn`, `/.hg`, `/.aws`, `/.ssh`, `/admin/config.php`. 404 (not 403) so scanners don't learn the path exists. (v2.9.261)
- **`add_link_dns_prefetch` / `add_link_preconnect`** — `Link: <…>; rel=dns-prefetch` / `rel=preconnect` response headers. (v2.9.262, .263)
- **`add_x_csp_disabled`** — delete the upstream's `Content-Security-Policy` at the edge. (v2.9.264)
- **`add_x_request_method_override`** — rewrite request method from `X-HTTP-Method-Override` header (firewall workaround). (v2.9.265)

### Fixed
- **`/redirection-hosts` rendered an empty page.** The list template called `{{range .TagList}}` but `TagList()` was only defined on `ProxyHost`, never on `RedirectionHost`. `html/template` aborts execution on a missing method, so the page silently broke. Added the matching method on `RedirectionHost`. (v2.9.204)
- **"Test Upstream" button reported `host and port are required`** even with both fields filled in. Root cause: the handler called `r.ParseForm()` first, which initialises `r.Form` to non-nil for any content type — and `r.FormValue()` only triggers `ParseMultipartForm` automatically when `r.Form` is still nil. Result: multipart bodies (which the JS sends via `FormData`) were silently empty. Removed the redundant `ParseForm()` so `FormValue` auto-parses correctly. (v2.9.203)
- **Pasting the same Caddyfile twice silently created duplicate raw routes.** `postCaddyfileImport` blindly created a new row per adapted route while the parallel `postImport` path (sync from Caddy admin API) properly deduped against existing proxies, redirects, and raw routes. Brought `postCaddyfileImport` to parity — duplicates now report as `skipped` in the result table instead of being created. (v2.9.205)
- **`/api/docs` link to API Tokens went to `/settings`.** The hint paragraph at the top of the API reference used `<a href="/settings">Settings → API Tokens</a>` from when the tokens page was planned to live under Settings; the actual route is `/api-tokens`. Link now points there directly with text "API Tokens (sidebar → API Tokens)". (v2.9.208)
- **Successful logins, logouts, and TOTP attempts were never logged.** Only `login_fail` was written to `activity_log`; admins viewing `/activity` couldn't see who actually signed in or when. v2.9.210 adds `login_success`, `login_totp_success`, `login_totp_fail`, and `logout` events; the User-Agent goes into the Detail column for forensic context.
- **Activity log recorded `127.0.0.1` for every login.** Behind a reverse proxy (the typical CaddyUI setup — it sits behind the very Caddy it manages) `r.RemoteAddr` is always the proxy's loopback IP. New `clientIPFromRequest` helper checks `X-Real-IP` then `X-Forwarded-For` first entry then `r.RemoteAddr`, so the activity feed shows the real visitor's address. The brute-force-protection check at line 1349 also uses the helper now, so per-IP rate-limiting works correctly behind a proxy. (v2.9.210)
- **Login / logout / TOTP rows were invisible on `/activity`** even after the logging fix. `ListActivity` and `ListActivitySearch` filter `WHERE server_id = ?`, but auth events have no Caddy-server context (they use `server_id = 0`). Without explicit handling they got hidden by the per-server scope. Both queries now include `OR server_id = 0` so global auth events surface alongside the current server's rows. (v2.9.211)
- **"Test Upstream" error messages now carry actionable hints.** Generic Go net errors (`Get "https://Anthem-Omada:8043/": dial tcp: lookup … no such host`) are tedious to interpret, especially the very common DNS-from-container failures. The handler now classifies failures into DNS / TLS / connection refused / timeout categories and surfaces a one-liner hint below the raw error: e.g. for DNS it suggests `--add-host=name:ip` or `--dns=<router>` on the CaddyUI container. The form JS renders the hint as a second line under the red error. (v2.9.212)
- **Live upstream status panel painted every upstream red** even though Caddy reported all of them with `fails: 0` (healthy). The `UpstreamStatus.Healthy bool` field had no `json:"healthy"` tag, so Go marshalled it as `"Healthy"` (capital H); the proxy_hosts.html JS read `u.healthy` (lowercase) → undefined → falsy → `bg-red-500` for everyone. Single-character fix: added the `json:"healthy"` tag. (v2.9.216)
- **Validate button accidentally applied configs.** First implementation in v2.9.228 used `/load?validate_only=true`, which Caddy's admin API ignores — the synthetic test config was actually loaded into running Caddy each time someone clicked Validate, polluting autosave with a `_caddyui_validate` ghost server. v2.9.233 rewrote the handler: Caddyfile mode uses `/adapt` (true read-only), JSON mode uses parse + structural-shape check (no admin call). (v2.9.233)
- **DOM-text-as-URL hardening on two sites** (analytics server selector, layout row-click-to-edit). Both were server-rendered with trusted values, but the inputs went through type/shape validation now (`parseInt(this.value, 10) || 0` + `> 0` check; `href[0] === '/' && href[1] !== '/'` check) to satisfy CodeQL `js/xss-through-dom` and harden defense-in-depth against attribute tampering. (v2.9.226)

### Security
- **SMTP header CRLF injection fixed in both `sendEmail` and `sendEmailTo`.** Both functions interpolated `From` / `Subject` / recipient values straight into the message envelope without sanitisation. A user-controlled subject of `hi\r\nBcc: attacker@evil.com` would smuggle an extra `Bcc:` header into the outgoing mail. New `stripCRLF` helper replaces CR/LF with space on those header values before composing the message; body content is left alone (newlines in body are content, not header boundaries). Resolves the GitHub code-scanning **"Email content injection"** alert as a real fix, not a suppression. (v2.9.209 — `sendEmail`; v2.9.225 — `sendEmailTo`, the sibling function CodeQL flagged separately)
- **Log injection fixed in unauthenticated handler paths.** The `forgot-password` and `invite` handlers logged the user-submitted email verbatim. Attacker types `victim@example.com\n[CRITICAL] system compromised` into the form → log shows a forged line. New `sanitizeForLog` helper escapes `\r`/`\n` to literal `\\r`/`\\n` (preserves diagnostics, breaks line-injection vector). Applied to both call sites. (v2.9.225)
- **CodeQL custom config** — switched from GitHub default-setup to advanced via `.github/workflows/codeql.yml` + `.github/codeql/codeql-config.yml`. Four queries are excluded with documented rationale because their findings are intentional design for a reverse-proxy manager:
  - `go/disabled-certificate-check` — `InsecureSkipVerify: true` on probe-only HTTP clients (Test Upstream, active health checks, app-health poller) is required to reach self-signed/internal-CA backends; the flag is never set on the forward path Caddy serves to end users.
  - `go/request-forgery` — CaddyUI exists to issue HTTP requests to user-specified targets (Test Upstream, health checks, forward_auth subrequests, DNS provider APIs, NTFY/webhook notifications); SSRF as a class doesn't apply because the user driving these requests is the authenticated admin, not an untrusted external party.
  - `go/email-injection` — `stripCRLF` already neutralises the SMTP-header-smuggling vector in both email functions; CodeQL's data-flow analyser doesn't recognise the sanitiser.
  - `go/log-injection` — the remaining flagged sites are in DNS plumbing where the user-controlled values are FQDNs / zone names / provider IDs / IPs the admin themselves typed. The realistic threat is "an authenticated admin smuggles a forged log line by typing `\n` into their own DNS setting" — they can already do anything they want to the DB and log file. Unauthenticated input paths use `sanitizeForLog` (above). (v2.9.209, .225, .227)

### Performance — analytics
- **SQLite tuned for analytics workloads.** New PRAGMAs in the connection DSN: `cache_size=-262144` (256 MiB page cache, was ~2 MiB default), `mmap_size=268435456` (256 MiB mmap window for index scans), `synchronous=NORMAL` (safe with WAL, faster writes during analytics reads), `temp_store=MEMORY` (GROUP BY / DISTINCT temp tables stay in RAM). Existing WAL mode + busy_timeout retained. (v2.9.206)
- **`access_daily` rollup is now actually used.** The schema for it was added in v2.7.0 but never populated and never queried — every analytics card scanned `access_events` directly even for 30/90/365-day windows. v2.9.206 adds a startup + hourly aggregator (`AggregateAccessDaily`) that backfills missing UTC days. v2.9.207 extends the rollup with per-status-class buckets (`s2xx`/`s3xx`/`s4xx`/`s5xx`/`s_other`) and an idempotent column migration for existing tables. The aggregator detects pre-status-bucket rows and re-aggregates them.
- **`AccessTotalsSince` and `StatusBucketsSince` rollup-aware.** Long windows (≥ today's UTC midnight in the past) now read past-day totals from `access_daily` and only scan `access_events` for today, dropping the cost of "Last 30 days" / "Last 90 days" / status-pie cards from `O(rows-in-window)` to `O(rows-today + days-in-window)`. Multi-second scans become ~10ms lookups on installs with millions of events. Visitor counts from the rollup are best-effort approximate (same IP across multiple days counted multiple times) — schema comment already noted this. (v2.9.206 — totals; v2.9.207 — status)
- **Two missing indexes on `access_events`** for the status-code breakdown card and unique-visitor count: `idx_access_events_status_ts(status, ts)` and `idx_access_events_client_ip_ts(client_ip, ts)`. `path` was deliberately *not* indexed — high-cardinality and the index would be larger than the table; top-paths queries already use the `(host, ts)` range scan + GROUP BY which is fast enough. (v2.9.206)

### UI
- **API Tokens** sidebar entry added between **API** and the admin section (visible to all authenticated users, not just admin). The route, handler, and template existed since the API tokens feature shipped, but there was never a link to reach them from the UI. New `key` icon added to the icon helper. (v2.9.207)

### Docker
- Published as `applegater/caddyui:v2.10.0` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`).
- The `:preview` tag was used during the v2.9.1 → v2.9.267 development cycle and now points at v2.10.0 as well.

### Upgrade note
- Just `docker pull` won't activate the new image — recreate the container (Portainer's **Recreate** button with "Pull latest image" toggled, or the `recreate.sh` helper script).
- DB schema migration runs automatically on first start; no manual SQL needed.
- All new options default to off / empty — existing rows behave identically until you edit them and opt in.
- On first start the access_daily backfill aggregator runs once for installs with historical events. Watch for `access_daily: aggregated N day(s)` in the log; subsequent loads of `/analytics` are then instant.
- If your CaddyUI container can't resolve the LAN hostnames your proxy hosts use (e.g. `Anthem-Omada`, `omada-controller` — Docker's embedded DNS at `127.0.0.11` doesn't see your LAN), add `--dns=<router-ip>` or `--add-host=<name>:<ip>` to the container args, or run with `--network=host`. The Live upstream panel reads from Caddy's authoritative view (which has its own resolver) so it's unaffected; only CaddyUI's own port-dot probe needs DNS.
- **Open the Validate button**: in v2.9.228 the original implementation accidentally polluted Caddy's autosave with a `_caddyui_validate` ghost server. v2.9.233 fixed the bug. If you're upgrading from v2.9.228-232 directly to v2.10.0 (skipping the in-between fix), trigger any sync from CaddyUI after the upgrade to overwrite autosave.

---

## [2.7.9] — 2026-04-26 · Source column on /raw-routes + Recent advanced routes on dashboard

### Added
- **Source column on `/raw-routes`.** Mirrors `/proxy-hosts` so the table reads the same way at a glance — leftmost column shows the route's `match.host[]` entries as clickable domain pills (each opens the hostname in a new tab). Path-only / port-only routes (no host matcher) render `— no host matcher` in italic ink-300 instead of an empty cell. Existing columns (Label, Config, Owner, Status, Actions) shift right one slot; empty-state colspan bumped from 4/5 to 5/6 to match. Mobile-card variant promotes the host pills above the label so the card has the same identifying anchor as the desktop row.
- **"Recent advanced routes" block on the dashboard.** Renders below the existing "Recent proxy hosts" block — same mobile-card / desktop-table split, same Source-style domain pills, same Edit-on-click behaviour. Only shows when there's at least one raw route in the DB so fresh installs stay uncluttered. Tile counters at the top of the dashboard already linked to `/raw-routes`; the new block surfaces the actual route list inline so users with mostly-advanced setups don't need to click through.
- **`rawRouteSourceHosts` template helper** (`internal/server/server.go` parseTemplates). Wraps the existing internal `rawRouteHosts(models.RawRoute)` so templates can extract `match.host[]` from a JSON string with `{{range rawRouteSourceHosts .JSONData}}`. Returns `nil` for path-only / port-only routes — templates fall back to the route label so the Source column never renders empty.

### Changed
- **Dashboard handler now passes the full `RawRoutes` slice** (in addition to the existing `RawCount`) so the new block can render. Same pattern as `ProxyHosts` / `RedirectionHosts` — no slicing or limit here, mirroring the existing "Recent proxy hosts" behaviour. If you have hundreds of advanced routes the block will render all of them; same caveat already applies to the proxy-hosts block.

### Docker
- Published as `applegater/caddyui:v2.7.9` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`).

---

## [2.7.8] — 2026-04-25 · Enforce zone ↔ hostname match on proxy hosts and raw routes

### Fixed
- **The DNS picker would let you save a hostname into the wrong zone.** Reported live: a route for `richardapplegate.io` ended up paired with the `applegatecloud.com` zone in the dropdown. The form rendered the v2.5.1 amber "isn't a subdomain of …" warning, but it was advisory only — clicking Save committed the row, and the subsequent `dnsCreateRecord` call either failed at the provider API or silently put the A record in the wrong zone. Symmetric on both the proxy-host form and the raw-route form, since both share the picker logic.
- **Front-end: hostname-derived zone now always wins.** `renderZones` (in both `web/templates/proxy_host_form.html` and `web/templates/raw_route_form.html`) used to call `bestZoneMatch(firstDomain, zones)` only when nothing was pre-selected and the user hadn't manually picked. That left two failure paths: (a) editing an existing row whose saved `dns_zone_id` was wrong — the dropdown stayed on the wrong zone — and (b) a manual mis-pick stuck around even after the user changed the hostname. v2.7.8 strips both gates: if any zone in the list is a parent of the route's first hostname, the dropdown snaps to it on every render. Falls back to the saved selection only when no zone matches (e.g. the user has zones for other domains and is willing to save without managed DNS, in which case they should pick "(none)" as the provider anyway).
- **Server-side: new `validateZoneMatchesHostname(provider, zoneID, zoneName, domains)` validator wired into all four DNS-aware save handlers** — `createProxyHost`, `updateProxyHost`, `createRawRoute`, `updateRawRoute`. Returns "" when no managed DNS is configured (provider or zoneID empty) or when the first hostname is a suffix of the zone name; otherwise returns a user-facing error and the row is refused. Matching is case-insensitive and trim-tolerant via the new `domainInZone(fqdn, zoneName)` helper, which mirrors how Caddy and every DNS provider we integrate with normalises FQDNs (case-insensitive, trailing-dot stripped). Validates the *first* hostname only (matching what `dnsCreateRecord` actually provisions records for) — extra entries in the comma-separated Domains field are SAN aliases on the same TLS cert, not separate DNS records.
- **Error message is actionable.** `Hostname "richardapplegate.io" doesn't live in DNS zone "applegatecloud.com". Pick a zone whose apex matches the hostname (e.g. zone "richardapplegate.io" for hostname "richardapplegate.io"), or change the DNS provider to (none) if you don't want CaddyUI to manage the A record.` The suggested apex comes from a `guessApex` helper that takes the rightmost two labels — good enough for `.com`/`.io`/`.net` style TLDs; doesn't try to be public-suffix-list-aware (the user picks the actual zone from the dropdown anyway, the suggestion is just a hint in the error text).

### Changed
- **Mismatch warning text strengthened** from "saving will create the DNS record in the wrong place otherwise" (advisory) to "Save will be rejected — pick a zone whose apex matches the hostname, or set the provider to (none) to skip managed DNS" (actionable). Matches the new server-side reality where the save is, in fact, rejected.

### Docker
- Published as `applegater/caddyui:v2.7.8` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`).

### Compatibility
- **Existing rows with mismatched zone/hostname pairings are not auto-cleaned.** The validator only fires on save. Re-saving an affected row (via the edit form) will surface the new error and force you to pick the correct zone before it'll save. Rows you don't re-save keep their current behaviour — the next `dnsCreateRecord` call still fails the same way it always did, but now the new amber warning text on the form makes it obvious why.

---

## [2.7.7] — 2026-04-25 · Reject duplicate domains across proxies and redirects

### Fixed
- **A proxy or redirect could silently shadow another row with the same hostname.** Reported by users seeing "my domain got overridden to a different upstream" after another teammate (or the same admin in a second tab) created a second proxy claiming the same FQDN. Caddy's route table only keeps one match per host, so on the next `syncCaddy` push the newer entry's `reverse_proxy` handler took the slot and the older row stopped working — even though both rows were still listed in `/proxy-hosts` as enabled. There was no save-time guard against this: the form accepted any hostname the user typed and `CreateProxyHost` / `UpdateProxyHost` wrote it straight to the DB.
- **Root cause: `ProxyHostDomainsConflict` (in `internal/models/models.go`) existed but was never called.** Dead code since v2.2 — none of the four save handlers (`createProxyHost`, `updateProxyHost`, `createRedirectionHost`, `updateRedirectionHost`) referenced it. The function also had a latent bug: the redirection-host loop didn't honour the `excludeID` parameter, so editing a redirect would have falsely flagged a self-conflict the moment we tried to wire it in.
- **Fix: rewrote the helper as `models.DomainsConflict(db, serverID, domains, excludeProxyID, excludeRedirectID)` and called it from all four handlers.** The two-exclude split is required because proxy hosts and redirection hosts live in separate tables with overlapping ID space — a single `excludeID` would be ambiguous. Create-path callers pass `(0, 0)` (nothing to exclude); update-path callers pass `(p.ID, 0)` for proxy edits and `(0, rh.ID)` for redirect edits, so a no-op save (e.g. toggling SSL on the same row) doesn't trip the new guard.
- **Comparison is case-insensitive and trim-tolerant.** `Example.com `, `example.com`, and `EXAMPLE.COM` all collapse to the same key, matching Caddy's host-matcher semantics. Returns the conflicting domain in its original casing so the error message reads back what the user actually typed.
- **Admin view (`isAdmin=true`) is forced for the conflict check** so user A can't claim `example.com` after user B already claimed it via a different account. Caddy resolves routes by hostname, not by who owns the row in the UI, so the conflict has to be evaluated globally — owner-scoped checking would let two users each create a working-looking proxy and only one would actually receive traffic.

### UX
- **Error renders inline on the form, the user's input is preserved.** Both `renderProxyHostFormError` and `renderRedirectionHostFormError` (the same paths the SSL-flag and Advanced-config validators already use) now surface the conflict message: `Domain "example.com" is already in use by another proxy or redirect on this server. Each domain can only be claimed once — edit the existing entry or remove it before reusing the name.` No 500, no half-saved row, no opaque sync error after the fact.

### Not changed
- **Raw routes are intentionally not part of the conflict check yet.** Their host matchers live inside the route's JSON body rather than a flat column, and the `postImport` flow already covers raw-route deduplication via `rawRouteHosts`. Most of the user complaints we received were proxy↔proxy or proxy↔redirect, so the v2.7.7 scope is those two; raw-route conflict checking can land separately when there's evidence it matters.

### Docker
- Published as `applegater/caddyui:v2.7.7` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`).

---

## [2.7.6] — 2026-04-24 · Fix /analytics server filter on multi-server installs

### Fixed
- **Picking a secondary Caddy server in the `/analytics` server filter showed "no data"** even on live, traffic-serving servers. Root cause: `applyAnalyticsToggle` (the function that wires Caddy's access-log forwarding when the admin flips the Analytics toggle in Settings) only called `EnableAccessLogs` / `DisableAccessLogs` on `s.Caddy` — the single primary client built from `CADDY_ADMIN_URL` — and ignored every other row in the `caddy_servers` table. Secondary Caddy instances registered through `/servers` never had the `caddyui_access` logger installed, so they never shipped access-log entries to the ingest listener; the `access_events` table had zero rows for any hostname routed by a secondary. When the `/analytics` filter narrowed the dashboard to a secondary server, `scopedHostsForAnalytics` correctly returned that server's hostnames, but the subsequent `AccessTotalsSince(host=...)` queries found no matching events and every card rendered zeros. The symptom only manifested on multi-server installs — single-server admins never noticed because their primary was (accidentally) the only server the toggle ever touched.
- **`applyAnalyticsToggle` now iterates every managed Caddy in the DB**, building a per-server `caddy.Client` via `newCaddyClient(adminURL, user, pass)` and applying the enable/disable action to each. External-type servers (rows with `type = 'external'` — CaddyUI-observed-but-not-authoritative) are skipped because their admin API isn't writable. Per-server errors are collected and returned as a single aggregated error at the end of the loop, so one unreachable Caddy doesn't short-circuit the wiring on the other three.
- **Fallback path preserved for fresh installs.** When `ListCaddyServers` returns an empty slice (DB just initialised, `SeedBootstrapServer` hasn't populated the primary row yet, or the servers table was manually cleared), the function falls back to the pre-2.7.6 single-`s.Caddy` call so first-boot analytics enable still works out of the box.

### Docker
- Published as `applegater/caddyui:v2.7.6` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`).

### Upgrade note
- After upgrading, **save your Analytics settings once** (Settings → Analytics → Save) even if nothing changed. That single save re-runs the toggle through the new multi-server loop and installs the `caddyui_access` logger on every secondary Caddy you've added through `/servers`. You should see events from every server in the ingest-health card within a minute of traffic hitting them.

---

## [2.7.5] — 2026-04-24 · Fix /backup download on scratch-based image

### Fixed
- **`/backup` download returned `backup failed: unable to open database file: unable to open database: /tmp/caddyui-backup-YYYYMMDD-HHMMSS.db (14)`.** Reported from a live install. SQLite error 14 is `SQLITE_CANTOPEN` — the `VACUUM INTO` target couldn't be created because the final image (`FROM scratch`, non-root UID 10001) simply has no `/tmp` directory and the unprivileged process can't mkdir it at the filesystem root. The regression landed in v2.7.0 when the Dockerfile switched to `scratch`; it didn't surface until a user actually tried the backup button on that image, and every install built from the pre-2.7.0 images kept working by coincidence. Two fixes, deliberately stacked:
  - **Handler-level fix.** `getBackup` now writes the temp file next to the live DB (`filepath.Dir(s.DBPath)`) instead of `os.TempDir()`. Same filesystem as the source DB, same UID ownership as the existing `caddyui.db` / `.db-wal` / `.db-shm`, zero chance of CANTOPEN on a directory that was already open two lines earlier. Falls back to `os.TempDir()` only if `DBPath` is empty — defence-in-depth against a future constructor regression.
  - **Image-level fix.** Dockerfile pre-creates `/tmp` with `1777` (sticky world-writable) in the build stage and copies it into the scratch final image. The backup handler doesn't need this any more, but mime/multipart file uploads, any third-party Go library that calls `os.TempDir()` internally, and anything we add later that reaches for `/tmp` would otherwise silently break the same way. Catches the *next* instance of this bug before a user has to file it.

### Changed
- **`server.New` takes a new `dbPath string` argument.** Plumbed from `main.go` (which already owns the `CADDYUI_DB` env lookup) through to `Server.DBPath`. Only the backup handler reads it today; future operational handlers (restore, compact, integrity-check) can reuse the same field instead of re-threading the env variable.

### Docker
- Published as `applegater/caddyui:v2.7.5` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`).

---

## [2.7.4] — 2026-04-24 · Groups: team-level resource visibility

### Added
- **Admin-managed Groups (`/groups`).** New admin-only page bundles `user`-role accounts into a team. Every member of a group sees every other member's proxy hosts, redirection hosts, advanced (raw) routes, and certificates in their own list views — **read-only** (edit / delete stays owner-scoped). Use case: a customer has two staff accounts, `alice@customer` and `bob@customer`; admin drops both into a `Customer X` group and they each see the full site roster without either being able to stomp the other's rows. Admins themselves see everything regardless and don't need to be in any group.
- **Team chip on shared rows.** Proxy-host / redirection-host / raw-route / certificate list rows that belong to a group teammate (not the viewer, not global) render a small amber `Team` chip next to the owner's email so it's clear at a glance which rows are "mine" vs. "my teammate's". Owner column stays visible on admin views; non-admin users in a group get the chip plus the teammate's email inline so they know who to ping about a row before trying to edit it.
- **Sidebar `Groups` item in the admin Access Control section.** Appears only for `admin`-role accounts, slots next to Users. Icon is a two-person cluster glyph (added inline to the shared `icon` template) to visually distinguish it from the single-person Users entry.

### Changed
- **`ListProxyHosts` / `ListRedirectionHosts` / `ListRawRoutes` / `ListCertificatesForUser` all take a new `peerIDs []int64` argument.** Non-admin viewer path now matches `owner_id IS NULL OR owner_id = viewerID OR owner_id IN (peerIDs...)` instead of the old two-term `OR`. `nil` / empty peerIDs collapses cleanly to the pre-2.7.4 two-term behaviour — users with no group membership see exactly what they saw before. Admin branch is unchanged (unfiltered).
- **`Server.groupPeerIDs(r)` is the single call site for teammate expansion.** Every list handler that previously passed `viewer.ID` to a `List*` call now also threads `s.groupPeerIDs(r)` as the new final argument. The helper short-circuits to `nil` for admin, view-role, and signed-out requests so the teammate-IDs query only runs on paths that will actually use it. Swallows DB errors to `nil` — a transient `groups`-table hiccup degrades to "no group visibility" rather than 500-ing the whole list page.
- **`advancedRouteRow` struct grew `OwnerEmail` / `CanEdit` / `IsTeamRow` fields.** The proxy-hosts advanced-routes table is the only place that uses this view struct (it's how raw routes surface on the `/proxy-hosts` page), and it wasn't plumbed through the ownership model at all before 2.7.4. Populated inline during the `advancedRows` loop using the same `isAdmin || (ownerID == viewerID)` predicate the proxy-host / cert paths use, so gating stays consistent across every resource on every page.

### Implementation notes
- **`groups` + `user_groups` schema ships via the idempotent `CREATE TABLE IF NOT EXISTS` migration block in `internal/db/db.go`.** Two tables: `groups(id, name, description, created_at, updated_at)` and a `user_groups(user_id, group_id)` many-to-many join with `ON DELETE CASCADE` on both foreign keys so deleting a user or a group cleans up membership rows automatically. An index on `user_groups(group_id)` keeps the `GroupPeerIDs` self-join fast even on servers with hundreds of memberships. No destructive migration — every pre-2.7.4 row keeps working because a user with no group memberships resolves to `peerIDs = nil` and takes the old query path.
- **`GroupPeerIDs(db, viewerID)` is a self-join on `user_groups`.** `SELECT DISTINCT ug2.user_id FROM user_groups ug1 INNER JOIN user_groups ug2 ON ug2.group_id = ug1.group_id WHERE ug1.user_id = ? AND ug2.user_id != ?` — finds every user that shares at least one group with the viewer, de-duped (two users in three shared groups still appears once), and excludes the viewer themselves (they're already covered by the `owner_id = viewerID` leg of the WHERE clause). De-dup happens at the SQL level so the returned slice can be spliced directly into an `IN (...)` without a downstream uniq pass.
- **`inClause(ids)` helper returns `("NULL", nil)` on empty input.** Keeps list-query callers branch-free — they can always splice the returned fragment into `owner_id IN (...)` without a nil-check, and `owner_id IN (NULL)` is always false in SQL three-valued logic, which is exactly the right behaviour when a viewer has no peers (no rows beyond their own + globals should appear). Non-empty input returns `("?,?,?", args)` with positional placeholders, so callers stay parameterised — no string-concat SQL.
- **Per-row `{{$canEdit := ...}}` pattern instead of a view-struct wrapper.** Rather than extend every model with a `view` wrapper type (as v2.7.2 did with `certView.CanEdit`), the group-visibility templates compute `$canEdit` and `$isTeam` inline at the top of each `{{range}}` block: `{{$canEdit := or (eq $.User.Role "admin") (and .OwnerID.Valid (eq .OwnerID.Int64 $.ViewerID))}}`. Value is reused across pencil icon, delete button, tap-to-edit wrapper, cursor-pointer classes, and Team chip visibility so the predicate can't drift between decorations. `ViewerID` is injected into the render context for the three list views that didn't already have it (`listProxyHosts`, `listRedirectionHosts`, `listRawRoutes`).
- **Group-form member picker is a checkbox array, POSTed as `member_ids[]`.** `SetGroupMembers(db, groupID, userIDs)` runs the membership rebuild as a single transaction — `DELETE FROM user_groups WHERE group_id = ?` then a bulk `INSERT` — so a group edit is atomic (no partial state if the request errors mid-rebuild). Re-submitting the same member list is a no-op from the caller's perspective. The form's error re-render rebuilds the `members` map from `r.Form["member_ids"]` so a validation failure (empty name, duplicate) doesn't drop the admin's check selections.
- **Routes gated via the existing `requireAdmin` group.** `/groups`, `/groups/new`, `/groups` POST, `/groups/{id}/edit`, `/groups/{id}` POST, `/groups/{id}/delete` all sit inside the `requireAdmin` chi group in `server.go` — non-admins get 404 on any of these URLs, same as `/users/*`. No per-handler role check needed inside the six handlers themselves because the router is the single enforcement point.
- **Edit / delete stays owner-scoped at both the route handler and the template.** Group visibility is strictly a read-share — a teammate viewing your proxy host sees it in the list (with the Team chip) but the Actions column shows an em-dash placeholder, the row isn't tap-to-edit, and the underlying `editProxyHost` / `updateProxyHost` handlers still 403 any non-owner non-admin POST. Same story for redirections, raw routes, and certificates. Admins can edit / delete anything, same as before.

### Docker
- Published as `applegater/caddyui:v2.7.4` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`).

---

## [2.7.3] — 2026-04-24 · Admin can reassign ownership per resource

### Added
- **Admin-only Owner picker on every ownership-aware resource form.** Proxy hosts, redirection hosts, advanced (raw) routes, and certificates now render an `Owner` `<select>` at the bottom of the new/edit form for admins. Options are `Global (admin — managed by you)` (the default, equivalent to `owner_id IS NULL`) plus one entry per `user`-role account. Use case: admin provisions a proxy host for a customer, then assigns it to them in one step — the row shows up in that user's dashboard, fully theirs to edit / delete, while the admin retains oversight.
- **Reassign-on-edit.** Editing any of the four resources re-posts the picker, so an admin can hand off an existing row (e.g. a proxy host initially set up under the admin account) to a customer without recreating anything. The TLS cert references on other routes keep working — cert resolution is by ID, not ownership.

### Changed
- **`Server.adminUserList(r)` returns only `user`-role accounts.** Admin and view-role accounts are filtered out before reaching the picker: neither can "own" a resource in the data model (admin ownership is modeled as `NULL` / global; view-role can't manage anything). Returning them would populate the dropdown with dead options. Non-admin viewers still get `nil` so their templates can't accidentally leak the user roster.

### Implementation notes
- **New model-layer helpers kept separate from `Update*`.** `SetProxyHostOwner`, `SetRedirectionHostOwner`, `SetRawRouteOwner`, `SetCertificateOwner` each run a single `UPDATE ... SET owner_id=?` statement. They are NOT folded into the existing `Update*` functions — the user-role edit path calls those same functions, and we never want a forged `owner_id` in a user's POST body to silently rewrite the row's owner. The handler gates the owner write on `isAdmin` before calling the dedicated setter.
- **Create-time assignment uses the same admin-gated form field.** `createProxyHost`, `createRedirectionHost`, `createRawRoute`, `createCertificate` read `r.FormValue("owner_id")` only when the current user is admin; a non-admin's branch ignores the field and short-circuits to `cu.ID`. An absent / blank `owner_id` on the edit path leaves ownership untouched (so the upgrade path — old form, no picker rendered — stays safe).
- **Template picker uses `{{if .Users}}` as the admin gate.** `adminUserList` returns `nil` for non-admin, and `{{if .Users}}` on a `nil` slice is false, so the picker markup is simply absent in non-admin DOMs — no conditional role check in the template.

### Docker
- Published as `applegater/caddyui:v2.7.3` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`).

---

## [2.7.2] — 2026-04-24 · Per-user certificate ownership

### Added
- **Users can upload and manage their own TLS certificates.** Until now, `/certificates` was admin-only — a `user`-role account could see the list and reference certs from the proxy-host dropdown but couldn't create, edit, or delete. v2.7.2 extends the same `owner_id` ownership model already used by proxy hosts / redirections / raw routes to the `certificates` table:
  - `owner_id IS NULL` → **global / admin-owned**. Visible to every user's proxy-host dropdown (so the admin wildcard still works for everyone). Only admins can edit or delete.
  - `owner_id = <user.ID>` → **private to that user**. The uploader can see, edit, and delete it; admins can do the same. Other user-role accounts never see it — not in the list, not in the dropdown.
  - Pre-2.7.2 rows migrate with `owner_id = NULL` (treated as global) so nothing existing changes behaviour for current admins.
- **Owner column on `/certificates` (admin view).** Shows the uploader's email for user-owned certs and a `Global` chip for admin-owned rows. Non-admin views don't render the column since the list is already scoped to their own uploads + globals.

### Changed
- **`+ New Certificate` is now writer-level, not admin-only.** Route `/certificates/new`, `/certificates` POST, `/certificates/{id}/edit`, `/certificates/{id}` POST moved from the `requireAdmin` group to the `requireWrite` group. Per-handler ownership checks in `editCertificate` / `updateCertificate` 403 a user trying to edit another owner's cert (or a global cert) so route loosening doesn't become a privilege escalation.
- **Delete is ownership-aware but still blast-radius-protected.** Admins can delete any cert. User-role accounts can delete a cert they own, *unless* a site belonging to another owner (or a global admin site) still references it — in which case the handler returns `403 this certificate is in use by another user's site — ask an admin to delete it`. The new `models.CertificateInUseByOthers(db, certID, excludeOwnerID)` helper drives the check.
- **Cert dropdown on proxy-host / redirection / raw-route forms is scoped to the viewer.** A user-role account picking a cert from the TLS dropdown now only sees their own uploads + global certs. The form never surfaces another user's private TLS material. Sync paths (`syncCaddy`, cert-expiry notifier background job) keep using the unscoped `models.ListCertificates` so the Caddy config is still built from every cert on the server.

### Fixed
- **Missing `+ New` button for user-role accounts on `/certificates`.** Reported from a live screenshot (`richard@joe.coffee`, role = `user`) showing the Actions column as em-dash placeholders and no New button in the header. The old template gated both on `{{if eq .User.Role "admin"}}`. v2.7.2 switches the header button to `{{if ne .User.Role "view"}}` and the per-row Edit/Delete buttons to the precomputed `.CanEdit` predicate, which is true for admin on any row and for user-role on their own rows only.

### Implementation notes
- **New helper `Server.certListForRequest(r)`.** Nine dropdown callsites across `newProxyHost` / `editProxyHost` / `newRedirectionHost` / `editRedirectionHost` / `newRawRoute` / `editRawRoute` / `renderRawRouteFormError` / `renderRedirectionHostFormError` / `renderProxyHostFormError` all ran the same `ListCertificates(db, currentServerID)` boilerplate. v2.7.2 consolidates to `s.certListForRequest(r)` which internally reads `currentUser` + `RoleAdmin` and calls `ListCertificatesForUser`. Keeps the dropdown behaviour consistent across every form — future form additions only need to pick the right helper.
- **`ListCertificatesForUser(db, serverID, viewerID, isAdmin)` mirrors the `ListProxyHosts` signature.** Admin path does a `LEFT JOIN users` to populate `OwnerEmail` for the Owner column; non-admin path skips the JOIN entirely (there's no column to populate and we shouldn't surface other users' emails to a user-role account anyway) and filters by `owner_id IS NULL OR owner_id = viewerID`.
- **`certView.CanEdit` is precomputed server-side, not re-derived in the template.** The template was already comparing `.User.Role` on every row; the ownership check adds `viewer.ID == row.OwnerID.Int64`. Doing that per-row in the Go code keeps the template readable (`{{if .CanEdit}}` vs. a three-term `{{if or … …}}`) and the predicate is the same one the server-side route handler uses, so they can't drift.
- **Delete handler keeps its inline role/ownership check.** The route is now in the `requireWrite` group which only filters the `view` role, so the handler itself is the single enforcement point for "can this user delete this specific cert". The handler logic is: admin → always OK; global cert → admin only; owned cert → uploader only, and only when no cross-owner references remain. Viewers don't reach the handler.

### Docker
- Published as `applegater/caddyui:v2.7.2` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`).

---

## [2.7.1] — 2026-04-24 · Analytics toggle fix, per-server filter, form layout polish

### Fixed
- **Enabling visitor analytics silently did nothing on a fresh Caddy config.** Two bugs compounded so Settings → Analytics reported "enabled" while Caddy was never actually shipping logs to CaddyUI. Both hit first-time installs and nobody who'd toggled it on then off on a Caddy that had already had any logger configured. Tracked down from a log line buried in `docker logs caddyui` that said `install access-log logger: caddy POST /config/logging/logs/caddyui_access status 500: {"error":"invalid traversal path at: config/logging/logs"}`.
  - **Bug 1 — checkbox value ignored on save.** `postSettings` read `analytics_enabled` via `r.FormValue()` which returns only the *first* value for a key. The form uses the standard hidden-input + checkbox pair (`<input type=hidden name=analytics_enabled value=0>` then `<input type=checkbox name=analytics_enabled value=1>`) so that unchecking posts a value, and the hidden `"0"` always came first in tree order. Every save stored `0`, the toggle always reverted. Fixed by scanning `r.PostForm["analytics_enabled"]` for `"1"` instead of relying on `FormValue`. Same scan was wrong on `smtp_skip_verify` and `cf_proxied` — fixed in the same patch; both had been silently broken since the toggle was introduced, admins just hadn't noticed because the visible side-effect was subtler.
  - **Bug 2 — Caddy admin-API rejected the PUT when `logging` didn't exist.** `EnableAccessLogs` ran `PUT /config/logging/logs/caddyui_access` which only works if the parent `logging.logs` map already exists. On a fresh Caddy boot the `logging` key is null, so the call returned `500 {"error":"invalid traversal path at: config/logging/logs"}` and no logger was installed. `EnableAccessLogs` now detects missing-parent phrasings via the shared `isCaddyMissingPathErr` predicate and falls back to `PUT /config/logging` with `{"logs": {"caddyui_access": …}}`. Fetches current config first so any other loggers the admin had (via Caddyfile or a prior patch) survive the bootstrap PUT.
  - **Same missing-parent error was breaking disable too.** The symmetric `DELETE /config/logging/logs/caddyui_access` returned the same "invalid traversal path" string when called on a Caddy with no logging key at all (fresh instance, toggle never enabled, user hits Save with the toggle off). `deletePathIgnoreMissing` now treats it as idempotent success alongside `"not found"` and `"unknown"`.

### Added
- **Per-server filter on `/analytics`.** New inline `<select>` appears in the page header when more than one Caddy server is registered; picks drive `?server=<id>` on the URL and narrow every card — totals, top-hosts table, 24-hour sparkline, status-mix pie. Admins with a fleet of 5+ servers can now focus on one box at a time without changing their global CurrentServer selection (the top-nav picker is deliberately untouched — this one is scoped to the analytics page only). `/analytics` with no filter still runs the fleet-wide hot path; scoped mode uses the same per-host loop non-admin users already go through. Subtitle copy switches from "every host this fleet routes" to "hosts routed by the selected server" when a scope is active.
- **`scopedHostsForAnalytics(u, serverID)` in `internal/server/analytics.go`.** Factored out from the old `userAllowedHosts` thin wrapper. Admin + `serverID=0` returns nil (no filter, hot path); admin + specific-server returns every host the selected server routes; non-admin intersects ownership with the server scope. Hosts are lowercased + deduped so downstream IN-clauses never see case variance.

### Changed
- **Managed DNS moved near the top of the proxy-host form.** Previously buried after IP Allowlist / Extra Upstreams / Basic Auth, which meant users who wanted to set up DNS for a new host had to scroll through five unrelated sections first. Now sits directly below Options, right after the Domain names field it depends on. Same `<details>` collapse, same auto-open-on-edit behaviour, same DOM IDs — zero JS changes, existing zone-loader + collision-checker JS attaches unchanged.
- **TLS Certificate collapsed into a `<details>` on all three route forms.** Proxy host, redirection host, and raw route forms all had TLS Certificate expanded by default even though most users want the Auto (Let's Encrypt) default. The dropdown now hides inside a `TLS Certificate (optional, defaults to auto Let's Encrypt)` summary that auto-opens on edit only when a non-default certificate is already bound. Consistent with Managed DNS / Advanced config / IP Allowlist / Extra Upstreams.

### Implementation notes
- **`isCaddyMissingPathErr` in `accesslog.go` is the single source of truth.** Both `EnableAccessLogs` (bootstrap-the-parent fallback) and `deletePathIgnoreMissing` (idempotent-success) funnel through it. Recognises three observed phrasings across Caddy versions — `"config path not found"` (modern 404), `"unknown key"` (older releases), `"invalid traversal path at: <path>"` (null parent). Keeping the predicate shared means future Caddy error-string changes can't desync the two paths.
- **Scoped-analytics flag is `allowedHosts != nil`, not `isAdmin`.** The old branches keyed on `isAdmin`, which conflated two independent axes: "does this user have visibility everywhere" and "are we filtering the result set". After v2.7.1 admin-with-filter takes the same per-host summation path non-admins take; only admin+unscoped hits the single-query hot path. Empty non-nil slice (admin picks a server with zero routes) returns all-zero totals rather than all-fleet, which is the correct semantics.
- **Hidden+checkbox pattern is in the HTML5 spec and the bug is in `FormValue` not the template.** Keeping the hidden `0` input is necessary for "unchecking means submit a value" — without it, an unchecked checkbox submits nothing and the server can't distinguish "user unchecked" from "user didn't touch the form". The bug was on our side reading via `FormValue` which returns only the first value. Scanning `PostForm[key]` is correct and handles any order of the two inputs.
- **Bootstrap PUT preserves existing loggers.** When `EnableAccessLogs` falls back to `PUT /config/logging`, it fetches the current config and merges any existing `logging.logs.*` entries other than `caddyui_access` into the new tree. The null-parent case never has anything to preserve (by definition), but the non-null case path is identical so the call is idempotent either way — repeat enables can't trample admin-configured loggers.

### Docker
- Published as `applegater/caddyui:v2.7.1` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`).

---

## [2.7.0] — 2026-04-24 · Visitor analytics, reCAPTCHA v3 fix, RBAC UI hardening

### Added
- **Privacy-light visitor analytics built from Caddy's access logs.** New `/analytics` overview page — "Live now" (5-minute distinct IPs), today's visitors + views, last-7-day totals, an HTTP-status mix pill, a per-host top-table (click a row to drill down), a 24-hour 1-hour-bucket sparkline, and an admin-only ingest-pipeline health card (connection count, events, excluded, errors, last-event relative time). Per-host drill-down at `/analytics/{host}` — window selector (24 hours / 7 days / 30 days), 4-up summary cards including a success-rate computation (`(2xx+3xx)/total`), bar chart in the chosen window, Top paths and Top visitors side-by-side tables with per-row bars, and a stacked HTTP-status breakdown bar. Admins see every host the fleet routes; non-admin users only see hosts they own (union of their proxy hosts and raw routes across every Caddy server in the DB — analytics is intentionally cross-server).
- **Settings → Analytics card** (jump-to anchor `#analytics`) — on/off toggle, ingest-target input with the `caddyui:9019` default shown as a placeholder, exclude-IPs textarea (one IP or CIDR per line, or comma-separated), plus live ingest metrics. Saving the form re-applies Caddy's logger config via the admin API; disabling removes the `caddyui_access` logger and the per-server `default_logger_name` pointers.
- **Analytics ingest listener in `internal/analytics/ingest.go`** — TCP NDJSON, binds `:9019` by default (override via `CADDYUI_INGEST_LISTEN`), one JSON object per line with a 64 KB `bufio.Scanner` ceiling, graceful shutdown via `ctx` + `WaitGroup` for in-flight connections. Parses Caddy's access-log schema — `request.host` / `request.uri` (query-string stripped, URI capped at 2 KB) / `request.method` / `request.remote_ip` (port stripped) / `request.headers.User-Agent` (capped at 512 bytes) / `status` / `size` / `duration` / `ts`. Excluded IPs (parsed with `net.ParseCIDR` + `net.ParseIP`, mixed is fine) drop before the DB insert. Atomic counters (`sync/atomic`) for Connections / Events / Excluded / Errors / LastEventAt so the Settings handler can display live stats without a lock.
- **Caddy admin-API client `internal/caddy/accesslog.go`** — `EnableAccessLogs(target)` PUTs `/config/logging/logs/caddyui_access` with a `{"writer":{"output":"net","address":"<target>"},"encoder":{"format":"json"}}` block and loops every HTTP server setting `default_logger_name: caddyui_access`. `DisableAccessLogs()` DELETEs the logger and each server's logs config, treating 404 / "not found" as success so idempotent disable from a clean state doesn't error.
- **DB tables `access_events` + indexes** — stored as unix seconds (`ts INTEGER`), single-writer pool (SQLite `pool=1`) safely handles >1 000 inserts/sec, covering index on `(ts)` for time-window scans plus a composite `(host, ts)` index for per-host drill-downs. `PruneAccessEvents(cutoff)` runs daily from `pruneAccessLoop` — keeps 30 days by default, one indexed DELETE.
- **Template helpers for chart math** — `mulDivInt`, `subInt`, `addInt`, `fmtRel` in the `parseTemplates` funcMap. `mulDivInt` gates on divide-by-zero (returns 0), `fmtRel` renders `30s` / `5m` / `2h` / `3d` / `2026-04-24` depending on interval size, handles future times ("in 2m", from clock skew) and zero values ("never"). Registered so analytics.html / analytics_host.html can compute SVG bar heights and humanize last-seen timestamps without a frontend toolchain.
- **Sidebar footer credits** — copyright notice, GitHub repo link, and license link tucked under the version string in the left-nav footer. One line of tiny ink-400 text; matches what users expected to find there when looking for "where's the project home?".

### Fixed
- **reCAPTCHA v3 "Security check failed" on login / TOTP / new-user forms.** Google's `grecaptcha.execute()` rejects action names containing anything other than alphanumerics and `/`; `login-form`, `totp-form`, and `new-user-form` all contained a hyphen and were getting rejected client-side with a vague error that bubbled up as the server's "no token in form" rejection. `web/templates/layout.html` now sanitizes the action name with `/[^a-zA-Z0-9\/]/g` before calling `grecaptcha.execute()` and falls back to `'submit'` if the result is empty. Same template also gained: pre-fetch of the token on page load via a `whenReady` poll (no more "checkbox appears to be the last thing that loaded"), `setInterval` refresh every 90 seconds so the 2-minute token TTL doesn't lapse while the user types their password, a submit-handler guard that refuses empty-token submits with an inline red error, and `describeErr()` to stringify Google's rejection object so the diagnostic says "Google rejected the request" instead of `[object Object]`. Server-side `internal/server/captcha.go` logs the posted form keys (filtering out password / TOTP code) plus user-agent + remote IP on empty-token rejects, so future regressions are one log line away from root cause.
- **Non-admins could see and attempt cert create / edit.** `/certificates/new` and `/certificates/{id}/edit` now require admin role at the handler level (previously anyone logged in could GET them and submit); the `+New certificate` and per-row `Edit` / `Delete` buttons are hidden on `certificates.html` for non-admins so the UI matches the backend. Matches the pattern already used on servers, users, and settings.
- **users.html role badge mislabelled a `user` role as `view`.** The template's switch block had `{{else if eq .Role "user"}}viewer-green pill{{end}}` instead of `{{else if eq .Role "view"}}…{{end}}`. Real `view`-role users showed as "viewer" (correct text, wrong CSS key) and `user`-role rows fell through to the default admin-red. Role strings in the DB are one of `admin` / `user` / `view`, so the branch was plain wrong. Fixed in `web/templates/users.html`.
- **"Switch server" link cleaned up; profile moved to the top bar.** The sidebar's legacy "Switch server" dropdown duplicated the server picker already in the top bar, so it's removed. The profile block (logged-in email + sign-out) relocated to the top bar so the sidebar is strictly navigation; matches the visual hierarchy modern admin UIs use.
- **Dashboard system-stats cards hidden from `user` / `view` roles.** Non-admins don't have permission to hit `/api/stats` anyway (it returns host CPU/memory stats about the CaddyUI container's host), but the cards were still rendered in the template — they just showed "Loading…" forever for non-admins. `dashboard.html` now wraps the three system cards in `{{if .IsAdmin}}…{{end}}` so they disappear cleanly for lower roles.

### Implementation notes
- **Analytics writes stay single-threaded against the SQLite pool.** The ingest goroutine calls `InsertAccessEvent` per request; SQLite's 1 000+ inserts/sec ceiling is well over the <100 rps a home/SMB Caddy typically sees. If that ever changes, the next step is a 1 000-event buffered channel + batching transaction rather than multi-writer Go + SQLite, because WAL mode on SQLite still funnels writes through a single lock.
- **Host scoping preserves privacy.** Non-admin analytics queries aggregate over the user's owned hosts in Go rather than SQL, because a user with 20 owned hosts would otherwise need a 20-way `IN (…)` clause on every card. Admin queries stay single-round-trip. `liveVisitorsAcrossHosts` is the exception — it has to union distinct IPs across owned hosts so an IP visiting two hosts isn't double-counted, and that's a single query with IN(…).
- **404 (not 403) on per-host analytics the user doesn't own.** Leaking "this host exists but you can't see it" would let a compromised user account enumerate other users' sites — so non-admins who GET `/analytics/otherhost.com` get the same "not found" they'd get for a host that genuinely has no events. Consistent with the proxy-host / raw-route list pages' ownership scoping.
- **Ingest filter changes take effect immediately.** `applyAnalyticsToggle` pushes the parsed exclude list to the live `*analytics.Ingest` *before* calling `EnableAccessLogs` / `DisableAccessLogs`, so even when the toggle is off, a future re-enable picks up whatever the admin configured in the meantime. No restart needed when an admin adds their home LAN to the exclude list.
- **TCP ingest listener exposed on `:9019` inside the container only.** The `docker-compose.yml` in the README doesn't bind a host port for it — the Caddy container connects via the shared Docker network using the service name `caddyui`. Admins on host-network deployments override `analytics_ingest_target` in Settings to `host.docker.internal:9019` or the LAN IP, and CaddyUI's `ingest.Start` binds the same port regardless.
- **Access-log schema we parse is conservative.** We care about `request.{host,uri,method,remote_ip,headers.User-Agent}`, `status`, `size`, `duration`, and `ts`. Everything else in Caddy's rich access-log format is ignored — no cookies, no request body, no TLS handshake metadata — because storing it would bloat the DB and risk leaking secrets (session IDs, auth tokens) in URL params. The URI's query string is stripped at ingest for the same reason.
- **Go `html/template` can't arithmetic, so we ship four helpers, not Sprig.** `mulDivInt`, `subInt`, `addInt` cover the three operations SVG bar-chart rendering needs. `fmtRel` is the one that'd otherwise push us to a CSS library — human-readable intervals don't fit cleanly into `time.Duration.String()`.
- **reCAPTCHA v3 only, not v2.** The layout-template widget writes a `<script src="https://www.google.com/recaptcha/api.js?render=SITE_KEY">` tag and calls `grecaptcha.execute(SITE_KEY, {action: SANITIZED})` — no checkbox, no image challenge. If Google ever ships a v4 with different rules, `describeErr()` will surface the breakage in the UI instead of silently rejecting every login.

### Documentation
- Settings → Analytics card ships with inline help text explaining the ingest target default, host-network override, the fact that changes take effect immediately (no Caddy reload needed), and the 30-day retention window.
- Top of `/analytics` clarifies the scope difference for admins vs non-admins ("You're seeing every host this fleet routes" / "You're seeing the hosts you own").
- Empty-state on the top-hosts table differs by role + enabled-state — an admin with analytics disabled sees "Enable access log forwarding in Settings → Analytics", an admin with it enabled sees "Waiting for Caddy to ship its first access log entry", a non-admin sees "No traffic has been recorded for the hosts you own yet".

### Docker
- Published as `applegater/caddyui:v2.7.0` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`, SBOM + provenance, scratch base, non-root UID 10001).

---

## [2.5.11] — 2026-04-24 · XSS sinks in zone-picker error paths hardened

### Security
- **CodeQL flagged two "Exception text reinterpreted as HTML" findings; both fixed, plus two sibling sinks it hadn't seen yet.** `web/templates/proxy_host_form.html` (line 403) and `web/templates/raw_route_form.html` (line 337) each caught a `.catch(e) { zoneSel.innerHTML = '…' + e.message + '…' }` pattern in the DNS zone-picker dropdown. If a malicious `/api/dns-zones` response, a provider-side error string, or a MITM on the provider's HTTPS connection ever produced an error message containing raw HTML, string-concatenating it into `innerHTML` would let that HTML execute in an authenticated admin's browser. Real-world reachable? Only through a compromised DNS provider API or a MITM on the HTTPS connection to it — both unlikely in normal deployments — but the sink is an XSS sink regardless. The `data.error` branch two lines up had the same shape and got the same fix even though CodeQL hadn't flagged it yet, and likewise for the "Select a provider first" placeholder which built an `<option>` via concatenation out of habit.

### Implementation notes
- Swapped `zoneSel.innerHTML = '<option value="">' + text + '</option>'` for `zoneSel.replaceChildren(new Option(text, ''))`. `new Option(text, value)` sets the displayed text as a real DOM text node (textContent), never as HTML, so user-supplied strings can't break out of the tag. Same fix applied to all four call sites per form file — loading placeholder, server-error branch, fetch-catch, and no-provider placeholder — so the pattern is uniform across both templates.
- `replaceChildren()` is baseline-supported in every browser since 2020, same era as the `fetch` / Promise / arrow-function set CaddyUI already relies on; no polyfill needed.
- No behaviour change for users. The dropdown still shows "Loading zones…" / "Error: X" / "Failed to load zones: Y" / "Select a provider first" in the same visual form. The only difference is the text can no longer be interpreted as markup.
- CodeQL alerts #7 and #8 should auto-close on the next scan after this commit lands on `main`.

### Documentation
- Added `docs/adguard-home-setup.md` — a 9-step runbook for the AdGuard Home + Caddy encrypted-DNS recipe from the v2.5.10 blog post. Covers Cloudflare DNS records, Caddy wildcard cert via paste-import, freeing port 53 from `systemd-resolved` (the single biggest gotcha on fresh Linux hosts), Portainer stack deploy with the actual working YAML, first-run wizard, the AdGuardHome.yaml TLS block with a cert-share mount, endpoint tests for DoH/DoT/DoQ, per-protocol ClientID setup, and a monthly cron to pick up renewed certs. Reproducible end-to-end by anyone with a Cloudflare-managed domain and Portainer.

### Docker
- Published as `applegater/caddyui:v2.5.11` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`, SBOM + provenance, scratch base, non-root UID 10001).

---

## [2.5.10] — 2026-04-23 · Edit-path Managed DNS now reacts to alias-only Domains changes

### Fixed
- **Adding or removing an alias on an existing proxy host or advanced route now actually provisions / removes the matching A record.** v2.5.9 fixed the *create* path and the server-IP *retarget* path to iterate every hostname, but the user-initiated *update* paths at `updateProxyHost` and `updateRawRoute` still detected "did the hostname change?" by comparing only `dns.FirstDomain(old.Domains)` vs `dns.FirstDomain(p.Domains)` (proxy) and `firstRawRouteHost(old.JSONData)` vs `firstRawRouteHost(rr.JSONData)` (raw). If the user kept the primary and just tacked on `try.example.com` as an alias, `domainChanged` / `fqdnChanged` was false, so `needCreate` was false, and no record was ever created for the new alias — the browser then got NXDOMAIN (which Chrome surfaces as `DNS_PROBE_FINISHED_BAD_SECURE_CONFIG` when Secure DNS / DoH is on, because the upstream resolver's DNSSEC-signed "no such name" reply can't be validated against the parent zone's wildcard expectation). The comparison is now `!slices.Equal(old.DomainList(), p.DomainList())` for proxy hosts and `!slices.Equal(rawRouteHosts(*old), rawRouteHosts(*rr))` for raw routes — any addition, removal, rename, or reorder triggers the delete-all-then-create-all cycle that `dnsCreateRecord` / `dnsCreateRecordForRaw` have done since v2.5.9. Matches the same behaviour the server-IP retargeter already took in `dnsUpdateAllRecords`, so all three mutation paths (create, edit, retarget) now agree on "every hostname in the list gets an A record."

### Implementation notes
- Adds `"slices"` to the `internal/server/server.go` import set (stdlib, no `go.mod` change). `slices.Equal` does element-wise comparison on the trimmed + de-empty-filtered output of `DomainList()` / `rawRouteHosts()`, so whitespace-only differences between saves don't trigger spurious retargets — only genuine set or order changes do.
- Order-sensitive comparison means a pure reorder of an otherwise-identical Domains list counts as a change and causes a retarget. Rare enough in practice (users don't usually rearrange aliases for fun) and the flutter is the same couple of seconds the IP retargeter already accepts, so not worth the extra code to sort-and-compare.
- Updates the stale docstring on `dns.FirstDomain` — the v2.3.0-era "DNS records are only ever created for the first domain — the rest are aliases handled by Caddy at the proxy level" was already wrong after v2.5.9; the comment now points readers at `ProxyHost.DomainList()` for DNS lifecycle and reserves `FirstDomain` for UI/probe use.
- No schema change, no migration. Existing rows keep whatever single-ID or comma-ID string they have in `dns_record_id`; the next save on a row with a stale alias list self-heals to the full multi-record state.

### Docker
- Published as `applegater/caddyui:v2.5.10` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`, SBOM + provenance, scratch base, non-root UID 10001)

---

## [2.5.9] — 2026-04-23 · Managed DNS creates a record per hostname, not just the first

### Fixed
- **Multi-hostname proxy hosts and advanced routes now get a DNS record for every hostname.** Previously, `dnsCreateRecord` used `dns.FirstDomain(p.Domains)` and `dnsCreateRecordForRaw` used `firstRawRouteHost(rr.JSONData)`, so a row declaring `example.com, *.example.com` (or any alias list) would only ever get an A record for `example.com` — the wildcard / aliases got silently skipped, leaving clients that resolved them with no DNS pointing at the origin. The create paths now iterate every hostname in `ProxyHost.DomainList()` / `rawRouteHosts()`, call `dnsCreateRecordForFQDN` per host, and persist the resulting record IDs as a comma-separated string in the existing `dns_record_id` column. Cloudflare (and every other provider in the registry) accepts `*.foo` as a valid record name, so wildcards provision natively with no provider-specific branching.

### Implementation notes
- **Schema-free change.** The `dns_record_id` column stays `TEXT NOT NULL DEFAULT ''`. A single-ID row (`"abc123"`) and a multi-ID row (`"abc123,def456"`) both parse through the same `splitDNSRecordIDs()` helper, so there is zero DB migration — upgrades from any v2.x apply with just the binary swap.
- **`dnsDeleteRecord` now splits + loops internally.** All 6 call sites (proxy-host create/update/delete, raw-route create/update/delete) keep passing the raw `DNSRecordID` column value; the helper handles single-ID and comma-separated equally. Allow-list check stays at the top — refusing zone-level deletion still blocks every record in that zone, symmetric with the create path.
- **Retarget self-heals pre-v2.5.9 rows.** `dnsUpdateAllRecords` now takes `fqdns []string` instead of a single FQDN, deletes every old record, and creates one fresh record per current hostname. An existing multi-domain row whose DB only has the first hostname's record ID will, on first retarget, end up with records for ALL its hostnames — the missing-alias records get provisioned automatically. No manual backfill needed.
- **Existing rows not touched until edited or retargeted.** This is a fix, not a migration. A row that's never edited after the upgrade keeps its single-record state. The first time a user hits Save on that row (triggering the `needDelete` → recreate path) or retargets the server IP, it heals to full multi-record coverage.
- **Templates left as-is for now.** `proxy_host_form.html`, `proxy_host_deploying.html`, `raw_route_form.html`, `raw_route_deploying.html` all render `{{.DNSRecordID}}` directly — for multi-ID rows this shows a comma-separated list like `abc123,def456`. Cosmetic only; functionality is unchanged. A future minor can render pill chips per record.

### Docker
- Published as `applegater/caddyui:v2.5.9` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`, SBOM + provenance, scratch base, non-root UID 10001)

---

## [2.5.8] — 2026-04-23 · Caddyfile paste-import now captures per-site TLS automation policies

### Fixed
- **Pasted `tls { dns <provider> ... }` directives are no longer dropped on import.** Previously, the Caddyfile paste-importer at `/caddyfile-import` only extracted `apps.http.servers.*.routes[]` from Caddy's `/adapt` output and ignored `apps.tls.automation.policies[]`. That meant a site block carrying a DNS-01 challenge config (or any per-site custom issuer) would have its routes saved and pushed to Caddy, but the automation policy — the piece that tells Caddy *how* to get the cert — never reached the live config. Caddy would then fall back to the default HTTP-01 challenge and fail for any host that wasn't reachable on `:80`, or issue via ZeroSSL fallback, or just sit retrying. The importer now extracts those policies too, merges them into live `apps.tls.automation` deduped by subject (so existing per-host policies and hand-set catch-alls are preserved), and POSTs the merged object back so DNS-01 providers baked into the Caddy binary (like the Cloudflare module in `Dockerfile.caddy`) actually get used. Applies to `/caddyfile-import`; the per-raw-route form's `adaptRawRouteCaddyfile` path has the same underlying pattern and is unchanged in this release — users authoring one route at a time should either use the form's dedicated DNS provider fields or push the policy via `curl http://caddy:2019/config/apps/tls/automation`.

### Implementation notes
- New helpers in `internal/server/server.go`: `extractAdaptedAutomationPolicies(cfg)` mirrors `extractAdaptedRoutes` but reads `apps.tls.automation.policies[]`; `mergeAutomationPolicies(existing, incoming)` strips subjects already covered by an existing policy and prepends the rest (Caddy scans policies in declaration order — more-specific ones must come first).
- `pushAutomationPolicies(r, incoming)` fetches the live config, merges, and writes the full `automation` object back via `PUT /config/apps/tls/automation`. Replacing the whole object (not just `.policies`) preserves other fields like `on_demand`, `renew_interval`, and `ocsp_interval`.
- Policy push is best-effort — a failure is logged but does not roll back the route import, since the routes themselves are already saved to the DB and in Caddy's live config. Users who see ACME fail after import should check `docker logs caddyui` for `automation-policy push failed`.

### Docker
- Published as `applegater/caddyui:v2.5.8` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`, SBOM + provenance, scratch base, non-root UID 10001)

---

## [2.5.7] — 2026-04-23 · Explicit Edit button next to Delete on list pages

### Changed
- **Edit button restored next to Delete** on proxy hosts, advanced (raw) routes, and redirection hosts — both the desktop table's Actions column and the mobile card footer. v2.4 had removed it in favour of a small pencil icon next to each domain pill, on the theory that the pencil served the same role with less visual noise. In practice multiple users kept looking for an explicit "Edit" action pair'd with "Delete" and weren't noticing the pencil, so the labelled button is back alongside the pencil (both navigate to the same `/edit` URL — the pencil lets you edit a specific domain variant from a multi-domain host, while the Edit button is the obvious big-target affordance). Affects `proxy_hosts.html`, `raw_routes.html`, and `redirection_hosts.html`.

### Docker
- Published as `applegater/caddyui:v2.5.7` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`, SBOM + provenance, scratch base, non-root UID 10001)

---

## [2.5.6] — 2026-04-23 · Managed DNS for advanced routes + safer collision handling

### Added
- **Managed DNS on advanced (raw) routes.** The provider + zone picker that proxy hosts have had since v2.3.0 is now on the advanced-route form too, so saving a raw route whose JSON or Caddyfile source points at `example.com` auto-creates the A record in the same transaction instead of leaving you to go make it by hand in your provider's console. Mirrors the proxy-host flow end-to-end: create on save, retarget on FQDN / server-IP / zone change, delete on row delete, participates in the bulk "retarget all records" admin action, and appears in the `/api/dns-zones/check-record` collision probe. The deploying page also renders the new "DNS record created in &lt;provider&gt;" checkpoint when an advanced route carries a managed record.
- **Advanced-route FQDN detection reads both sources.** The client-side zone auto-suffix matcher pulls the domain from either the JSON `match[].host[0]` or the Caddyfile source site-block header (whichever is filled), so the suggestion works regardless of whether you're authoring raw JSON or pasting a Caddyfile snippet.

### Changed
- **DNS record collision no longer offers an "Override (delete & recreate)" button.** When the provider zone already has an A record at the FQDN you're saving, CaddyUI now just shows an amber warning with the existing record's content and tells you to delete it manually in your provider's console before saving. Rationale: on shared zones the override path could silently wipe out an A record belonging to an unrelated service (mail host, separate box, someone else's subdomain in the same account), and there was no way to undo it from the UI. Manual-delete-first is a couple extra clicks but makes it impossible for CaddyUI to destroy a record it didn't create. Applies to both the proxy-host form and the new advanced-route form.

### Implementation notes
- New columns on `raw_routes`: `dns_provider`, `dns_zone_id`, `dns_zone_name`, `dns_record_id` — each added with `ALTER TABLE ... ADD COLUMN ... NOT NULL DEFAULT ''` via the existing `columnExists()` idempotent-migration helper, so upgrades from v2.5.5 (or any earlier 2.x) apply cleanly.
- `dnsCreateRecord(serverID, hostID, *ProxyHost)` refactored into a shared `dnsCreateRecordForFQDN(serverID, provider, zoneID, zoneName, fqdn) (recordID, zoneName)` core plus thin type-specific wrappers (`dnsCreateRecord` for proxy hosts, `dnsCreateRecordForRaw` for raw routes). Same allow-list / credentials / server-IP resolution logic for both; only the persistence target differs.
- `dnsUpdateAllRecords` (the admin "retarget every managed record after changing server IP" action) now iterates both tables via a closure-based per-row worker — `retarget(kind, rowID, provider, zoneID, zoneName, recordID, fqdn, persist)` — so raw-route records get retargeted alongside proxy hosts in the same pass.
- `dnsOverrideExistingRecord` and the `override_dns` form field are gone entirely. The `/api/dns-zones/check-record` endpoint still returns the collision payload; only the UI that consumed it changed. Any lingering `override_dns=1` on an inbound form is silently ignored — no 400s on old bookmarks.

### Docker
- Published as `applegater/caddyui:v2.5.6` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`, SBOM + provenance, scratch base, non-root UID 10001)

---

## [2.5.5] — 2026-04-23 · Cloudflare-proxied cert check + deploying page for advanced routes

### Added
- **Deploying checklist now runs on advanced (raw) routes too.** Saving or editing an advanced route that has a host matcher (`match[].host[]` in its JSON) now redirects to a **`/raw-routes/{id}/deploying`** page with the same live checklist proxy hosts get — DNS propagation via Cloudflare DoH, HTTPS cert verified via a full TLS handshake with system-trust validation. Path-only / port-only routes (no hostname to probe) skip the page and bounce straight to the list like before. New read-only endpoint: `GET /api/raw-routes/{id}/deploy-status`.
- **Cloudflare-proxied cert check** (`proxied: true` on proxy hosts; auto-detected on raw routes). The cert probe now dials a resolved Cloudflare edge IP directly with `SNI = fqdn` instead of trying to reach Caddy's origin internally. For orange-cloud domains the user's browser sees CF's Universal SSL cert on the edge, not Caddy's origin cert — and the origin cert might legitimately be self-signed (CF Flexible SSL) or a staging cert, so checking it would false-negative the whole step. This also keeps the probe off the WAN hairpin entirely: CF edge IPs are always outside the LAN, so nothing loops back.

### Implementation notes
- New helper `firstRawRouteHost(jsonData)` pulls the first hostname out of a raw route's JSON `match[].host[]` array. Defensive against shape drift — returns "" when the JSON doesn't match the canonical Caddy route shape, which lets the save path fall through to the old "redirect to list" behaviour rather than erroring out on a malformed blob.
- Raw routes don't carry an explicit `proxied` flag (that's a proxy-host setting tied to a DNS provider), so the raw-route deploy-status handler **auto-detects** Cloudflare edge IPs from the DoH resolved IPs via a small `looksLikeCloudflareEdge()` check against the published CF v4 CIDR ranges. Embedded in-binary rather than fetched from `cloudflare.com/ips-v4` on every poll — one less network dependency on the hot path. The ranges only drift a couple times a year and a stale entry here is harmless (proxied-but-treated-as-direct just uses the original dial-caddy-internally path, which still works because CF sends traffic through to origin eventually).
- `tlsHandshakeOK` signature changed from `(serverID, fqdn)` to `(serverID, fqdn, proxied, resolvedIPs)`. Internal-only helper so no compat story needed; the proxy-host handler passes `resp["proxied"]` + `resp["resolved_ips"]` straight through.

### Docker
- Published as `applegater/caddyui:v2.5.5` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`, SBOM + provenance, scratch base, non-root UID 10001)

---

## [2.5.4] — 2026-04-23 · Deploying-page cert check works behind hairpin-NAT-less routers

### Fixed
- **HTTPS certificate step on the deploying page now goes green on self-hosted setups behind consumer routers.** v2.5.2 / v2.5.3 checked cert readiness by performing a TLS handshake against `fqdn:443` from inside the caddyui container. On most prosumer / small-business setups the container resolves the public fqdn to the server's WAN IP and dials *out*, but the router doesn't hairpin WAN traffic back to the LAN — so the handshake times out even when the cert is fully issued and the site works for real users on the real internet. The page would sit on "⏳ Obtaining certificate…" the whole 120 s, time out, and dump you back to the proxy host list with an amber banner — and then clicking the domain would load it instantly over HTTPS, making the banner look wrong.
- Cert check now dials the Caddy server by its **admin-URL hostname** (the docker service name `caddy` for the primary, or the admin host for remote servers) and sends SNI = the proxy host's fqdn. This bypasses public DNS + WAN hairpin entirely, so the handshake either succeeds with the real cert (if Caddy has issued it) or fails fast (if it's still on the internal self-signed fallback). System trust verification is still on, so a staging-CA or expired cert correctly reports not-ready.

### Changed
- **"Still deploying after 2 minutes" banner text** softened to **"Still verifying after 2 minutes — the site may already be live. Opening the host list; click the domain to test it directly."** Cert-probe timeouts are often network-layer quirks (CGNAT, IPv6 vs IPv4 mismatch, restrictive egress) rather than actual deployment failures, so the banner now tells the user to try the site rather than implying something's broken.

### Implementation notes
- New helper `caddyDialHost(serverID)` parses the Caddy server's admin URL and returns its hostname. Unix-socket admin URLs (`unix://` scheme) return empty so the caller falls back to the public fqdn — dialling `:443` doesn't make sense over a unix socket. Works unchanged for remote-server setups where admin URLs are `http://10.x.x.x:2019` or `https://caddy.example.internal:2019`.
- This is still a **verification** step, not a reachability test. The dial only tests "has Caddy loaded a valid cert for this SNI?" — it intentionally doesn't speak HTTP afterwards. If the origin service behind Caddy is down, cert check still reports green; that's fine, the user has an explicit origin-health view elsewhere.

### Docker
- Published as `applegater/caddyui:v2.5.4` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`, SBOM + provenance, scratch base, non-root UID 10001)

---

## [2.5.3] — 2026-04-22 · Deploying-page expected-IP fix for multi-server setups

### Fixed
- **Deploying page now compares against the right server IP.** The v2.5.2 "deploying" checklist read `host.ServerID` from a `GetProxyHost` result, but `proxyHostBaseCols` (the shared SELECT list) had never included `ph.server_id` — so `ServerID` came back as `0` on every read, and `serverIPFor(0)` fell through to the legacy global `server_public_ip` setting. On single-server installs that global happened to be correct, so nobody noticed; on multi-server setups the page would show e.g. `Got 50.191.208.172 — waiting for '50.191.208.169'` even though the DNS record had been correctly written with `.172` via the same request's `currentServerID(r)`. Added `ph.server_id` to `proxyHostBaseCols` and scanned it into `ProxyHost.ServerID` in `scanProxyHost`, so every read now carries the host's server binding. Affects `GetProxyHost` + both `ListProxyHosts` variants — all three funnel through the shared scanner.

### Implementation notes
- The column has existed in the DB since v2.4.0 (`ALTER TABLE proxy_hosts ADD COLUMN server_id INTEGER NOT NULL DEFAULT 1` in `internal/db/db.go`), so no migration is needed — this was purely a SELECT / Scan oversight that v2.5.2 surfaced because it was the first read path that actually consumed `host.ServerID`.

### Docker
- Published as `applegater/caddyui:v2.5.3` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`, SBOM + provenance, scratch base, non-root UID 10001)

---

## [2.5.2] — 2026-04-22 · "Deploying…" page after save

### Added
- **Post-save "deploying" page** at `/proxy-hosts/{id}/deploying`. When you save a proxy host that created or changed a managed-DNS record, CaddyUI now parks you on a live checklist instead of dumping you back to the host list while DNS is still propagating. The checklist shows:
  1. ✅ Proxy host saved
  2. ✅ DNS record created in &lt;provider&gt;
  3. ⏳ **DNS propagating** — polls Cloudflare 1.1.1.1 via DNS-over-HTTPS every 3 seconds, verifies the A record resolves to your configured server public IP (or that *any* A record exists, for Cloudflare-proxied records)
  4. ⏳ **HTTPS certificate** — once DNS is live, does a real TLS handshake to `<fqdn>:443` with system-trust verification; goes green only when the public cert chain verifies. Skipped entirely when SSL is off on the host.
- **"Skip waiting"** button returns you to the host list immediately — the DNS record is already saved in your provider and Caddy's config, so closing the tab doesn't interrupt the deployment. You just lose the live progress view.
- **Hard 120-second timeout** before we give up and redirect back anyway, with an amber "still deploying — try again in a minute" toast. Propagation pathologies (slow recursive resolvers, CF edge lag) shouldn't trap you on the page forever.

### Changed
- **Create / edit of proxy hosts with Managed DNS now redirects to the deploying page** instead of straight to `/proxy-hosts`. Plain edits that don't touch DNS (renaming the upstream, toggling Basic Auth, etc.) still return to the list like before — the deploying page only shows when a record was actually created or changed.

### Implementation notes
- **DNS check** uses `https://cloudflare-dns.com/dns-query?type=A` (DoH) so we bypass the server's own recursive resolver and get what the public internet actually sees. 6-second HTTP timeout per poll so a slow upstream doesn't stall the UI.
- **Cert check** is a plain `tls.DialWithDialer(fqdn:443, &tls.Config{ServerName: fqdn})` with Go's default verification chain. No `InsecureSkipVerify`. A Caddy-internal self-signed fallback, an ACME-staging cert, or an expired cert all fail verification and correctly report not-ready.
- **Cloudflare-proxied records** (orange cloud) resolve to CF edge IPs rather than your origin, so for CF-proxied mode we relax the DNS check to "any A record present" and rely on the TLS handshake to test end-to-end reachability through CF.
- New API: `GET /api/proxy-hosts/{id}/deploy-status` returns `{fqdn, expected_ip, resolved_ips, ssl_enabled, proxied, dns_ready, cert_ready}`. Read-only and ownership-checked — non-admins can only poll their own hosts.

### Docker
- Published as `applegater/caddyui:v2.5.2` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`, SBOM + provenance, scratch base, non-root UID 10001)

---

## [2.5.1] — 2026-04-22 · Smarter Managed-DNS zone picker

### Fixed
- **Proxy-host Managed DNS now auto-picks the correct zone** based on the domain you're adding. Previously, creating a proxy host for `test.example.io` with a Cloudflare account that also contained an unrelated zone (e.g. `something-else.com`) would select whichever zone the Cloudflare API returned first — often the wrong one. The picker now does a **longest-suffix match** against the first domain in the host, so `test.richardapplegate.io` resolves to the `richardapplegate.io` zone even when `applegatecloud.com` is in the same account. Auto-matching only runs on fresh hosts and before the user has manually touched the zone dropdown — any deliberate choice you make is kept.

### Added
- **"Domain doesn't match the selected zone" warning** under the Zone / Domain dropdown. Shows up when the first domain on the host isn't a subdomain of the currently picked zone — catches typos (`test.richardapplegate.ip`) and wrong-zone edits that previously would have silently created a record in the wrong place. Independent of the existing "record already exists" banner, which still fires for genuine collisions on save.

### Implementation notes
- Client-side only — no backend changes. The new logic lives in `web/templates/proxy_host_form.html`'s zone-picker IIFE: a `bestZoneMatch(fqdn, zones)` helper normalises both sides (lower-case, strips trailing dot, strips `*.` wildcard prefix) and picks the longest-matching zone name. `updateMismatchWarn()` re-runs on every provider / zone / domain change so the warning lights up the moment you type a typo.
- A `userPickedZone` flag flips to `true` the moment the user manually interacts with the zone `<select>` — after that, typing in the domain field no longer silently reshuffles their choice. Editing an existing proxy host starts in the user-picked state (the saved zone is treated as intentional), so v2.5.1 **never silently re-selects a zone on an existing host** — it just warns if the saved zone doesn't match the domain, letting you fix it deliberately.

### Docker
- Published as `applegater/caddyui:v2.5.1` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`, SBOM + provenance, scratch base, non-root UID 10001)

---

## [2.5.0] — 2026-04-22 · Switchable CAPTCHA provider (Turnstile + reCAPTCHA v3)

### Added
- **Unified CAPTCHA setting** at `Settings → CAPTCHA protection` with three modes — **Off**, **Cloudflare Turnstile**, **Google reCAPTCHA v3**. Picking a provider shows only that provider's key fields; switching providers preserves the inactive provider's saved keys in the DB so you can toggle back without re-typing credentials. The active-provider status badge shows green "active" when both keys are filled, and a muted "keys missing" pill when the provider is selected but not yet configured.
- **Challenge applied to three forms**: `/login` (email + password), `/login/totp` (2FA code entry), and `/users/new` (admin creating a new account). Widget renders inline on all three — no separate "Test challenge" step. Turnstile shows its managed widget; reCAPTCHA v3 is invisible and hooks the form's submit event to `grecaptcha.execute(siteKey, {action: formID})` before submitting.
- **Env-var kill switch** `CADDYUI_CAPTCHA_DISABLE`. Set to `1`, `true`, `yes`, or `on` (case-insensitive) to bypass the challenge entirely without touching the DB — intended for "Cloudflare outage + I'm locked out of my own admin" scenarios where you can restart the container with this flag, log in, then unset it. When the env var is active, the Settings page shows an amber "overridden by env" badge on the CAPTCHA card.
- **reCAPTCHA v3 score threshold** input (0.0 = bot, 1.0 = human). Defaults to `0.5` (Google's starting recommendation). Challenges that Google scores below the threshold are rejected. Leaving the field blank falls back to the default at load time, but whatever you type is stored verbatim so the next render of the page shows your input.

### Changed
- **`/login` now uses the unified widget partial** (`{{template "captchaWidget" ...}}`) instead of the Turnstile-specific inline block that shipped in v2.4.x. Existing Turnstile keys continue to work unchanged — the v2.5.0 upgrade path is "install, set `captcha_provider=turnstile` (if you want the previous behaviour), and the existing site/secret keys apply as before." Setting stays blank by default on fresh installs (= "off").
- **Proxy-hosts table no longer draws horizontal divider lines** between rows or under the header. The `divide-y`/`border-b` lines were designed for light mode but read as bright white stripes across the table in dark mode, which made the list feel noisier than it needed to be. Row distinction still comes from the hover state and the purple tint on advanced-route rows.

### Implementation notes
- `internal/server/captcha.go` is the single source of truth: `loadCaptchaConfig(db)` reads the provider + keys, applies the env kill-switch, and returns a `captchaConfig` whose `Enabled()` method gates both template rendering and `verifyCaptcha`. Handlers call `verifyCaptcha(cfg, r)` unconditionally — it's a no-op when `Enabled()` is false.
- TOTP captcha failure does **not** consume the pending-TOTP token. A failed challenge at `/login/totp` re-renders the form with the same token instead of kicking the user back to `/login`. Rationale: captcha wrong ≠ TOTP slot burned; the 5-min auto-expire on the pending token still caps abuse.
- reCAPTCHA v3 uses a **submit-hook** pattern in the widget partial — the first submit is intercepted, `grecaptcha.execute` fetches a token, the token goes into a hidden `g-recaptcha-response` input, then the form is re-submitted. If `grecaptcha` fails to load (ad-blocker, Google outage), the fallback path submits anyway so the server returns the friendlier "Security check failed" error instead of the user getting stuck on a non-submitting form.
- `normalizeCaptchaProvider` coerces unknown values (tampered POST, hand-edited DB) to `"off"` rather than trusting them — keeps a bad setting from rendering a broken widget that would lock admins out of the UI.
- Verify-endpoint HTTP client has a **10-second timeout**. If Google or Cloudflare is slow, we'd rather surface a retry than block a legit user behind a 30-second hang.

### Docker
- Published as `applegater/caddyui:v2.5.0` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`, SBOM + provenance, scratch base, non-root UID 10001)

---

## [2.4.12] — 2026-04-22 · Settings layout fix, timezone picker, branded error pages

### Added
- **Timezone setting** at `Settings → Timezone`. Pick an IANA zone from the common-zones dropdown or type any zone `time.LoadLocation` knows about via the "Other…" option. Every DB-stored timestamp rendered in the UI — cert expiry, activity log, snapshots, "last contact", "last sync" — flows through the active zone. Resolution priority is:
  1. DB value (what you picked in Settings)
  2. `TZ` environment variable (Go's `time.Local`, populated by the stdlib at startup)
  3. UTC
- **`TZ: ${TZ:-UTC}` environment variable** added to both `caddy` and `caddyui` services in `docker-compose.yml`, with inline comments explaining that the DB setting wins when both are set. Default is UTC when `TZ` is unset.
- **Branded 404 / 502 / 503 / 504 error pages** served by Caddy for every request that would otherwise return a plain-text error. Each page shows the status code, a short human-readable explanation of what probably went wrong, an **error ID** (`{http.error.id}` — 9-char correlation ID Caddy already logs per request), and the current HTTP-Date timestamp. Self-hosted dark-mode-aware layout, single HTML blob injected at `apps.http.servers.srv0.errors.routes` so it covers every proxy host. No customisation UI in this release — one hardcoded design for everyone.

### Changed
- **SMTP card now carries its own Save + Send-test-email buttons inline** at the bottom of the card. Same for the Webhook card (Save + Send-test-webhook). Previously you had to scroll down to a separate "Test buttons" section at the bottom of the page to trigger a test — which was far enough from the inputs that it felt disconnected from the values you'd just typed. The old out-of-form "Test buttons" card has been removed; its replacement lives in-card right where you just saved. All three existing submit buttons on the page (SMTP, Webhook, and the new Timezone card) submit the same form, so "Save settings" still writes every field at once.

### Template funcs (for custom layouts)
- `{{ fmtDate t }}` → `2006-01-02` in the active zone
- `{{ fmtDateTime t }}` → `2006-01-02 15:04` in the active zone
- `{{ fmtTime t }}` → `15:04:05` in the active zone
- `{{ fmtIn t "layout" }}` → arbitrary Go time layout in the active zone (used internally to keep existing visible formats unchanged)
- `{{ tzName }}` → the active zone's name (e.g. `America/New_York`)

### Implementation notes
- Timezone uses `atomic.Pointer[time.Location]` for lock-free reads on the hot path (every template render calls it). `postSettings` validates via `time.LoadLocation` before save, then hot-applies via `setActiveLocation` so the immediate redirect already renders in the new zone without a restart.
- Error pages use the full `{http.error.*}` placeholder path — the `{err.*}` shortcuts only work through the Caddyfile adapter; raw JSON needs the full path. E2E-validated against `caddy:2-alpine` with a reverse_proxy to a dead upstream: 502 returns the branded page with real `{http.error.id}` and `{time.now.http}` substitutions.
- `applyErrorPages` runs in both `syncCaddy` and `previewRawRouteValidate` so preview validation can't diverge from the real config push.

### Docker
- Published as `applegater/caddyui:v2.4.12` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`, SBOM + provenance, scratch base, non-root UID 10001)

---

## [2.4.11] — 2026-04-22 · Visible pencil-icon next to every identifier (dashboard pattern, now everywhere)

### Changed
- **Every admin table row now shows a small pencil icon next to the primary identifier** — the same pattern the dashboard already uses for proxy-host domain pills. The icon is the explicit edit affordance; rows themselves are not clickable on desktop. Applied to:
  - `/proxy-hosts` — pencil next to each domain pill (both regular rows and purple "advanced" rows)
  - `/redirection-hosts` — pencil next to each domain pill
  - `/raw-routes` — pencil next to the route `Label`
  - `/certificates` — pencil next to the cert `Name`
  - `/users` — pencil next to the user email
- **The sticky Actions column still only carries Delete** (no Edit button anywhere in the table) — same simplification that v2.4.10 shipped for proxy-hosts, just with a more discoverable alternative now.
- **Mobile cards are still whole-card-clickable to edit** — small touch targets make a dedicated pencil icon awkward on phones, so the card `data-edit-href` pattern stays. Cmd/Ctrl-click and middle-click still open edit in a new tab on both card and icon.

### Why
v2.4.10 removed the Edit button from `/proxy-hosts` and made the row clickable, but without a visible affordance some users couldn't tell rows were clickable — "where is edit button like square thing" was reasonable feedback. The dashboard already had a good answer: a tiny pencil icon right next to each domain pill. v2.4.11 just rolls that same pattern out everywhere.

### Implementation notes
- Icon is `w-6 h-6` wrapper with `w-3.5 h-3.5` SVG (matches the dashboard exactly). `text-ink-400 hover:text-brand-600 hover:bg-ink-100` so it sits quietly at rest and lights up on hover. Advanced-routes uses `hover:text-purple-600 hover:bg-purple-100` to match the purple row tint.
- Shared card-click handler in `layout.html` stays — it now only matters for mobile cards (`<div data-edit-href>`). Desktop `<tr>` no longer sets `data-edit-href`, so the handler is a no-op there.
- Users table: the `(you)` marker still appears after the email + icon. Pencil icon still lets you edit yourself; Delete still renders `—` for self.

### Docker
- Published as `applegater/caddyui:v2.4.11` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`, SBOM + provenance, scratch base, non-root UID 10001)

---

## [2.4.10] — 2026-04-22 · Proxy-hosts rows are now clickable to edit (Edit button removed)

### Changed
- **The explicit "Edit" button has been removed from the `/proxy-hosts` table** (and its mobile card equivalent, and the advanced-routes rows on the same page). Clicking anywhere on a row now navigates to that host's edit page. The blue domain pills still open the external URL in a new tab, the enabled/disabled toggle still toggles, and the red Delete button still deletes — each owns its own click and stops the row-nav handler from firing.
- **Cmd/Ctrl-click and middle-click on a row open edit in a new tab** (same convention as any other navigational element).
- Rows get `cursor-pointer` so the affordance is obvious, plus a `title="Click row to edit"` tooltip for discoverability.

### Why
The sticky Actions column was carrying an Edit button and a Delete button side-by-side, taking up horizontal space for an action that could be driven by clicking the row itself. Removing Edit shrinks the pinned column to just Delete, and the row becomes the primary edit target — which is the pattern most admin tables already follow.

### Implementation notes
- `data-edit-href` attribute on each `<tr>` and mobile `<div>` carries the edit URL.
- A single `click` / `auxclick` handler skips clicks that land inside `a, button, form, input, select, textarea, label` — so every existing inline control (domain pill, toggle form, Delete form) keeps its behaviour unchanged.
- Middle-click is caught on `auxclick` because browsers don't fire `click` for button 1.

### Docker
- Published as `applegater/caddyui:v2.4.10` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`, SBOM + provenance, scratch base, non-root UID 10001)

---

## [2.4.9] — 2026-04-22 · DNS "override" now only touches A / AAAA / CNAME — never MX / TXT / SRV / CAA

### Fixed
- **Critical: the v2.4.8 existing-record warning banner listed MX, TXT, SRV, CAA, and NS records alongside the A/CNAME it was actually about to replace — and "Override (delete & recreate)" then *deleted* every one of them.** On an apex domain with an existing MX + SPF TXT, clicking Override would silently wipe mail routing and SPF for the whole domain. Now:
  - **Warning filter** (`apiDNSCheckRecord`) only flags A / AAAA / CNAME at the target FQDN. MX, TXT, SRV, CAA, NS etc. are ignored — they cohabit with the web endpoint by design (email, SPF/DKIM/DMARC, cert issuance) and aren't a conflict.
  - **Override delete sweep** (`dnsOverrideExistingRecord`) has the same filter — even if a stale record list were somehow passed in, non-conflicting types are logged and skipped rather than deleted.
  - Shared helper `dns.IsProxyConflictingType(t)` is the single decision point so the two call sites can never drift apart.

### Why
A proxy host writes an A (or AAAA / CNAME) record at the FQDN. Every other record type at the same name belongs to a separate service:
- **MX** — mail exchange for incoming email
- **TXT** — SPF, DKIM, DMARC, domain-verification tokens
- **SRV** — service locations (XMPP, SIP, etc.)
- **CAA** — certificate-authority authorization

Deleting any of those during a "replace the A record" operation is always wrong — it breaks the user's email, SPF, or cert issuance without any warning. The v2.4.8 code path did exactly that for any user who clicked Override on a domain with existing MX/TXT records.

### Impact
If you upgraded to v2.4.8 and clicked "Override (delete & recreate)" on a proxy host whose domain had MX or TXT records, those records were deleted. Check your provider console and re-add them if so. Cloudflare/DigitalOcean/Hetzner keep a short audit log; GoDaddy/Porkbun/Namecheap don't, so you may need to restore from a zone-file backup or manual notes.

### Docker
- Published as `applegater/caddyui:v2.4.9` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`, SBOM + provenance, scratch base, non-root UID 10001)

---

## [2.4.8] — 2026-04-22 · Sticky Actions column + "DNS record already exists" warning on proxy-host save

### Fixed
- **Actions column now sticks to the right edge of every admin table**, so Edit / Delete / Select / Restore stay visible no matter how narrow the viewport. Previously the final column scrolled off-screen on narrow windows (reported on the proxy-hosts page in particular). Applied the same `position: sticky` + opaque-background pattern to:
  - `/proxy-hosts` (Actions column was the original offender; purple "advanced" rows get a matching `bg-purple-50` so the sticky cell doesn't look transparent)
  - `/redirection-hosts`, `/raw-routes`, `/certificates`, `/servers`, `/users`, `/snapshots`
- Wrappers switched from `overflow-hidden` to `overflow-x-auto` with a `min-w` on the table so the other columns scroll underneath the pinned Actions cell rather than being cut off.

### Added — "DNS record already exists" warning on the proxy-host form
- New **existing-record warning banner** inside the Managed DNS section of the proxy-host form. As soon as you pick provider + zone and enter a first domain, CaddyUI queries the provider for records at that FQDN. If one (or more) exist, an amber warning shows up with:
  - A line listing what's already there (e.g. `A → 203.0.113.10, CNAME → example.pages.dev`)
  - **"Override (delete & recreate)"** button — flips the banner green and sets a hidden form flag so the backend will delete every matching record before creating the new A record on save
  - **"Keep existing record"** button — dismisses the warning; save proceeds normally (provider-dependent: Cloudflare/DO/Hetzner append a duplicate A, Porkbun errors, GoDaddy PATCH appends, Namecheap's `setHosts` replaces the whole host list anyway)
- **Cancel = just don't save** — the form's existing Cancel link still works. The banner's dismiss button only clears the *warning*, not the form.

### Why
Before this, saving a proxy host that targeted a domain with an existing A record was a quiet coin flip: the outcome depended on the provider's write semantics, and users only discovered what happened by checking DNS afterwards. Now the collision is surfaced at edit time, with a conscious Cancel / Override choice.

### Implementation notes
- **New `FindRecord(zone, fqdn) ([]Record, error)` method on the `dns.Provider` interface**, implemented in all six adapters:
  - Cloudflare — uses the existing `ListRecords(zoneID, name)` server-side filter
  - Porkbun — `ListRecords(domain)` + client-side filter (no server-side name filter on the `/dns/retrieve` endpoint)
  - Namecheap — reuses `fetchHosts(sld, tld)` + filters on short name (same one-fetch cost as every other call on this provider)
  - GoDaddy — `GET /v1/domains/{domain}/records?limit=500` + client-side filter; emits the same synthetic `TYPE|NAME` record IDs that `DeleteRecord` already consumes
  - DigitalOcean — `GET /v2/domains/{domain}/records?per_page=200` + client-side filter
  - Hetzner — `GET /records?zone_id=<id>&per_page=100` + client-side filter
- **New endpoint `GET /api/dns-zones/check-record?provider=&zone=&zone_name=&fqdn=`** returning `{ok, exists, records}`. Allow-list guarded (symmetrical with `apiDNSZones`).
- **New backend helper `dnsOverrideExistingRecord(p)`** called by `createProxyHost` / `updateProxyHost` when the form submits with `override_dns=1`. Best-effort: looks up every matching record, deletes them, logs per-record outcomes; the subsequent `dnsCreateRecord` then lands on a clean zone regardless of provider-specific semantics. Respects the per-provider zone allow-list from v2.4.7.
- **Front-end:** the existing DNS picker IIFE in `proxy_host_form.html` was extended with a debounced `checkExistingRecord()` that fires on provider / zone / domain change, caches the last result so switching back and forth doesn't refetch, and resets override / dismiss state whenever the (provider, zone, fqdn) triple changes.

### Docker
- Published as `applegater/caddyui:v2.4.8` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`, SBOM + provenance, scratch base, non-root UID 10001)

---

## [2.4.7] — 2026-04-22 · Per-provider zone allow-list (keep CaddyUI out of domains you don't want it touching)

### Added
- **Per-provider "Limit to specific zones" textarea** inside each DNS provider card on `/settings`. Enter one base domain per line (or comma-separated). When set, CaddyUI will **only** create, update, or delete DNS records on the listed zones — every other zone the API key can see is:
  - Hidden from the proxy-host zone picker dropdown (filtered inside `apiDNSZones`)
  - Refused at the API layer even if a hand-crafted request tries to bypass the UI (`dnsCreateRecord`, `dnsDeleteRecord`, and the IP-retarget loop all call `zoneAllowed` before touching the provider)
- Empty textarea = unrestricted (original behaviour — every zone the credentials can reach is usable).
- The textarea auto-expands if you already have an allow-list set, and shows a small `N locked` badge in the summary so you can see at a glance that the provider is constrained.

### Why
GoDaddy's primary motivation: one API key has blanket access to every domain on the account. If you use CaddyUI to manage just one or two zones, the zone dropdown was previously offering every other domain as a target — one misclick away from writing a record into the wrong zone. Cloudflare / Porkbun / Namecheap / DigitalOcean / Hetzner all have similar exposure when the API scope is account-wide.

### How it behaves under edge cases
- **Zone removed from allow-list after a proxy host was created:** the host keeps its configured `dns_zone_name`, but `dnsCreateRecord` / `dnsDeleteRecord` / the retarget loop refuse to act. The existing DNS record on the provider stays exactly as-is — CaddyUI stops touching it. If you later re-add the zone, management resumes on the next save / IP change.
- **"Clear credentials" on a provider:** the allow-list is wiped alongside the API keys so a fresh key entry starts from an unrestricted state (no stale rules you forgot about).
- **Symmetry on delete:** a disallowed zone is refused for delete too — the point of the allow-list is "don't let CaddyUI touch this zone", which applies to cleanups just as much as to creates.

### Implementation notes
- New setting key `<providerid>_zone_allowlist` (e.g. `godaddy_zone_allowlist`), comma-separated lowercase base domains, normalised on save (dedup, trim, trailing-dot stripped).
- `zoneAllowed(providerID, zoneName)` is the single decision point — empty allow-list → allow everything; non-empty → case-insensitive membership check.
- Saved via the existing `postSettings` form handler (no new route). Textarea accepts commas, spaces, semicolons, or newlines as separators.

### Docker
- Published as `applegater/caddyui:v2.4.7` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`, SBOM + provenance, scratch base, non-root UID 10001)

---

## [2.4.6] — 2026-04-22 · "Clear credentials" button per DNS provider in Settings

### Added
- **Per-provider "Clear credentials" button** inside each DNS provider card on `/settings` (Cloudflare, Porkbun, Namecheap, GoDaddy, DigitalOcean, Hetzner). One click (after a `confirm()` dialog) wipes every stored key/token for that provider from the `settings` table. For Cloudflare, the `cf_proxied` orange-cloud toggle is reset alongside the API token. Only shown when a provider is actually configured — no button on empty slots.
- **Amber confirmation banner** on redirect back (`?cleared=<id>`): *"Cloudflare credentials cleared. The provider is now disabled until you enter new credentials below."*
- **Audit log entry** (`dns_provider_clear`, target `dns:<id>`) so credential wipes show up in the activity log the same way saves do.

### Why
Before this, the only way to remove a saved token was to edit the SQLite settings table directly. Rotating credentials out, moving a domain to a different provider, or just cleaning up after a test account had no UI path.

### Implementation notes
- New route `POST /settings/dns-provider/{id}/clear` — admin-gated at the router (same middleware stack as the rest of `/settings`).
- Handler iterates `dnsProviderCredKeys[id]` and writes each key as an empty string via `models.SetSetting`. `dnsClient` already treats any empty credential as "provider not configured", so downstream behaviour is identical to a fresh install for that provider.
- Existing DNS records on the provider side are **not** touched — this only removes CaddyUI's local copy of the API keys. A follow-up sync will simply skip DNS updates until new credentials are entered.
- Template uses HTML5 `form="clear-dns-<id>"` to associate each button with an external empty form rather than nesting forms, so clicking "Clear credentials" does not accidentally submit the main Settings form.

### Docker
- Published as `applegater/caddyui:v2.4.6` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`, SBOM + provenance, scratch base, non-root UID 10001)

---

## [2.4.5] — 2026-04-22 · App dot: amber "unknown" for split-horizon DNS (no more false red)

### Fixed
- **App dot flagging healthy sites as 🔴 `down — connection refused`** when caddyui's container resolves the public domain to a private/RFC1918 IP (`192.168.x.x`, `10.x.x.x`, `172.16–31.x.x`, loopback, ULA, etc.). This happens on LAN setups with split-horizon DNS (router/pihole/unbound hands internal clients the LAN IP of the Caddy host), with `/etc/hosts` overrides, or via Docker's embedded DNS. Your browser sees the public IP and works; caddyui sees the private IP and either can't reach port 443 there or hits something else entirely — the probe result doesn't reflect reality.
- **App probe now short-circuits to 🟠 `unknown`** when DNS returns only private addresses. Tooltip explains what happened and where the IP came from:
  > App: unknown — DNS from caddyui points to 192.168.112.7 (private) — probe from here would be misleading; check your browser
- **Same softening applied post-failure**: if a dial error contains a private IP (Go's format: `dial tcp 192.168.x.x:443: …`), the result is reclassified from "down" to "unknown" — catches DNS-cache/IPv6 races the preflight missed.
- **No behaviour change for genuine public failures** — if a domain resolves to a public IP and the probe fails (refused / timeout / TLS), it's still 🔴 `down` as before.

### How to read the new state
If Port is 🟢 and App is 🟠 `unknown (private IP)`, the site is almost certainly working from the public internet — caddyui just can't probe from where it's running. Open in a browser to confirm. If it's working there, nothing to fix.

### Docker
- Published as `applegater/caddyui:v2.4.5` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`, SBOM + provenance, scratch base, non-root UID 10001)

---

## [2.4.4] — 2026-04-22 · End-to-end "App" health dot (catches "port open but app wedged")

### Added
- **Second health dot per proxy host** — the destination column on the dashboard and `/proxy-hosts` now shows **two** dots side-by-side:
  - **Port** (existing): Caddy can TCP-dial the upstream
  - **App** (new): `HTTPS GET /<primary-domain>/` returned a sensible response end-to-end
  A new background poller (`StartAppHealthPoller`) hits each enabled host's public URL every 60s with a 5s timeout, follows up to 3 redirects, skips TLS verification, and caches the result. The existing `/api/upstream-health` endpoint now returns both `status` and `app_status` in the same response — no new endpoint.
- **App-status classification:**
  - 🟢 `ok` — `2xx` / `3xx` / `401` / `403` (app responded with something)
  - 🟠 `degraded` — `5xx` or `4xx` other than auth (app misconfigured or erroring)
  - 🔴 `down` — timeout / connection refused / TLS error
  - ⚪ `unknown` — DNS doesn't resolve publicly (WG/Tailscale-only edge), wildcard domain, or hasn't been polled yet
- **Tooltips** on each dot describe *which* check failed and why: `App: responding (HTTP 200 in 142ms)` vs `App: down — context deadline exceeded`

### Why this matters
The TCP/port dot only tells you Caddy can open a socket to the upstream. In v2.4.3 (status-server + MySQL case) the port dot stayed green for **hours** while the app was actually wedged on a MySQL timeout — every HTTP request hung for ~2 minutes then failed. The new App dot would have flagged that instantly.

### Docker
- Published as `applegater/caddyui:v2.4.4` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`, SBOM + provenance, scratch base, non-root UID 10001)

---

## [2.4.3] — 2026-04-22 · Amber "unknown" for Docker-named backends + split source actions

### Added
- **Dashboard source column now gives you both actions**: clicking the domain pill opens the site in a new tab (previous behaviour was "filter list"; briefly in v2.4.1 it was "edit form"). A small pencil icon beside each pill opens the edit form directly. No more one-or-the-other

### Fixed
- **Red "down" dot on Docker-container backends** (e.g. `status-server:3000`, `snipeit-app:80`) even when the backend was serving traffic fine. CaddyUI asks Caddy for upstream health first, but when Caddy hasn't registered the upstream (e.g. newly added host), it fell back to a direct HTTP probe from the caddyui container. That probe can't resolve Docker service names because caddyui usually isn't on the target's Docker network. Now:
  - If the hostname has no dots (looks like a Docker service), skip the direct probe and render **amber "unknown"** with a helpful tooltip
  - If the direct probe fails with a DNS error (`no such host`), downgrade from "error" to "unknown" for the same reason
  - The dashboard and `/proxy-hosts` both recognise the new `unknown` state and render an amber dot instead of red

### Docker
- Published as `applegater/caddyui:v2.4.3` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`, SBOM + provenance, scratch base, non-root UID 10001)

---

## [2.4.2] — 2026-04-22 · Stop health poller flapping over WG

### Fixed
- **Servers flapping "offline" then recovering on manual Sync.** The health poller marked a server offline after **one** failed 5-second ping — over WireGuard/Tailscale a single dropped UDP packet during rekey could miss the window. Now requires 3 consecutive failures before flipping to offline and the per-ping timeout is 8 s. A successful ping always resets the counter immediately
- **`startup sync: pushed DB state to Caddy` log was printed even when the sync was skipped** (empty DB or external server) — the inner `syncCaddy` already logs `caddy sync skipped: …` in that case, so the second contradictory line is gone

### Docker
- Published as `applegater/caddyui:v2.4.2` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`, SBOM + provenance, scratch base, non-root UID 10001)

---

## [2.4.1] — 2026-04-22 · Dashboard UX + correct version string

### Added
- **Dashboard "Recent proxy hosts" source pills** now link directly to the edit form (`/proxy-hosts/{id}/edit`) instead of the filtered list — click a domain → edit → Save → back at `/proxy-hosts`
- **Upstream health dot** next to each destination on the dashboard (desktop table and mobile cards), matching the existing indicator on `/proxy-hosts`. Driven by the same `/api/upstream-health` endpoint the list page uses
- **Example `docker-compose.yml`** sets `CADDYUI_SYNC_ON_START: "1"` so `docker compose restart` automatically rehydrates Caddy from the DB. Still safe on first boot — `SyncCaddy` refuses to push when the DB is empty

### Fixed
- **UI showed `CaddyUI dev`** instead of the release tag — the published v2.4.0 image was built without `--build-arg VERSION=v2.4.0`, so `var Version = "dev"` was compiled in. Rebuilt v2.4.0 and v2.4.1 with the build arg; both multi-arch manifests were re-pushed

### Docker
- Published as `applegater/caddyui:v2.4.1` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`, SBOM + provenance, scratch base, non-root UID 10001)

---

## [2.4.0] — 2026-04-22 · Per-server public IPs for managed DNS

### Added
- **Per-server public IP** on `caddy_servers` (new `public_ip` column, idempotent migration, auto-backfilled from the legacy global `cf_server_ip` setting on upgrade so existing records keep pointing at the right place)
- **Settings → DNS** now renders one IP input per registered Caddy server instead of one global field. Each server gets its own row (name · admin URL · editable IP). Editing an IP retargets **only that server's** managed DNS records in the background — a 3-server setup no longer rewrites all six provider record sets when one IP changes
- **Legacy fallback IP** kept as a collapsible `<details>` block so pre-v2.4.0 setups upgrade cleanly (the migration copies the old single global IP into every server row)
- **Proxy host form** shows which IP the A record will point at (the current server's public IP), with a direct link to Settings when it's empty
- **Docs** — new FAQ entry with copy-paste UFW + iptables commands for restricting port 2019 to a single source IP, plus notes on the Docker iptables-bypass pitfall

### Changed
- `dnsCreateRecord(serverID, hostID, p)` now takes the Caddy server ID so it can resolve the right A-record target per host; the old `serverID`-unaware signature is removed
- `dnsUpdateAllRecords(serverID, newIP)` now scopes to one server — pass 0 to fall back to global retarget
- `dnsProviderViewData(serverID)` resolves the per-server IP when rendering the proxy host form; the legacy global-IP check is gone from the picker's "enabled" gate
- `models.ListProxyHostsWithDNSRecords(db, serverID)` takes a server filter (0 = all)

### Fixed
- **Zone / Domain dropdown showed "undefined"** on the proxy host form — carried over from v2.3.2 fix (json tags on `dns.Zone`)
- **Missing Actions column** on the desktop proxy hosts table — carried over from v2.3.2 fix (overflow + min-width)

### Schema
- `ALTER TABLE caddy_servers ADD COLUMN public_ip TEXT NOT NULL DEFAULT ''`
- One-time backfill: `UPDATE caddy_servers SET public_ip = (SELECT value FROM settings WHERE key='cf_server_ip') WHERE public_ip = '' AND EXISTS (…)`

### Docker
- Published as `applegater/caddyui:v2.4.0` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`, SBOM + provenance, scratch base, non-root UID 10001)

---

## [2.3.2] — 2026-04-22 · Hotfix — zone dropdown "undefined" + missing Actions column

### Fixed
- **Zone / Domain dropdown showed "undefined"** on the proxy host form after picking a provider — the `/api/dns-zones` response returned `{"ID":"…","Name":"…"}` (Go's default JSON encoding of the struct) but the picker JS reads `z.id` / `z.name`. Added `json:"id"` / `json:"name"` tags to `dns.Zone` (and the same for `dns.Record` while we're there) so the response is properly lowercased. All six providers affected (CF, Porkbun, Namecheap, GoDaddy, DO, Hetzner).
- **Missing Actions column** in the desktop proxy hosts table — the wrapper div used `overflow-hidden`, which clipped the Edit/Delete buttons off the right edge whenever the table was wider than the viewport. Changed to `overflow-x-auto` + `min-w-[900px]` on the table so the column stays reachable via horizontal scroll.

### Docker
- Published as `applegater/caddyui:v2.3.2` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`, SBOM + provenance, scratch base, non-root UID 10001)

---

## [2.3.1] — 2026-04-22 · Hotfix — ambiguous column name on startup sync

### Fixed
- **Startup sync crash** (`SQL logic error: ambiguous column name: id`) — `ListProxyHosts` queries `proxy_hosts` joined with `users` for the owner email, but the shared `proxyHostBaseCols` constant used bare column names (`id`, `domains`, …). SQLite couldn't disambiguate `id` across the two tables and the query failed, aborting startup sync. Fixed by qualifying every column in `proxyHostBaseCols` with the `ph` alias and updating `GetProxyHost` to alias `proxy_hosts AS ph` in its FROM clause. No schema change.

### Docker
- Published as `applegater/caddyui:v2.3.1` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`, SBOM + provenance, scratch base, non-root UID 10001)

---

## [2.3.0] — 2026-04-22 · Multi-Provider DNS (Namecheap, GoDaddy, DigitalOcean, Hetzner)

### Added
- **Four new managed-DNS providers**, all behind a single `dns.Provider` interface in `internal/dns/`:
  - **Namecheap** (`internal/dns/namecheap.go`) — XML API; serialises mutations since `setHosts` is a full-replace endpoint, synthetic `TYPE|NAME|VALUE` record IDs, splits SLD/TLD for the API call, requires per-account IP whitelisting
  - **GoDaddy** (`internal/dns/godaddy.go`) — `sso-key` auth, synthetic `TYPE|NAME` record IDs, uses `PATCH /records` (append) rather than `PUT` (replace-all); surfaces the 10-domain-minimum tier gate error verbatim
  - **DigitalOcean** (`internal/dns/digitalocean.go`) — clean REST API, domain-as-zone-ID, 30s minimum TTL
  - **Hetzner DNS** (`internal/dns/hetzner.go`) — `Auth-API-Token` header, opaque zone IDs separate from zone names
- **Unified DNS provider architecture** (`internal/dns/dns.go`):
  - Common `Provider` interface (`ID`, `DisplayName`, `Ping`, `ListZones`, `CreateRecord`, `DeleteRecord`) every provider implements
  - Descriptor registry with per-provider `CredentialField` metadata so Settings renders credential cards from a single `{{range .DNSProviders}}` loop — no template branching per provider
  - Helpers: `SubdomainOf`, `FirstDomain`, `MatchZone` for zone/record name translation
  - Keep-blank-to-preserve UX on every secret field; non-secret fields (Namecheap API user, whitelisted IP) are always-overwrite
- **Settings page refactor** — replaced hardcoded CF + PB credential cards with a data-driven loop over `dns.Descriptors()`; new shared "Server IP" field at the top of the DNS section (used by all providers), per-provider active/configured/disabled status pills, inline setup-guide links
- **Proxy host form refactor** — one provider dropdown + one zone selector (loaded on demand from `/api/dns-zones?provider=<id>`); switching providers clears the stale zone selection, provider-specific hints render inline (Porkbun per-domain API Access reminder, Namecheap IP-whitelist note, GoDaddy tier-gate warning)
- **Docs** — four new tutorial sections (Namecheap / GoDaddy / DigitalOcean / Hetzner) covering key creation, account requirements, and the provider-specific gotchas

### Changed
- **Cloudflare + Porkbun** ported to the new `dns.Provider` interface (thin adapters over `internal/cloudflare` and `internal/porkbun`); no behaviour changes, but Settings and the proxy host form are now driven by the registry rather than hardcoded
- **Server IP setting** renamed from `cf_server_ip` to `server_ip` (the old key is still read for backwards compatibility — existing databases upgrade cleanly)
- **IP-change retargeting** now walks every managed record across all six providers in a single pass (was CF + PB only)
- **`/api/cf-zones` and `/api/pb-domains` consolidated** into `/api/dns-zones?provider=<id>` (old routes removed — they were never used outside the proxy host form, which is updated in this release)

### Database
- Added unified `dns_provider` / `dns_zone_id` / `dns_zone_name` / `dns_record_id` columns to `proxy_hosts` via the idempotent `columnExists → ALTER TABLE` pattern
- **One-time backfill** at startup: existing rows with `cf_dns_record_id` or `pb_dns_record_id` set are auto-populated into the unified columns (guarded on `dns_provider = ''` so it only runs once). Legacy CF/PB columns are preserved for rollback safety — dropping columns in SQLite requires a table rebuild, which isn't worth the migration risk

### Docker
- Published as `applegater/caddyui:v2.3.0` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`, SBOM + provenance, scratch base, non-root UID 10001)

---

## [2.2.0] — 2026-04-22 · Porkbun DNS Integration

### Added
- **Porkbun DNS provider** (`internal/porkbun/`) — second managed-DNS integration alongside Cloudflare. CaddyUI can now create, update, and delete A records on Porkbun-registered domains automatically when proxy hosts change
  - New Settings card: paste API key + secret key (keep-blank-to-preserve UX) with the Porkbun control-panel "API Access per domain" gotcha called out inline
  - Proxy host form: replaced the CF-only toggle with a three-way provider radio (**None / Cloudflare / Porkbun**); the Cloudflare zone and Porkbun domain selectors appear conditionally and load on demand
  - Shared Server IP: Porkbun reuses the same Server IP field already configured for Cloudflare, so switching providers doesn't require re-entering it
  - IP-change retargeting: when Server IP changes in Settings, every Porkbun-managed record is re-pointed in the background (mirrors existing CF behaviour)
  - Full lifecycle on proxy-host create / edit / delete, including cross-provider switches (old CF/PB record is cleaned up when you change provider or clear the selection)
- **Docs page** — new "Porkbun DNS" tutorial section walking through API-key creation, per-domain API Access toggle, and the 600s TTL minimum

### Changed
- **Dashboard domain pills** — clicking a source domain now jumps to **Proxy Hosts** filtered to that host (with the matching row scrolled into view) instead of opening the live site in a new tab; much more useful for day-to-day management

### Database
- Added `pb_dns_record_id` and `pb_domain` columns to `proxy_hosts` via the same idempotent `columnExists → ALTER TABLE ADD COLUMN` pattern used elsewhere. Existing Cloudflare records are untouched

### Docker
- Published as `applegater/caddyui:v2.2.0` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`, SBOM + provenance, scratch base, non-root UID 10001)

---

## [2.1.1] — 2026-04-22 · Blue PWA Icons & Theme Color

### Changed
- **PWA icons** — `icon-192.png` and `icon-512.png` regenerated with the new blue gradient (`#3b82f6 → #2563eb`); the white hexagon mark is preserved so the brand identity carries over
- **manifest theme_color** — updated from green (`#059669`) to blue (`#2563eb`) so the browser chrome and Add-to-Home-Screen splash match the refreshed in-app palette

### Docker
- Published as `applegater/caddyui:v2.1.1` and `:latest` (multi-arch `linux/amd64` + `linux/arm64`, SBOM + provenance, scratch base, non-root UID 10001)

---

## [2.1.0] — 2026-04-22 · Blue Theme, Admin API Auth, Unix Sockets, Docs

### Added
- **HTTP Basic Auth for Caddy admin API** — per-server `admin_username` / `admin_password` fields let you put port 2019 behind a reverse proxy that enforces Basic Auth (simpler alternative to WireGuard/Tailscale for remote admin)
  - Bootstrap server reads `CADDY_ADMIN_USER` / `CADDY_ADMIN_PASS` env vars
  - "Leave blank to keep current" UX on edit; explicit **Clear saved password** checkbox so masked inputs can't silently wipe credentials
  - `caddy.Client` refactored so health poller, config viewer, and sync all flow through the same auth + transport path
- **Unix domain socket transport** — admin URL now accepts `unix:///run/caddy-admin.sock` for zero network exposure on single-host setups; `http.Transport.DialContext` dials the socket while the URL presents as `http://unix` to the rest of the stack
- **HTTPS admin URLs** — `https://host:2019` accepted for TLS-wrapped admin APIs
- **Docs / Tutorial page** (`/docs`) — full walkthrough: first-time setup, proxy hosts, redirections (with HTTP-code explanations), advanced routes, certificates, Cloudflare DNS, import, snapshots, multi-server transports, users & 2FA, and a FAQ
- **Human-readable HTTP redirect codes** — redirection lists and the edit form now show the name next to the number (301 — Moved Permanently, 302 — Found, 307/308 — Temporary/Permanent Redirect) with a tooltip on hover and an inline explainer panel on the form
- **`.version-pill`** CSS class — same blue family as domain pills but smaller, so the Caddy server version chip reads as secondary metadata

### Changed
- **Domain pills** — grey → vivid blue gradient (`#3b82f6 → #2563eb`) with hover lift + soft blue glow; updated for both light and dark modes so proxy host / redirection / advanced route domains "pop" consistently everywhere they appear
- **Main content container** — widened from `max-w-6xl` to `max-w-[1600px]` so the Actions column stays in-frame on wide monitors
- **Database migration** — new `admin_username` and `admin_password` columns on `caddy_servers`, applied automatically at startup via `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` check

### Docker
- Originally published as `applegater/caddyui:v2.1.0` (superseded by v2.1.1 — see above)

---

## [2.0.x] — 2026-04-21 · Concurrency & Mobile Fixes

### Fixed
- **SQLITE_BUSY under concurrent writes** — enabled WAL mode and `busy_timeout=5000`, capped `SetMaxOpenConns(1)` so the health poller, web requests, and notifier don't trip the SQLite write lock under load
- **Mobile layout** — raised the responsive breakpoint from `md` (768 px) to `lg` (1024 px) on list pages so narrow-viewport tablets get the mobile card layout instead of a cramped desktop table

### Added
- **Cloudflare DNS integration** (`internal/cloudflare/`) — optional auto-managed A records for proxy hosts; records auto-retarget when the server IP changes in Settings
- **Scratch-based Docker image** with SBOM + provenance attestation; non-root UID 10001
- **Cloudflare Turnstile** login protection (optional)

---

## [1.0.0] — 2025-04-21 · First Stable Release

The project started as a private tool to manage a home-lab Caddy setup without editing config files by hand.
Over roughly two months of active development it grew into a full-featured, multi-user, multi-server UI.
This release marks the point where it's stable enough to share.

### ✨ Core Features (built across the v0.x series)

**Proxy Hosts**
- Create, edit, enable/disable, and delete reverse-proxy rules
- Domain validation — prevents duplicate hostnames across all users
- Choose between automatic Caddy-managed TLS or a custom certificate
- HTTP/HTTPS/WebSocket upstream schemes
- Per-host enable/disable toggle with instant live sync to Caddy
- Mobile-responsive card list + desktop table with search/filter

**Redirections**
- 301 / 302 / 307 / 308 redirect rules from one hostname to another
- Forward scheme selection (http/https)
- Enable/disable toggle; search/filter on domain and destination
- Mobile cards + desktop table view

**Advanced Routes**
- Paste a raw Caddyfile block — CaddyUI adapts it to JSON via Caddy's own adapter and stores both the original source and the compiled JSON
- Write raw Caddy JSON directly for anything the UI can't model (custom handlers, per-path routing, multiple upstreams, file servers)
- Imported Caddyfile source shown in the list; adapted JSON expandable on demand

**Certificates**
- Upload PEM-encoded cert + key pairs
- Reference on-disk certificate files by path (for externally-managed certs e.g. Certbot, ACME.sh)
- Certificate expiry parsed from the PEM and shown in the list
- Safe deletion — warns if a certificate is still referenced by a proxy host or redirection

**Import from Caddy**
- Pull the live running config from Caddy's admin API into the CaddyUI database on first run
- Converts Caddy's JSON routes into proxy host and redirection records

**Paste Caddyfile**
- Paste any Caddyfile site block into a text area
- CaddyUI sends it through Caddy's adapter API, stores the resulting JSON as an Advanced Route, and preserves the original Caddyfile text for display

---

### 🖥️ Multi-Server Management

- Add any number of Caddy instances (managed or external) via the Caddy Servers page
- Each server has a name, admin API URL, type tag, and optional version label
- Switch the active server from a dropdown in the sidebar — all pages (proxy hosts, redirections, certificates, etc.) are scoped to the selected server
- Background health poller checks every server's admin API every 30 seconds; status badges (online / offline / unknown) update automatically
- "View live config" shows the raw JSON currently running on any server
- Cross-deploy: push a proxy host to multiple servers simultaneously

---

### 👥 Multi-User & Roles

- **Admin** — full access to all resources on all servers; sees Owner column in every list
- **User** — sees and manages only their own proxy hosts, redirections, and advanced routes; cannot access Caddy Servers, Users, or Settings pages
- Ownership tracked via `owner_id` on each resource row; NULL = global (admin-only)
- Domain conflict checking is always global — a user cannot claim a domain already in use by another user
- First user created during setup is automatically assigned the admin role

---

### 🔐 Authentication & Security

- First-run setup wizard — no default credentials; admin account created on first visit
- Passwords hashed with **bcrypt** (cost 12)
- Sessions use cryptographically random tokens in HTTP-only, SameSite=Lax cookies
- **TOTP / 2FA** — per-user time-based one-time passwords (RFC 6238); setup via QR code in the UI
- Content-Security-Policy header on all responses
- All state-changing routes require POST (CSRF mitigated by SameSite cookie policy)

---

### 📊 Dashboard

- Server status card — name, online/offline badge, managed/external label, admin URL, last contact time, last sync time
- Six stat tiles — proxy host count, enabled count, disabled count, redirections, advanced routes, certificates; each links to its page
- System stats bar (top of page) — host uptime, 1-minute load average, memory used / total, memory %, active upstream requests (from Caddy API), healthy upstream ratio (from Caddy API)
- Stats bar is per-server for the Caddy columns; switches when you change server
- Recent proxy hosts table for quick access
- Certificate expiry warning banner — shown when any custom cert expires within 30 days

---

### 🔔 Notifications

**Webhook**
- Configure a webhook URL in Settings
- CaddyUI POSTs a JSON payload when a certificate is nearing expiry or when an upstream changes health state
- Test-send button fires an immediate test payload

**Email (SMTP)**
- Full SMTP configuration in Settings — host, port, security mode, username, password, from/to addresses
- Security modes: STARTTLS (port 587), implicit TLS/SSL (port 465), plain (port 25)
- "Skip TLS verify" checkbox for self-signed or transitional certificates
- Password stored in DB; blank on save = keep existing (never re-displayed)
- Test-send button sends a real email immediately to verify connectivity
- Certificate expiry alert — fires once per 24 h per domain when within the configured threshold (default 14 days); subject includes domain and days remaining
- Upstream health alert — fires on every healthy→down or down→recovered transition (checked every 5 minutes per server via Caddy's admin API)
- Both channels (webhook + email) can be active simultaneously

**Notifier status panel** — shows last cert-check timestamp, recently alerted certificates, last upstream-check timestamp, and recent upstream alerts with event type and time

---

### 📸 Snapshots

- Manual snapshot — one click creates a consistent SQLite backup stored server-side
- Automatic snapshot — taken automatically before every sync to Caddy
- Download backup — `/backup` endpoint streams a consistent SQLite snapshot directly to the browser
- Restore instructions shown in Settings

---

### 📋 Activity Log

- Every create, edit, delete, enable/disable, sync, import, and settings change is recorded
- Log entries include: actor (user email or "system"), action, target, detail, success flag, timestamp, server context
- Visible to admins at `/activity`

---

### 🎨 UI & UX

**Layout**
- Sidebar fixed to viewport height — navigation items scroll inside the sidebar; profile + version footer always visible at the bottom
- Mobile: collapsible slide-in sidebar with hamburger button and scrim overlay
- Sticky server context bar below the sidebar on desktop — shows server name, status dot, and admin URL

**Dark mode**
- Toggle button in the sidebar footer (moon icon)
- Persists across sessions via localStorage
- Respects system `prefers-color-scheme` on first visit

**PWA (Progressive Web App)**
- Web app manifest — installable to home screen on Android, iOS, and desktop
- Service worker with offline caching for static assets
- Theme color, icons (192 × 192 and 512 × 512), and standalone display mode

**Update notification**
- Amber badge appears in the sidebar footer when a newer Docker Hub tag exists
- Tag comparison uses proper semantic versioning (v1.2.3 format)
- Docker Hub API response cached for 1 hour to avoid rate limiting
- Badge dismissible per version — stores dismissed version in localStorage

**Search & filter**
- Proxy hosts — live search across domains and upstream
- Redirections — live search across source and destination domains
- All searches run client-side with no page reload

**Responsive tables**
- Every list page has a mobile card layout and a desktop table layout
- Breakpoint: `md` (768 px)
- Empty states include icon, message, and quick-action links

---

### ⚙️ Settings

- Webhook URL and cert-expiry threshold (days before)
- Full SMTP configuration with test button
- Notifier status panel
- Database backup download
- All settings stored in a key-value SQLite table — no config files

---

### 🏗️ Technical Foundation

| Area | Choice | Reason |
|---|---|---|
| Language | Go 1.22 | Single binary, fast compile, no runtime deps |
| Router | `go-chi/chi v5` | Lightweight, idiomatic, middleware-friendly |
| Database | `modernc.org/sqlite` | Pure Go SQLite — no CGo, works in Alpine |
| Templates | `html/template` (stdlib) | Zero deps, auto-escaping, embedded in binary |
| Auth | `golang.org/x/crypto` bcrypt | Industry standard password hashing |
| 2FA | `pquerna/otp` | RFC 6238 TOTP, QR code generation |
| CSS | Tailwind CSS (CDN) | No build step; utility-first |
| Container | Alpine 3.19 multi-stage | Final image ~15 MB |

**Database migrations** run automatically at startup using backwards-compatible `ALTER TABLE … ADD COLUMN IF NOT EXISTS` checks — upgrading never requires manual DB changes.

**Version injection** — version string baked in at build time via `-ldflags "-X main.Version=vX.Y.Z"`, displayed in the sidebar footer and checked against Docker Hub for update notifications.

---

## [0.0.20] — 2025-04-21 · Dashboard Stats to Top

### Changed
- Moved the system stats bar from the bottom of the dashboard to the very top, above the server card and proxy list — always visible without scrolling
- Stats bar now spans 6 columns: Uptime, Load (1m), Memory Used, Memory %, Active Requests, Upstreams
- **Active Requests** and **Upstreams** columns query the selected server's Caddy admin API (`/reverse_proxy/upstreams`) — they change when you switch server
- Upstreams tile turns red when any upstream is failing, green when all healthy
- JS passes `?sid=` query param so the backend fetches stats from the correct Caddy instance

### Fixed
- Switching server in the dropdown now updates the Caddy-specific stat tiles immediately (previously all tiles were always from the CaddyUI host and never changed)

---

## [0.0.19] — 2025-04-21 · SMTP TLS Fix

### Fixed
- `tls: first record does not look like a TLS handshake` error when using STARTTLS mode — root cause was `smtp.SendMail` being used for all three security modes, which doesn't allow passing a custom `tls.Config`
- STARTTLS now dials plain and calls `c.StartTLS(tlsCfg)` directly, so `InsecureSkipVerify` is properly threaded through
- Implicit TLS (port 465) and plain (port 25) also rewritten to use manual `smtp.Client` for consistency
- Clarified when to use each mode — STARTTLS/587 is the correct choice for most mail servers including Mailu

### Added
- **Skip TLS certificate verification** checkbox in Settings — for self-signed certs or during certificate transitions (e.g. switching CA providers); labelled clearly as a security trade-off

---

## [0.0.18] — 2025-04-20 · SMTP Email Notifications

### Added
- **Email (SMTP) section** in Settings — host, port, security (STARTTLS / TLS / None), username, password, from, to (comma-separated), skip-verify
- Password field never pre-fills — blank on save means "keep existing"; prevents accidental exposure
- **Test Email** button — sends a real test message immediately; shows success or error inline
- **Cert-expiry email** — fires alongside (or instead of) the webhook when a custom certificate is within the configured threshold; subject: `[CaddyUI] Certificate expiring: domain.com (X days left)`; body includes domain, days remaining, expiry date, and link to /certificates
- **Upstream health notifier** — new background goroutine checks every server's Caddy API every 5 minutes; sends email and/or webhook notification on state transitions (healthy → down, down → recovered); subject: `[CaddyUI] Upstream host:port down on ServerName`
- Notifier status panel updated to show upstream check timestamp and recent upstream alerts (last 10, newest first) with colour coding (red = down, green = recovered)
- `POST /settings/test-email` endpoint
- Both cert and upstream notifiers started from `StartNotifier()` at boot

### Changed
- `runNotifierCheck` no longer exits early if only SMTP is configured (previously required a webhook URL)
- Cert notifier now iterates all servers instead of hardcoding `server_id = 1`

---

## [0.0.17] — 2025-04-20 · Sidebar Viewport Lock

### Fixed
- Sidebar scrolled away on long proxy host lists — profile and version footer disappeared off the bottom of the screen
- Outer layout wrapper changed from `min-h-screen` to `md:h-screen md:overflow-hidden` — desktop viewport is now exactly the screen height
- Main content area gets `md:overflow-y-auto` so the page content scrolls independently inside the right panel
- Sidebar nav already had `flex-1 overflow-y-auto` so nav items scroll within the sidebar if there are many; footer stays pinned

### Unchanged
- Mobile layout uses `min-h-screen` (normal scroll) — the sidebar is `fixed` on mobile so the viewport trick isn't needed

---

## [0.0.16] — 2025-04-19 · Upstream Health Fix for Docker Hostnames

### Fixed
- Proxy hosts using Docker-internal container names (e.g. `gitlab`, `snipeit-app`, `postgres`) showed a red health indicator even though the services were running correctly
- Root cause: CaddyUI was making direct TCP/HTTP probes from its own container — Docker-internal hostnames are only resolvable within the Caddy container's network, not from the CaddyUI container
- Fix: `apiUpstreamHealth` now calls Caddy's own admin API (`GET /reverse_proxy/upstreams`) first; Caddy can resolve its own upstream names correctly and reports `fails` count
- Falls back to a direct probe only for upstreams not yet registered in Caddy's upstream pool (e.g. first sync)
- Added `fetchCaddyUpstreams(adminURL)` helper; `caddyUpstreamInfo` struct (`address`, `num_requests`, `fails`)

---

## [0.0.15] — 2025-04-19 · Multi-User Proxy Ownership

### Added
- **User role** — new role alongside admin; added "User" radio in user creation/edit form
- `owner_id INTEGER NULL` column added to `proxy_hosts`, `redirection_hosts`, `raw_routes` via automatic migration on startup (NULL = global / admin-created)
- Non-admin users see and manage only the resources they created; admin sees everything
- **Owner column** appears in proxy host, redirection, and advanced route lists when logged in as admin
- Non-admin trying to edit/delete another user's resource gets a 403
- Domain conflict check always uses the full admin view — prevents a user from registering a domain already claimed by another user
- `ListProxyHosts`, `ListRedirectionHosts`, `ListRawRoutes` updated to accept `viewerID` and `isAdmin` parameters

### Changed
- Create handlers now set `owner_id` to the current user's ID (admins create global resources with NULL by default unless they switch to a user account)

---

## [0.0.14] — 2025-04-18 · Update Notification Badge

### Added
- Amber badge in the sidebar footer showing the latest available version when a newer Docker Hub tag exists
- Polls `hub.docker.com/v2/repositories/applegater/caddyui/tags/` on page load; result cached in-memory for 1 hour
- Semantic version comparison (`semverGT`, `semverValid`, `semverParts`) — only shows if the remote tag is strictly greater than the running version
- Badge text: `↑ vX.Y.Z available`; click to dismiss for that version (stored in localStorage under `caddyui-update-dismissed`)
- Does not show in `dev` builds (version string must be a valid `vX.Y.Z` tag)
- `GET /api/version-check` endpoint returns `{current, latest, has_update}`

---

## [0.0.13] — 2025-04-18 · UI Consistency & Dark Mode Overhaul

### Changed
- **Spacing** — header `mb-6` → `mb-8` across all list pages for consistent breathing room
- **Button padding** — `px-3 py-2` → `px-4 py-2` on all primary action buttons
- **Form labels** — changed from all-caps `text-xs uppercase tracking-wider text-ink-500` to `text-sm font-medium text-ink-800` for better readability
- **Focus rings** — `focus:ring-brand-100` → `focus:ring-brand-500/20` for more visible keyboard navigation
- **Breakpoints** — `lg:table` / `lg:hidden` → `md:table` / `md:hidden` on advanced routes and servers pages; tables appear at 768 px instead of 1024 px
- **Toggle labels** — mobile "on" / "off" → "enabled" / "disabled" to match desktop
- **Empty states** — all pages now have consistent icon + message + action link; padding standardised to `px-5 py-16`
- **Hint text** — `text-ink-400 mt-1` → `text-ink-500 mt-1.5` for better contrast

### Fixed
- Dark mode was missing overrides for many Tailwind utility classes — complete colour family set added to `app.css`:
  - Brand (green): `bg-brand-50/100`, `text-brand-600/700/800`, hover states, `border-brand-200`
  - Red (errors/delete): `bg-red-50`, `border-red-200`, `text-red-500/600/700/800`
  - Amber (warnings): `bg-amber-50`, `border-amber-200`, `text-amber-800`
  - Blue (HTTP codes): `bg-blue-50`, `border-blue-200`, `text-blue-700`
  - Purple (admin badges): `bg-purple-50/100`, `border-purple-200`, `text-purple-700`
  - Code/pre blocks: `bg-ink-900` retained in dark mode

---

## [0.0.12] — 2025-04-18 · Build System & Caddy Version Display

### Fixed
- `var Version = "dev"` was declared before the import block, causing a Go compile error (`imports must appear before other declarations`)
- Moved the declaration to after all imports and function definitions

### Added
- `ARG VERSION=dev` in Dockerfile — version can now be injected at build time: `docker build --build-arg VERSION=v0.0.12 .`
- `-ldflags "-s -w -X main.Version=${VERSION}"` baked into the Docker build RUN command
- Caddy server version field on the Servers page — manually set via the server edit form; displayed as a badge next to each server in the list and on the dashboard; hint text suggests `docker exec caddy caddy version`

---

## [0.0.1 – 0.0.11] — Initial Development

The first phase of the project built the entire foundation from scratch.

### Authentication
- First-run setup wizard — detects an empty database and prompts to create the initial admin account before anything else is accessible
- Login page with email + password; session cookie issued on success
- bcrypt password hashing (cost 12)
- Logout with session invalidation
- TOTP / 2FA — per-user setup via QR code scan; enforced on login when enabled; backup handled by re-setup

### Proxy Hosts
- Full CRUD — create, list, edit, delete
- Fields: domains (space-separated), forward scheme/host/port, enabled toggle, custom certificate selector
- Enable/disable toggle directly from the list page (no full edit required)
- Validation: duplicate domain detection (globally across all hosts), required fields
- Sync to Caddy on create/edit/delete — changes go live immediately via admin API

### Redirections
- Full CRUD for hostname → hostname redirects
- HTTP code selector (301, 302, 307, 308)
- Forward scheme selection
- Enable/disable toggle from list

### Advanced Routes
- Raw JSON editor with syntax reference
- Paste Caddyfile block → adapted to JSON via Caddy's `/adapt` API endpoint
- Stores original Caddyfile source alongside compiled JSON; source shown in list

### Certificates
- Upload PEM cert + key (paste into textarea)
- Reference on-disk cert/key by file path
- Certificate name and domain display
- Expiry parsed from PEM and shown in list
- In-use check before delete (won't delete if referenced by any host)

### Dashboard
- Server status card with online/offline badge and last-contact timestamp
- Six stat tiles: proxy hosts, enabled, disabled, redirections, advanced routes, certificates
- Recent proxy hosts table
- Certificate expiry warning banner (within 30 days)
- System stats (uptime, load, memory) fetched from `/proc` on the CaddyUI host

### Multi-Server
- Caddy Servers CRUD page (admin only)
- Server picker dropdown in the sidebar — sets a session cookie, redirects back to current page
- All resources scoped to the selected server
- Background health poller every 30 seconds

### Import from Caddy
- Reads the full live JSON config from the Caddy admin API
- Maps `reverse_proxy` routes to proxy host records
- Maps `redir` routes to redirection records
- Shows a summary of what was imported and what was skipped

### Users (admin only)
- Create, edit, delete users
- Role assignment: admin
- Password reset by admin

### Activity Log
- Persistent log of every action (create, edit, delete, sync, import, login, settings change)
- Columns: actor, action, target, detail, success, timestamp, server

### Snapshots
- Manual snapshot with a list of saved snapshots
- Auto-snapshot before every Caddy sync
- Download any snapshot as a file

### Settings
- Webhook URL for certificate expiry notifications
- Days-before-expiry threshold (default 14)
- Database backup download

### Sync Engine
- `SyncCaddy()` assembles the full Caddy JSON config from the database (all enabled hosts, redirections, raw routes, and certificates for the current server)
- Pushes to Caddy's `POST /load` endpoint — atomic replacement of the running config
- Optional startup sync via `CADDYUI_SYNC_ON_START=1`; waits up to 60 s for Caddy to become reachable before syncing

### PWA & UI
- Web app manifest with 192 and 512 px icons
- Service worker with cache-first strategy for static assets
- Mobile-responsive layout with collapsible sidebar
- Dark mode toggle with localStorage persistence and `prefers-color-scheme` detection
- Tailwind CSS via CDN — no build step

---

[1.0.0]: https://github.com/X4Applegate/caddyui/releases/tag/v1.0.0
[0.0.20]: https://github.com/X4Applegate/caddyui/releases/tag/v0.0.20
[0.0.19]: https://github.com/X4Applegate/caddyui/releases/tag/v0.0.19
[0.0.18]: https://github.com/X4Applegate/caddyui/releases/tag/v0.0.18
[0.0.17]: https://github.com/X4Applegate/caddyui/releases/tag/v0.0.17
[0.0.16]: https://github.com/X4Applegate/caddyui/releases/tag/v0.0.16
[0.0.15]: https://github.com/X4Applegate/caddyui/releases/tag/v0.0.15
[0.0.14]: https://github.com/X4Applegate/caddyui/releases/tag/v0.0.14
[0.0.13]: https://github.com/X4Applegate/caddyui/releases/tag/v0.0.13
[0.0.12]: https://github.com/X4Applegate/caddyui/releases/tag/v0.0.12
