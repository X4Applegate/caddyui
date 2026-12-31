# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| Latest `2.x` release | ✅ Active — fixes ship on top of the newest release |
| Older `2.x`          | ⚠️ Please upgrade to the latest before reporting |
| `1.x` and earlier    | ❌ No longer supported — upgrade to the latest `2.x` |

Always run the most recent release; CaddyUI ships frequently and security fixes are not backported to older versions.

---

## Reporting a Vulnerability

**Please do not open a public GitHub Issue for security vulnerabilities.**

Report security issues privately by emailing:

**admin@richardapplegate.io**

Include in your report:

- A description of the vulnerability and its potential impact
- Steps to reproduce or a proof-of-concept (PoC)
- Affected version(s)
- Any suggested remediation if you have one

You will receive an acknowledgement within **72 hours**. If the vulnerability is confirmed, a fix will be prioritised and a patched release issued. You will be credited in the release notes (unless you prefer to remain anonymous).

---

## Security Design

### Authentication

- Passwords hashed with **bcrypt** (cost factor 12)
- Sessions use cryptographically random tokens stored in HTTP-only, SameSite=Lax cookies
- Optional **TOTP 2FA** per user (RFC 6238)
- First-run setup creates the admin account; no default credentials

### Transport

- CaddyUI itself is a plain HTTP server — it is designed to sit **behind Caddy** (which handles TLS termination)
- All state-changing routes use POST and require a per-session **CSRF token** (since v2.29.0), on top of the browser's SameSite=Lax cookie policy
- CaddyUI serves its own pages under a **Content-Security-Policy**. The sign-in, setup and password-reset pages use a vendored stylesheet; the authenticated pages still load the Tailwind CSS runtime from `cdn.tailwindcss.com`, which is why the policy allows inline script and `eval`. Self-hosting it is on the roadmap — until then, treat that CDN as part of your trust base.
- The Caddy admin API URL is configured server-side and never exposed to the browser

### Roles and the admin boundary

CaddyUI has three roles: **admin**, **user** (a customer or teammate who manages the resources they own) and **view** (read-only). Everything that exposes or replaces the live Caddy configuration, the database or stored credentials is **admin-only**: the live config page, database backup, snapshots (list, download, restore, upload), Import from Caddy, the Porkbun certificate import, notifier status, settings, users and the fleet list. Certificate export to a directory, pushing a certificate to other servers and copying certificates between servers are admin-only too.

A **user** account's proxy hosts, redirections and Advanced routes become Caddy routes that run with Caddy's full power, so CaddyUI inspects the *generated* route for every non-admin-owned resource, both when it is saved and again whenever the config is built (so a row stored by any path — UI, REST API, import, AI tool, clone — is covered):

- upstreams may not be loopback, link-local, cloud-metadata or any registered Caddy node's admin API, and may not use unix sockets, placeholders or dial-syntax tricks; the `Host` override and forward-proxy / forward-auth URLs are held to the same rule
- a Caddy node's admin API is recognised by its host name and by its addresses (the IP in its URL, or every address its name has resolved to): every port of a private address, the admin port of a public one. When that admin port is 80 or 443 on a public address and the server record has admin credentials, only the name is refused (an admin API behind authentication on a web port shares the address with every site on it); without credentials that port is refused like any other admin port. While a node's admin name has never been answered by DNS, non-admin accounts cannot save new upstreams on private addresses or on that node's admin port; stored routes stay deployed
- `file_server`, `templates`, `acme_server`, dynamic upstreams and a custom upstream DNS resolver are refused
- `{env.…}`, `{file.…}` and Caddyfile `{$…}` placeholders are refused (Caddy expands them at request time, which would let a user read the Caddy process's environment — where the DNS API token usually lives — and any file the Caddy container can read); Caddyfile text containing them, or importing anything but a snippet by name, is refused *before* it is sent to Caddy
- proxy host domains must be plain hostnames and custom health checks are limited to GET/HEAD, because CaddyUI's own probes build URLs from them

**Dial-time check (guarded transport).** On a Caddy that has CaddyUI's `caddyui_guarded` module (the `applegater/caddyui-caddy` image), a non-admin route's upstream connections are also checked at connect time, so a hostname that later resolves to a forbidden address is refused (DNS rebinding). An administrator can turn this off per server (**Caddy servers** → **Guarded transport** → turn off), which is meant for going back to a stock Caddy image: the server's config then no longer references the module and non-admin upstreams are checked at save time only. The change is admin-only and written to the Activity Log. See README → "Switching Caddy images" for the order of steps and the recovery when a stock Caddy refuses to start from an `autosave.json` that uses the module.

Admins are never restricted by these rules.

Sign-in protection: set `max_login_attempts` (Settings → Security) to lock an address out after repeated failures; second-factor guesses are limited per login attempt and per account regardless of that setting, and a password change signs the account out everywhere.

Set **`CADDYUI_PUBLIC_URL`** (for example `https://caddyui.example.com`) so password-reset and invitation emails link to your real address; without it (or an OIDC redirect URL) the link falls back to the request's `Host` header.

### Data

- Data is stored in an embedded **SQLite** file by default, or an optional **MariaDB** backend, on infrastructure you control
- Credentials are not logged: the request log records the path only (never the query string, where one-time tokens travel), and webhook / ntfy URLs and `CADDY_ADMIN_URL` passwords are redacted from other log lines. Nothing is transmitted to a third party except what you configure (webhooks, SMTP, AI backends, DNS providers)
- SMTP passwords are stored in the SQLite settings table (encrypted at rest only if you use full-disk encryption on the host)

### Dependencies

Core runtime dependencies are minimal:

| Package | Purpose |
|---|---|
| `go-chi/chi` | HTTP routing |
| `modernc.org/sqlite` | SQLite (no CGo) |
| `go-sql-driver/mysql` | optional MariaDB backend |
| `golang.org/x/crypto` | bcrypt + TOTP primitives |
| `pquerna/otp` | TOTP code generation/verification |

All dependencies can be audited in `go.mod` / `go.sum`.

#### How `go.mod` is watched for advisories, and what each check misses

Four checks cover the Go module set, and they look at different things. No single one of them is sufficient, which is the point of the table:

| What | Covers | Source |
|---|---|---|
| Dependabot `gomod` | everything in `go.mod`, direct **and indirect** | GitHub's **global** advisory database |
| `scripts/check-pinned-modules.sh --gomod` (weekly) | everything `go list -m all` selects, direct **and indirect** | GitHub's **repo-scoped** advisory list |
| `scripts/check-pinned-modules.sh` (weekly) | the `--with` plugin pins in `Dockerfile.caddy`, plus the base image and the built binary's module graph | OSV **and** GitHub's **repo-scoped** advisory list |
| `govulncheck` (every CI run, report-only) | **reachability** — whether a vulnerable symbol is actually called | `vuln.go.dev` |

Dependabot does work on `go.mod`, including indirect dependencies: 19 Go advisories have been raised against this repo and all are now fixed, among them `GHSA-mgcc-cww5-fp2q` against `github.com/go-jose/go-jose/v4`, an indirect dependency.

**But it is keyed on GitHub's global advisory database, and that index omits advisories with no CVE id.** So `go.mod` has the same blind spot the `--with` pins had before their GitHub cross-check was added, for the same reason — and it is not theoretical:

> Five advisories against `github.com/go-jose/go-jose/v4` were published 2026-10-30 with **no CVE id**, affecting `<= v4.1.6` and fixed in `v4.1.7`: `GHSA-v6h2-qj3f-2h6v`, `GHSA-c67m-wr4h-2ccg`, `GHSA-p9j4-2j95-j4rv` (medium), `GHSA-r39w-98wm-9pp6`, `GHSA-27pc-rm86-68pq` (low). Measured 2026-11-12: all five are absent from OSV, absent from GitHub's global advisory database, and have raised **no Dependabot alert** — while `repos/go-jose/go-jose/security-advisories` returns all five. Every advisory Dependabot *has* raised here carries a CVE id.
>
> **The exposure is fixed separately** by the bump to `v4.1.9` (past the `v4.1.7` that patches all five); this section is about the *detection* gap that let it sit unnoticed, which is why the example is kept at `4.1.6`.

The pattern is consistent across all three of this repo's advisory blind spots (the plugin pins, `go.mod`, and the Caddy base below): **a CVE-less advisory is visible only on the per-repository endpoint.** Any check built on an ecosystem-scoped or global index inherits the gap, whichever provider it comes from.

`govulncheck` does **not** close this gap either — verified 2026-11-12 against `vuln.go.dev` (DB of 2026-11-11): it reports none of the five. Its database is CVE-keyed like the other two.

**This gap is now closed.** `check-pinned-modules.sh --gomod` asks the repo-scoped endpoint for CaddyUI's own module set, exactly as it already did for the `--with` pins, and the weekly workflow passes it. It reads `go list -m all` rather than the `require` block, so the transitive graph is included — `go-jose/v4` was reached as an `// indirect` dependency, the shape a `require`-only read is weakest on; when the toolchain is unavailable it falls back to `require` and says so in the report, because a narrower input must not be reported as the wider one.

Verified as a disproof, the same way the plugin-pin cross-check was: at `go-jose/v4@4.1.6` the check reports **exactly five** advisories, at `4.1.7` **zero** — while OSV at the same version, GitHub's global `ecosystem=go` index, and `govulncheck` each report **zero** at 4.1.6. The global index does return six advisories for that module, and **every one carries a CVE id**; none is among the five. Covered by `scripts/test-pinned-module-gomod-sweep.sh`.

A partial sweep is reported as partial, never as clean: a module whose endpoint did not answer is counted as unswept, reaches the error verdict, and suppresses the all-clear sentence — an exhausted rate limit must not read as "no advisories".

`govulncheck` now runs on every CI build as its own **report-only** job, for a different reason: it is the only one of these checks that reports **reachability**, and run on 2026-11-12 it found a called stdlib vulnerability no other check surfaces — `GO-2026-6859` (HTTP/1 server crash via a `MaxBytesReader` header race in `net/http`), reachable from this code and fixed in Go 1.27.4. Dependabot does not track the toolchain version, and Trivy's image scan compares against the previous image rather than against upstream.

It is report-only on purpose: a called stdlib finding is fixed by a toolchain bump that is not always available the moment the advisory lands — `GO-2026-6859` would have failed the job until Go 1.27.4 shipped — and a gate that fails on something the repo cannot act on gets switched off. The job also builds `govulncheck` with the repo's own toolchain, because a binary built with an older Go cannot analyse a newer one and fails as a check that silently stopped checking.

The **Caddy base image's own** module set is swept by `check-pinned-modules.sh --binary` (the base image and the built binary's module graph); the section below is maintained by hand for findings that need a human read.

### AI Assistance

Development is assisted by Claude (Anthropic). No secrets, credentials, database contents, or user data are shared with Claude — only code structure and logic.

### Caddy base advisories (resolved in the published image as of v2.68.12)

Five CVE-less advisories published 2026-11-04 affected Caddy **2.11.7** and earlier, including one
**high** (`GHSA-r766-rf9f-588h`: `Host`/`:authority` values with dot segments escaping a
`{host}`-based document root). **All five are fixed in Caddy 2.11.8. This repository's `Dockerfile.caddy` builds on
2.11.9**, which no Caddy advisory affects.

> **The published image now carries the fix.** `applegater/caddyui-caddy:stable` resolves to the
> v2.68.12 artifact, whose binary reports **caddy v2.11.9** — verified by running `caddy version`
> out of the pulled image, not inferred from the tag. So none of the five apply to the image you
> pull today.
>
> **Pulling a fixed image is not the same as running one.** A container keeps executing the image
> it was created from, and because the tag *string* never changes, `docker compose pull` followed
> by `up -d` can exit successfully having replaced nothing — a container will report
> `applegater/caddyui-caddy:stable` in its configuration while still running an older build. If
> your proxy has not been recreated since v2.68.12 published, treat it as still affected and keep
> the preconditions below — in particular, do not build a document root from `{host}`. The only
> check that settles it is reading the version back out of the *running* container:
>
> ```sh
> docker compose pull caddy && docker compose up -d caddy
> docker exec <container> sh -c 'caddy version'    # expect v2.11.9
> ```
>
> `--force-recreate` without a `pull` is not sufficient: if the local `:stable` tag is itself a
> stale pull, the recreate reuses the cached image and reports success while changing nothing. In
> Portainer use **Re-pull image** rather than a plain Recreate. Use `sh -c` because `caddy` is not
> at a fixed path on every image.

None carried a CVE id, so none appeared in OSV or in CVE-keyed scanners — they were visible only
through GitHub's repository advisory endpoint. That blind spot is why the pinned-module watcher
cross-checks that endpoint per repository, and why a green image-gate scan is not on its own evidence
that a base image is clean.

If you run an older `caddyui-caddy` image, upgrade. Builds from 2.11.7 or earlier remain affected,
and the preconditions were admin-authored config: a `root` built from `{host}`, a `php_fastcgi` site,
`file_server` with the data directory fallen back to `./caddy`, or a `file` matcher or `rewrite` using
the file-matcher remainder. CaddyUI generates none of those, and `file_server`, `templates` and
`acme_server` are admin-only — see *Roles and Permissions*.

### Caddy image module advisories (fixed in v2.80.2)

`applegater/caddyui-caddy` up to v2.80.1 contains **Coraza 3.8.1**, the **OWASP Core Rule Set 4.25.0**
and a **smallstep/certificates** build from before 0.31.0. In December 2026 all three projects
published advisories without a CVE number: 116 cover Coraza 3.8.1 (5 high), 14 cover the rule set
4.25.0 (1 critical; a few of these are older, and two have a CVE number) and 8 cover
smallstep/certificates (2 critical). Trivy reports none of them for this image, so a clean scan of an
older image proves nothing here.

You are affected only if you use the part in question:

- **Coraza and its rules:** a middleware profile with the WAF on, or your own `coraza_waf` route. Some crafted
  requests get past a rule, and some use too much CPU or memory.
- **smallstep/certificates:** your own `acme_server` route. CaddyUI never creates one and refuses it
  in routes from non-admins. Caddy's internal CA (`tls internal`) doesn't use the affected code.

Update the image to v2.80.2 or later. If you use the WAF, read the v2.80.2 notes in
[CHANGELOG.md](CHANGELOG.md) first: very large requests are now refused, and one old setting format
makes the new rule set block every request.

### Why the Caddy image runs as root (Trivy `DS-0002`, acknowledged)

Trivy reports `DS-0002` ("Image user should not be 'root'") on `applegater/caddyui-caddy`. That is a
deliberate, measured decision, not an oversight, and it is recorded here because the image gate pins
an **empty** ignore file on purpose — no `.trivyignore` hides it, so every hand scan will show it and
this section is the acknowledgement.

**Why the default stays root.** Every image published so far ran Caddy as root, so every existing
deployment's state is root-owned and private. Measured on volumes written by the published image:
`/data/caddy/pki` is `root:root 0700`, the CA and certificate keys are `0600`, and
`/config/caddy/autosave.json` is `root:root 0600`. Started on those same volumes as a non-root user,
Caddy exits at once with `open /config/caddy/autosave.json: permission denied` — an upgrade would take
the proxy down. TLS keys bind-mounted from the host (`/etc/ssl/private/*.key`, `root 0600`, the usual
layout) become unreadable the same way. An entrypoint that `chown`s at start does not help: it must
itself run as root (so `DS-0002` stays), and it would rewrite the ownership of host bind mounts that
other software on the host may rely on.

**What already limits it.** The `caddy` binary carries the file capability
`cap_net_bind_service=ep`, so a non-root Caddy can bind :80 and :443 without any other privilege, and
the image is ready for non-root use whenever an operator opts in.

**Running it as non-root (opt-in).** Pick a uid, give it the state, then set `user:`:

```sh
docker run --rm -v caddy_data:/data -v caddy_config:/config --entrypoint chown \
  applegater/caddyui-caddy:stable -R 1000:1000 /data /config     # once, with Caddy stopped
```

```yaml
  caddy:
    user: "1000:1000"
```

Also make any host-mounted certificate keys and log directories readable/writable by that uid. Keep
`NET_BIND_SERVICE` in the container's capability bounding set: with `cap_drop: [ALL]` and no
`cap_add: [NET_BIND_SERVICE]`, the kernel refuses to exec the binary at all
(`exec /usr/bin/caddy: operation not permitted`), because the capability is marked effective on the
file. Verified with unprivileged-port binding disabled (`net.ipv4.ip_unprivileged_port_start=1024`)
when `caddy` is the container's first process. One combination does not work: that sysctl **plus**
`no-new-privileges` **plus** a `command:` that starts `/bin/sh -c '… exec caddy …'` (the shape the
shipped compose file uses) fails with `bind: permission denied`, because the shell starts without the
capability and `no-new-privileges` stops `exec` from granting it. Docker's default sysctl (`0`)
avoids the question. As non-root, Caddy also logs an error-level "failed to install root certificate"
line at start; it is harmless (it cannot write the system trust store) and does not affect serving.

Revisit this if a release can carry a migration that owners opt into explicitly (for example a
major version whose upgrade notes include the `chown` above). `DS-0026` (no `HEALTHCHECK`) is fixed:
the image probes Caddy's admin API — see `docs/dockerhub-caddy.md` → *Health check*.
---

### Hardening the Caddy admin endpoint

CaddyUI checks the upstreams of non-admin accounts against every address it knows for each Caddy admin endpoint. It cannot know addresses it does not see: a Caddy container on a second Docker network, or a fleet node's LAN, public or bridge address. When Caddy's admin endpoint listens on a wildcard address (`0.0.0.0:2019`, `:2019` — the `CADDY_ADMIN` of example compose files before the unix-socket default), it answers on all of them and does not check the `Host` header of admin requests. If you give accounts that are not administrators access to CaddyUI, bind the admin endpoint more narrowly. The servers page shows a warning for a server whose admin endpoint answers on every interface while non-admin accounts exist.

- **CaddyUI and Caddy on the same host (Docker Compose) — the shipped default:** use a unix socket on a volume shared by the two containers, and nothing listens on the network:

  ```yaml
  services:
    caddy:
      environment:
        CADDY_ADMIN: "unix//run/caddy-admin/admin.sock|0660"
      volumes:
        - caddy_admin:/run/caddy-admin
      command:
        - /bin/sh
        - -c
        - |
          mkdir -p /config/caddy /run/caddy-admin
          chgrp 10001 /run/caddy-admin && chmod 2750 /run/caddy-admin
          [ -f /config/caddy/autosave.json ] || echo '{}' > /config/caddy/autosave.json
          exec caddy run --config /config/caddy/autosave.json --resume --adapter json
    caddyui:
      environment:
        CADDY_ADMIN_URL: unix:///run/caddy-admin/admin.sock
        CADDYUI_CADDY_DIAL_HOST: caddy   # certificate checks dial caddy:443
      volumes:
        - caddy_admin:/run/caddy-admin
  volumes:
    caddy_admin:
  ```

  The socket directory belongs to group 10001 (CaddyUI's non-root user) with the setgid bit (`2750`), so the socket Caddy creates also belongs to group 10001. Mode `0660` then lets Caddy (root) and CaddyUI use it, and no other user can. A world-writable `0666` socket is not needed. The volume is mounted only in these two containers. Non-admin routes can never use a unix socket. The `chgrp` needs Caddy to start as root (the image default). If you run the Caddy container as another user, run CaddyUI with that user's group too (`group_add`). If CaddyUI runs as `user: "0:0"` (certificate export), the socket works as it is. To move an existing install from `0.0.0.0:2019` to the socket, see the README, "Upgrading to the unix-socket admin API".
- **Fleet nodes:** publish the admin port on the address CaddyUI reaches the node on only (for example its WireGuard address, `10.8.0.2:2019:2019`), never on every interface. `CADDY_ADMIN: 10.8.0.2:2019` works only with `network_mode: host`; in a normal (bridge) container Caddy cannot bind the host's address and exits.

  In a bridge container, keep Caddy's own Host check on by pinning the container's address on a network of its own and binding the admin endpoint to it, with the address CaddyUI uses as its origin:

  ```yaml
  services:
    caddy:
      image: applegater/caddyui-caddy:stable
      environment:
        # Fallback only: used whenever the config has no admin block (see below).
        CADDY_ADMIN: 0.0.0.0:2019
      ports:
        - "10.8.0.2:2019:2019"   # the WireGuard address only
        - "80:80"
        - "443:443"
      networks:
        edge:
          ipv4_address: 172.30.0.10
      healthcheck:
        disable: true            # the image's check cannot reach a pinned admin address
      # command / volumes as in the README (autosave.json, --resume)
  networks:
    edge:
      ipam:
        config:
          - subnet: 172.30.0.0/24   # any subnet no other Docker network uses
  ```

  Then set the admin block once, from the node, through the admin API (Caddy saves it to `autosave.json`, and CaddyUI keeps it when it pushes config):

  ```sh
  curl -X POST -H 'Content-Type: application/json' \
    -d '{"listen":"172.30.0.10:2019","origins":["10.8.0.2:2019"]}' \
    http://10.8.0.2:2019/config/admin
  ```

  Caddy then answers admin requests only with `Host: 10.8.0.2:2019`. Keep `CADDY_ADMIN: 0.0.0.0:2019`: if the admin block is ever lost — restoring an older snapshot that has none, for example — Caddy falls back to it, so the node stays reachable from CaddyUI (and the servers page warns about it again) instead of locking CaddyUI out.

  **A wrong address makes Caddy exit**, and with `--resume` it reads the same saved config on every start, so the container restart-loops (`listen tcp 172.30.0.99:2019: bind: cannot assign requested address`). To recover, move the saved config aside — `docker run --rm -v <caddy_config volume>:/config alpine mv /config/caddy/autosave.json /config/caddy/autosave.json.bad` — and start Caddy again: it comes up on the `CADDY_ADMIN` fallback with an empty config, and CaddyUI's next sync pushes the sites back.
- **`CADDY_ADMIN` is only the default:** an `admin` block in the Caddyfile or JSON config overrides it, so check the config as well as the environment. In a Caddyfile, delete the `admin` line, or point it at the socket: `admin "unix//run/caddy-admin/admin.sock|0660"`. In a running Caddy with `--resume`, the saved block is in `autosave.json`. Remove it with `curl -X DELETE <admin>/config/admin/listen`, or replace it with `curl -X POST -H 'Content-Type: application/json' -d '{"listen":"…"}' <admin>/config/admin`.
- **Firewall:** in either case, do not publish port 2019, and allow it only from the CaddyUI host. A Docker-published port bypasses `ufw`; restrict it in the `DOCKER-USER` chain.

## Threat Model Notes

- CaddyUI is intended for **private/internal network** deployment. Exposing it directly to the public internet without authentication hardening (strong password + TOTP) is not recommended.
- The Caddy admin API (`CADDY_ADMIN_URL`) should not be reachable from anything but CaddyUI. The shipped Docker Compose configuration puts it on a unix socket in a volume only Caddy and CaddyUI mount. A remote fleet node's admin port belongs on a WireGuard/private address only.
- Database backups contain hashed passwords and TOTP secrets — protect them accordingly.
