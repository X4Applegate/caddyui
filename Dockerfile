# Run the build stage on the builder's native platform and cross-compile for
# the target: no QEMU emulation, and the scratch final stage has no RUN steps,
# so one Dockerfile produces both linux/amd64 and linux/arm64 images.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build

# Install ca-certificates and tzdata in the build stage so they can be
# copied into the scratch final image.
# Create a dedicated non-root user.
RUN apk add --no-cache ca-certificates tzdata && \
    addgroup -S -g 10001 caddyui && \
    adduser  -S -G caddyui -u 10001 caddyui

WORKDIR /src
COPY . .

# v2.27.0: the Inter variable font is now COMMITTED at
# web/static/fonts/InterVariable.woff2 rather than curl'd here, and htmx
# is gone entirely (nothing ever used it). v2.12.39 fetched both at build
# time, which meant `go build` from a plain git clone produced a binary
# whose embed.FS was silently missing them — every GitHub release archive
# shipped a UI that 404'd on both files (issue #37). Committing the asset
# keeps the source tree and the Docker image byte-identical, and
# web/embed_test.go now fails the build if either goes missing again.
#
# v2.12.43: also vendor a precompiled auth.css for unauthenticated
# pages — drops cdn.tailwindcss.com from /login / /setup /
# /reset-password / /forgot-password / /accept-invite. Authenticated
# pages still use the CDN runtime (300+ classes need the JIT). The
# auth.css file is committed pre-built (see tailwind.unauth.config.js
# + web/tailwind.input.css for the source). Re-run this command to
# refresh it after adding new classes to those pages:
#
#   docker run --rm -v "$PWD":/src -w /src alpine sh -c '
#     apk add --no-cache curl && \
#     curl -fsSL https://github.com/tailwindlabs/tailwindcss/releases/download/v3.4.15/tailwindcss-linux-x64 \
#       -o /usr/local/bin/tailwindcss && chmod +x /usr/local/bin/tailwindcss && \
#     tailwindcss -c tailwind.unauth.config.js -i web/tailwind.input.css \
#       -o web/static/auth.css --minify
#   '
#
# Full self-host of Tailwind (replacing the CDN on authenticated pages
# too) was attempted in v2.12.41 but reverted: on residential-ISP
# installs the global CDN's TTFB from Google's PageSpeed test geography
# beats a home server. If you move CaddyUI to a low-latency VPS, the
# trade-off flips and re-enabling becomes worthwhile — see git history
# (commit 7751ee3) for the original config.
# Multi-arch: build with `docker buildx build --platform linux/amd64,linux/arm64`.
# The embedded web/static assets are verified by `go test ./web/` below, so a
# builder that silently drops files from the build context fails the build
# instead of shipping a UI that 404s (issue #37).

ARG VERSION=dev
ARG TARGETOS=linux
ARG TARGETARCH
RUN go mod tidy && \
    go test ./web/ && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build \
      -ldflags="-s -w -X main.Version=${VERSION}" \
      -o /out/caddyui ./cmd/caddyui

# T-1402: ship the license paperwork with the binary. THIRD_PARTY_NOTICES is
# generated from the module list embedded in /out/caddyui itself (what
# `go version -m` prints), with each module's license text read from the
# module cache the build just filled, so it cannot drift from what ships.
# The generator also enforces the license policy: a linked module with no
# license (not on tools/thirdpartynotices/policy.txt's known list) or with a
# GPL/AGPL/LGPL/SSPL/BUSL or otherwise non-permissive license fails the build.
# The tool is built for the build platform (no GOOS/GOARCH): it only reads the
# target binary, it never ships.
RUN mkdir -p /out/licenses && \
    cp LICENSE NOTICE /out/licenses/ && \
    { echo "/etc/ssl/certs/ca-certificates.crt and /usr/share/zoneinfo are copied from these Alpine Linux packages:"; \
      apk info -v 2>/dev/null | grep -E '^(ca-certificates-bundle|tzdata)-[0-9]' | sed 's/^/  /'; \
      echo; \
      echo "ca-certificates-bundle (MPL-2.0 AND MIT) is Mozilla's list of trusted CA certificates,"; \
      echo "packaged by Alpine. Source: https://gitlab.alpinelinux.org/alpine/ca-certificates"; \
      echo "and https://gitlab.alpinelinux.org/alpine/aports/-/tree/master/main/ca-certificates"; \
      echo "tzdata (public domain) is the IANA time zone database: https://www.iana.org/time-zones"; \
    } > /tmp/image-extra.txt && \
    cd tools/thirdpartynotices && \
    CGO_ENABLED=0 go build -trimpath -o /tmp/thirdpartynotices . && \
    /tmp/thirdpartynotices -binary /out/caddyui -name caddyui \
      -extra /tmp/image-extra.txt -o /out/licenses/THIRD_PARTY_NOTICES && \
    chmod 0755 /out/licenses && chmod 0644 /out/licenses/*

# Pre-create the data directory with the correct ownership so the volume
# initialises correctly when Docker creates it on first run.
RUN mkdir -p /out/data && chown 10001:10001 /out/data

# Pre-create /tmp so stdlib / third-party code that calls os.TempDir() has
# a writable directory at runtime. The backup handler is defensive (writes
# next to the DB instead, v2.7.5) but leaving /tmp missing would silently
# break anything else that reaches for it (mime/multipart uploads, etc.).
# 1777 is the standard sticky world-writable mode so any UID can use it.
RUN mkdir -p /out/tmp && chmod 1777 /out/tmp

# ── Final stage: scratch ──────────────────────────────────────────────────
# scratch has no shell, no package manager, and no OS packages, so there
# are zero OS-level CVEs in the final image.
FROM scratch

# HTTPS trust roots (needed for Turnstile verification, webhooks, update checks)
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/

# Timezone database (needed for correct time formatting in logs and schedules)
COPY --from=build /usr/share/zoneinfo /usr/share/zoneinfo

# User/group files so USER directive and the app can resolve the username
COPY --from=build /etc/passwd /etc/passwd
COPY --from=build /etc/group  /etc/group

# Application binary
COPY --from=build /out/caddyui /app/caddyui

# LICENSE, NOTICE and THIRD_PARTY_NOTICES (T-1402).
COPY --from=build /out/licenses /usr/share/licenses/caddyui

# Pre-created data directory (owned by caddyui uid 10001)
COPY --from=build --chown=10001:10001 /out/data /data

# World-writable /tmp (1777). v2.7.5 added this; --chmod preserves mode
# through the multi-stage COPY so non-root uid 10001 can write temp files.
# Without 1777, SQLite returns SQLITE_IOERR_GETTEMPPATH (6410) on any query
# that needs to spill a large sort to disk (e.g. GROUP BY host, ORDER BY views
# across millions of rows) — manifests as silently-empty analytics tables.
COPY --chmod=1777 --from=build /out/tmp /tmp

USER 10001

EXPOSE 8080
# SQLITE_TMPDIR: VACUUM (Settings → Analytics → Reclaim space) writes its
# working copy to a temp directory; the scratch image has no /tmp.
ENV SQLITE_TMPDIR=/data \
    CADDYUI_DB=/data/caddyui.db \
    CADDYUI_LISTEN=:8080 \
    CADDY_ADMIN_URL=http://caddy:2019
VOLUME ["/data"]
ENTRYPOINT ["/app/caddyui"]
