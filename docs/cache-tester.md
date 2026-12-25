# Experimental HTTP cache (testers wanted)

> **For testing only. Do not use this in production.** The cache library still has known bugs, and visitors could get outdated or broken files. Try it on a test server or with a site that doesn't matter.

CaddyUI can keep copies of static files (CSS, JavaScript, images, fonts) in Caddy's memory, so repeat visits don't reach your server. It uses [Souin](https://github.com/darkweak/souin) through [`cache-handler`](https://github.com/caddyserver/cache-handler). Issue: [#304](https://github.com/X4Applegate/caddyui/issues/304).

The normal Caddy image does **not** contain the cache. You need the tester image.

## Turn it on

1. Use CaddyUI v2.80.0 or newer.
2. On your **test** server, change the Caddy image to `applegater/caddyui-caddy:cache-tester` and recreate the Caddy container. If CaddyUI copies the host to other servers, they need this image too.
3. In CaddyUI, open **Middleware Profiles**, create a profile, tick **Enable the HTTP cache**, and save.
4. Pick that profile on a proxy host.
5. Load a CSS or image file twice. The second response has a `Cache-Status` header with `hit`.

Your server must mark files as cacheable, for example with `Cache-Control: public, max-age=3600`. Files without that aren't cached. `max-age` also decides how long a file stays in the cache. The TTL in the profile is only used when the server says `public` without a `max-age`.

## Turn it off, before you change the image back

1. In CaddyUI, turn the cache off in **every** profile that uses it, and save.
2. Then change the Caddy image back to `:stable`.

**The order matters.** A normal Caddy doesn't know the cache. If the cache is still in the saved config, Caddy **doesn't start** on the normal image, and all sites on that server are down. If that happens, change the image back to `:cache-tester`, turn the cache off in CaddyUI, and try again.

## What it does for safety

- Only `GET` and `HEAD` requests without a `Cookie` or `Authorization` header use the cache.
- Only paths that match the pattern in the profile are cached. The default is static files. If the host changes the path, for example by stripping a prefix, the pattern sees the changed path.
- Responses that set a cookie, or that aren't marked cacheable, are never stored.
- Every proxy host has its own part of the cache, so hosts never share files.
- Only hosts that belong to an administrator use the cache. On a host of a non-admin account, the profile's cache is left out.
- Hosts that use client certificates never use the cache.
- Files over 256 KB aren't stored, and only a few hundred files fit at a time. In our tests, Caddy's memory use stayed around 640 MB, even with thousands of different files.

## Known limits

- **No automatic security updates.** The weekly rebuild of the normal image does not include `:cache-tester`. Don't leave it running for long.
- There is no button to empty the cache. If a wrong file was cached, restart Caddy.
- Visitors your server recognises by something else, such as an `X-API-Key` header or their IP address, share the same cached files. Don't cache personal content.
- Files that match the pattern are held in memory until they are complete, also when they are too big to store. Don't add downloads or video streams to the pattern.
- A file your server needs more than 120 seconds for fails with error 504.
- There is no "serve old files while refreshing" setting. The library can send a file twice in one response with it ([souin#846](https://github.com/darkweak/souin/issues/846)).
- Caddy uses a little more memory after each save in CaddyUI while the cache is on. Restarting Caddy frees it.

## Tell us how it went

Please post in [#304](https://github.com/X4Applegate/caddyui/issues/304): what you tested, what worked, and what didn't. The `Cache-Status` header of a wrong response helps a lot.
