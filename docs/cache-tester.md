# Experimental HTTP cache (testers wanted)

> **For testing only. Do not use this in production.** The cache library still has known bugs, and visitors could get outdated or broken files. Try it on a test server or with a site that doesn't matter.

CaddyUI can keep copies of static files (CSS, JavaScript, images, fonts) in Caddy's memory, so repeat visits don't reach your server. It uses [Souin](https://github.com/darkweak/souin) through [`cache-handler`](https://github.com/caddyserver/cache-handler). Issue: [#304](https://github.com/X4Applegate/caddyui/issues/304).

The normal Caddy image does **not** contain the cache. You need the tester image.

## Turn it on

1. Use CaddyUI v2.80.0 or newer.
2. On your **test** server, change the Caddy image to `applegater/caddyui-caddy:cache-tester` and recreate the Caddy container.
3. In CaddyUI, open **Middleware Profiles**, create a profile, tick **Enable the HTTP cache**, and save.
4. Pick that profile on a proxy host.
5. Load a CSS or image file twice. The second response has a `Cache-Status` header with `hit`.

Your server must mark files as cacheable, for example with `Cache-Control: public, max-age=3600`. Anything else is not cached.

## Turn it off, before you change the image back

1. In CaddyUI, turn the cache off in **every** profile that uses it, and save.
2. Then change the Caddy image back to `:stable`.

**The order matters.** A normal Caddy doesn't know the cache. If the cache is still in the saved config, Caddy **doesn't start** on the normal image, and all sites on that server are down. If that happens, change the image back to `:cache-tester`, turn the cache off in CaddyUI, and try again.

## What it does for safety

- Only `GET` and `HEAD` requests without a `Cookie` or `Authorization` header use the cache.
- Only paths that match the pattern in the profile are cached. The default is static files.
- Responses that set a cookie, or that aren't marked cacheable, are never stored.
- Files over 256 KB aren't stored, and only a few hundred files fit at a time. In our tests, Caddy's memory use stayed around 640 MB, even with thousands of different files.
- Hosts that use client certificates never use the cache.

## Known limits

- Visitors your server recognises by something else, such as an `X-API-Key` header or their IP address, share the same cached files. Don't cache personal content.
- Files that match the pattern are held in memory until they are complete, also when they are too big to store. Don't add downloads or video streams to the pattern.
- There is no "serve old files while refreshing" setting. The library can send a file twice in one response with it ([souin#846](https://github.com/darkweak/souin/issues/846)).
- There is no button to empty the cache. Restarting Caddy empties it.

## Tell us how it went

Please post in [#304](https://github.com/X4Applegate/caddyui/issues/304): what you tested, what worked, and what didn't. The `Cache-Status` header of a wrong response helps a lot.
