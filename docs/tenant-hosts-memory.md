# Tenant hosts: kernel socket memory and the HTTP/2 window

For Caddy servers that host non-admin (tenant) accounts. See also the [2.69.9 changelog entry](../CHANGELOG.md).

## Memory that Caddy's config can't limit

Caddy JSON settings cap headers, bodies, and timeouts, but they can't limit **kernel TCP socket buffers**. When a client or upstream reads slowly, data sits in the kernel's send and receive buffers. Linux charges that memory to the cgroup of the process that owns the socket, which in this case is the Caddy container. That means it counts against the container's memory limit even though Caddy's Go heap stays small.

**What we measured (one lab run, T-1124):** 64 slow clients each downloading a 64 MiB response added about **340 MiB** to the Caddy container's memory. HTTP/1.1 and HTTP/2 gave the same result. A tenant who controls a slow upstream, or who can open many slow client connections, can push the container toward its limit this way.

### What to do on hosts with tenant accounts

1. **Leave headroom in the container memory limit.** Size `mem_limit` (or `deploy.resources.limits.memory`) for Caddy's normal working set *plus* socket buffers for your expected number of concurrent slow connections. Going by the measurement above, budget a few hundred MiB on top of normal use. If the limit is too tight, the OOM killer stops the whole Caddy container, and every site on the host goes down with it, not only the tenant causing the load.

2. **Optional: lower the per-socket buffer maximum.** Linux grows TCP buffers automatically up to the third value of `tcp_wmem` / `tcp_rmem` (min, default, max). A lower max caps the memory each connection can hold, for example 1 MiB:

   ```
   net.ipv4.tcp_wmem = 4096 16384 1048576
   net.ipv4.tcp_rmem = 4096 16384 1048576
   ```

   Set these on the host (`/etc/sysctl.d/`), or for the Caddy container only in Compose:

   ```yaml
   services:
     caddy:
       sysctls:
         net.ipv4.tcp_wmem: "4096 16384 1048576"
         net.ipv4.tcp_rmem: "4096 16384 1048576"
   ```

   **Trade-off:** a single TCP connection can't move more than about *buffer size ÷ round-trip time*. With a 1 MiB max, that works out to roughly 10 MB/s per connection at 100 ms RTT and 50 MB/s at 20 ms. Large downloads to distant or high-latency clients (and from distant upstreams) will be slower. On a LAN or with nearby clients you probably won't notice. If you serve big files across continents, leave the defaults and rely on the memory headroom instead.

3. **Optional: host-wide cap with `net.ipv4.tcp_mem`.** This limits the total TCP memory for the whole host, counted in pages, not bytes. When the host passes the pressure threshold, the kernel shrinks buffers for every socket. It's a host-wide safety net, not a per-container control, and it affects every service on the machine, so check the current values (`sysctl net.ipv4.tcp_mem`) before changing them.

## Keep the guarded transport on for tenant servers

With the guarded transport on (**Caddy servers** page → **Guarded transport: on**), CaddyUI uses its `caddyui_guarded` reverse-proxy transport, which limits each HTTP/2 upstream stream to a **256 KiB** receive window (since 2.69.9, `applegater/caddyui-caddy` image 2.69.9 or later).

If the switch is off, or the server runs a **stock Caddy image** (which doesn't include the module), HTTP/2 upstreams use Go's default receive window of **4 MiB per stream**. An upstream that sends fast to a client that reads slowly can then buffer up to 16× more data per stream inside Caddy. The guarded transport also provides the DNS-rebinding protection described in [Switching Caddy images](../README.md#switching-caddy-images-going-back-to-a-stock-caddy).

**On any server that hosts tenant accounts, keep the guarded transport on and run the `caddyui-caddy` image.** Turn it off only on single-owner servers where every upstream is yours.
