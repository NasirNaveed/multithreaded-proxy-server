# mtproxy

A small multithreaded HTTP/HTTPS forward proxy written in pure Python (standard
library only), with a live web dashboard. It started as an operating-systems
course lab project (threads, sockets, locks) and was rebuilt into a proxy that
a real browser can use.

![mtproxy dashboard](docs/dashboard.png)

## Features

- HTTP proxying, and HTTPS through a blind `CONNECT` tunnel (the proxy never
  reads HTTPS content).
- One thread per connection with a limit (`--max-clients`). When the proxy is
  full, new clients get a clean 503 answer.
- Blocklist of site names (subdomains too), editable live from the dashboard.
- Private-address guard: refuses 127.0.0.1, 192.168.x.x, 10.x.x.x and other
  local addresses, so the proxy cannot be used to reach the machine's own
  network.
- Cache for plain HTTP GET answers, only when the site allows it.
- Rotating log file. The `?query` part of a URL and any `user:password` in it
  are hidden unless you ask for them.
- Local dashboard (127.0.0.1 only): live numbers, recent requests, blocklist
  and cache controls.
- No third-party packages. Python 3.10 or newer.

## Quick start

    python -m mtproxy

The proxy listens on `127.0.0.1:8080` and the dashboard is at
`http://127.0.0.1:8081/`.

Try it with curl:

    curl -x http://127.0.0.1:8080 -i http://example.com
    curl -x http://127.0.0.1:8080 -I https://www.wikipedia.org

Or set `127.0.0.1:8080` as the HTTP and HTTPS proxy of a browser. It was tried
with Microsoft Edge (a separate profile) on Windows. Open the dashboard to see
the traffic.

## Options

| Option | Default | Meaning |
|---|---|---|
| `--host` | `127.0.0.1` | Address to listen on. Anything else makes it an open proxy. |
| `--port` | `8080` | Proxy port. |
| `--timeout` | `10` | Seconds to wait for a website. |
| `--connect-ports` | `443` | Ports allowed for HTTPS tunnels. |
| `--max-clients` | `200` | Connections served at the same time. |
| `--tunnel-idle` | `120` | Seconds of silence before a tunnel is closed. |
| `--log-file` | `logs/proxy.log` | Log file (empty text = no file). |
| `--blocklist` | `blocklist.txt` | Blocked sites, one per line. |
| `--allow-private` | off | Allow private/local addresses (risky). |
| `--cache-size` | `100` | Cached answers (0 turns the cache off). |
| `--cache-ttl` | `0` | Seconds to keep answers that have no `max-age`. |
| `--dashboard-port` | `8081` | Dashboard port. |
| `--no-dashboard` | off | Do not start the dashboard. |
| `--log-queries` | off | Also log the `?query` part of URLs. |

## How it works

1. The accept loop gives every client its own thread (up to the limit).
2. The thread reads the request, then checks the blocklist and the
   private-address guard.
3. A plain HTTP request is looked up in the cache, or forwarded to the website
   and streamed back byte for byte. An HTTPS `CONNECT` becomes a tunnel that
   copies bytes both ways.
4. Every request is counted in a thread-safe `Stats` object that the dashboard
   reads.

## Tests

    python -m unittest discover -s tests

The tests use only the standard library and local fake servers, so they need no
internet. Last run: 121 tests, all passing, on Windows with Python 3.13.5.

## Project layout

    mtproxy/       the program (proxy, cache, blocklist, guard, stats, dashboard)
    mtproxy/web/   dashboard page (HTML, CSS, JavaScript)
    tests/         unit tests
    docs/          limitations and the screenshot
    legacy_v1/     the original lab version, kept for comparison

## Limits

This is a learning project, not a security tool: it does not hide your IP
address when it runs on your own PC, and it has no login. The full list is in
[docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## License

MIT, see [LICENSE](LICENSE).