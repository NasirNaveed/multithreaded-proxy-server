# Known limitations

mtproxy is a learning project about sockets, threads and HTTP. It works and it
has tests, but it is not meant for production use. These are its honest limits.

## What it is not

- It is not a security tool. A proxy running on your own PC does not hide your
  IP address from the sites you visit. An address is only hidden when the proxy
  runs on a different machine, and then the owner of that machine can see your
  plain HTTP traffic.
- It is not a firewall and does not protect your PC from attacks.
- It cannot make a busy website faster or bring it back up. It is a forward
  proxy (on the user's side), not a reverse proxy.

## Python and platforms

- Needs Python 3.10 or newer. Before 3.10 a socket timeout is not a
  TimeoutError, so the accept loop would stop by itself. The program checks
  this at start-up and stops with a clear message.
- Only the standard library is used. There is nothing to install.
- The author ran the automated tests on Windows with Python 3.13.5. Python
  3.10 to 3.12 and other systems are supported by design, but were not tested
  by the author.

## Design limits

- One thread per connection, capped by `--max-clients`. It is not an event
  loop, so thousands of idle connections use thousands of threads.
- An HTTPS tunnel is relayed by one thread using `select`. A peer that stops
  reading can stall its own tunnel until the idle timeout.
- Every plain HTTP request opens a new connection to the website
  (`Connection: close`). There is no keep-alive and no connection reuse.
- A request body needs a `Content-Length` of at most 10 MB. A chunked request
  body is refused with 501. Request headers may be at most 64 KB.
- The proxy listens on IPv4 only. IPv6 websites were not tested.
- Not benchmarked. Python threads share one interpreter lock, so do not expect
  high throughput.

## Security limits

- No login: anyone who can reach the proxy port can use it. It listens on
  127.0.0.1 by default and prints a warning if you choose another address.
- HTTPS is a blind tunnel (no certificate tricks). The proxy cannot read or
  filter HTTPS content or paths, so the blocklist works on host names only.
- The blocklist file is read when the program starts. Changes made on the
  dashboard take effect at once and are saved, but comments in the file are
  lost when it is saved, and hand edits need a restart.
- The private-address guard checks the addresses it is about to connect to, so
  a name that later points somewhere private is still refused. It relies on
  the system's DNS.
- Logs and the dashboard hide the ?query part of a URL and any user:password
  in it. A secret placed in the URL path itself is not hidden.

## Cache limits

- Only plain HTTP GET answers with status 200, and only when the site sends
  `max-age` (or you set `--cache-ttl`). Not cached: answers with `Set-Cookie`,
  `private`, `no-store`, or a `Vary` other than `Accept-Encoding`, and
  requests with cookies or `Authorization`.
- Requests that ask for a fresh copy (reload, conditional requests) skip the
  cache. There is no revalidation.
- The cache lives in memory and is lost when the program stops. Two identical
  requests at the same moment both go to the website.
- HTTPS pages are never cached.

## Dashboard limits

- It listens on 127.0.0.1 only and needs a token for changes.
- Numbers start again from zero at every start. The last 200 requests are
  kept and the table shows the newest 50.
- An HTTPS row appears when its tunnel closes, because the byte counts are not
  known earlier. Open tunnels are counted in "Active now".