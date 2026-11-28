"""Command line for mtproxy. Run it with:  python -m mtproxy"""
import argparse
import os
import threading

from mtproxy.blocklist import Blocklist
from mtproxy.cache import ResponseCache
from mtproxy.dashboard import Dashboard
from mtproxy.proxy import ProxyServer, log, setup_logging


def make_parser():
    parser = argparse.ArgumentParser(prog="mtproxy",
                                     description="mtproxy HTTP/HTTPS proxy")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--connect-ports", default="443",
                        help="ports allowed for HTTPS tunnels, e.g. 443,8443")
    parser.add_argument("--max-clients", type=int, default=200,
                        help="most connections served at the same time")
    parser.add_argument("--tunnel-idle", type=float, default=120.0,
                        help="seconds of silence before an HTTPS tunnel closes")
    parser.add_argument("--log-file", default=os.path.join("logs", "proxy.log"),
                        help="log file (use an empty string for no file)")
    parser.add_argument("--blocklist", default="blocklist.txt",
                        help="text file with one blocked site per line")
    parser.add_argument("--allow-private", action="store_true",
                        help="allow private/local addresses (risky)")
    parser.add_argument("--cache-size", type=int, default=100,
                        help="most cached responses (0 turns the cache off)")
    parser.add_argument("--cache-ttl", type=int, default=0,
                        help="seconds to keep responses that do not say "
                             "max-age (0 = only cache when the site allows)")
    parser.add_argument("--dashboard-port", type=int, default=8081,
                        help="port of the web dashboard (127.0.0.1 only)")
    parser.add_argument("--no-dashboard", action="store_true",
                        help="do not start the web dashboard")
    parser.add_argument("--log-queries", action="store_true",
                        help="also log the ?query part of URLs (it may hold "
                             "tokens or passwords)")
    return parser


def main(argv=None):
    args = make_parser().parse_args(argv)
    setup_logging(args.log_file)
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        log.warning("Listening on %s: other devices can use this proxy!",
                    args.host)
    ports = {int(p) for p in args.connect_ports.split(",") if p.strip()}
    if os.path.exists(args.blocklist):
        blocklist = Blocklist.from_file(args.blocklist)
    else:
        blocklist = Blocklist()
    log.info("Blocklist: %s entries (%s)", len(blocklist.names()),
             args.blocklist)
    if args.allow_private:
        log.warning("Private and local addresses are ALLOWED (--allow-private)")
    server = ProxyServer(args.host, args.port, args.timeout, ports,
                         args.tunnel_idle, args.max_clients,
                         blocklist=blocklist, allow_private=args.allow_private,
                         log_queries=args.log_queries,
                         cache=ResponseCache(args.cache_size,
                                             default_ttl=args.cache_ttl))
    dashboard = None
    if not args.no_dashboard:
        dashboard = Dashboard(server, args.dashboard_port, args.blocklist)
        try:
            dashboard.start()
        except OSError as err:
            log.error("Dashboard could not start on port %s: %s",
                      args.dashboard_port, err)
            dashboard = None
        else:
            threading.Thread(target=dashboard.serve_forever,
                             daemon=True).start()
            log.info("Dashboard: http://127.0.0.1:%s/", dashboard.port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log.info("Stopped (Ctrl+C)")
        server.shutdown()
    finally:
        if dashboard is not None:
            dashboard.shutdown()