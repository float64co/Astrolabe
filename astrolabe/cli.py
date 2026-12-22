"""Command line front end."""

import argparse
import os
import sys

from . import __version__, atlas, dns
from .store import Store

ACCENT = "\033[1;38;2;8;140;224m"  # #088ce0


def show(page):
    title, rows = page
    colour = sys.stdout.isatty() and "NO_COLOR" not in os.environ
    paint = lambda s: f"{ACCENT}{s}\033[0m" if colour else s
    print(paint(title))
    for text, _ in rows:
        print(paint(text[2:]) if text.startswith("# ") else text)


def parser():
    p = argparse.ArgumentParser(prog="astrolabe", description="An atlas of the internet.",
                                epilog="By Luke Brooks. MIT License.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("--db", help="database file (default: ~/.local/share/astrolabe)")
    p.add_argument("--refresh", action="store_true", help="ignore cached responses")
    p.set_defaults(target=None)
    sub = p.add_subparsers(dest="command", title="commands (default: tui)")

    sub.add_parser("look", help="explore a domain, IP or AS number").add_argument("target")
    sub.add_parser("subdomains", help="names seen in certificate logs").add_argument("domain")
    a = sub.add_parser("axfr", help="request a zone transfer and save it",
                       description="Request a zone transfer. Only do this to servers "
                                   "you have permission to test.")
    a.add_argument("zone")
    a.add_argument("--server", help="ask this server instead of the zone's nameservers")
    a.add_argument("--port", type=int, default=53)
    sub.add_parser("zones", help="list saved transfers")
    s = sub.add_parser("show", help="review a saved transfer")
    s.add_argument("id", type=int)
    s.add_argument("--type", help="only this record type")
    s.add_argument("--grep", help="only lines containing this text")
    d = sub.add_parser("diff", help="compare two saved transfers")
    d.add_argument("old", type=int)
    d.add_argument("new", type=int)
    sub.add_parser("tui", help="interactive explorer").add_argument("target", nargs="?")
    return p


def domain_arg(value):
    kind, name = atlas.classify(value)
    if kind != "domain":
        raise ValueError(f"expected a domain, got {value!r}")
    return name


def run(args):
    store = Store(args.db, args.refresh)
    if args.command == "look":
        show(atlas.page(store, atlas.classify(args.target)))
    elif args.command == "subdomains":
        show(atlas.certs_page(store, domain_arg(args.domain)))
    elif args.command == "axfr":
        saved = atlas.transfer(store, domain_arg(args.zone), args.server, args.port, report=print)
        if not saved:
            return 1
        show(atlas.zone_page(store, saved[0]))
    elif args.command == "zones":
        show(atlas.zones_page(store))
    elif args.command == "show":
        show(atlas.zone_page(store, args.id, args.type, args.grep))
    elif args.command == "diff":
        show(atlas.diff_page(store, args.old, args.new))
    else:
        from . import tui
        tui.run(store, atlas.classify(args.target) if args.target else None)
    return 0


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        return run(args)
    except (ValueError, KeyError, dns.DNSError) as exc:
        print(f"astrolabe: {exc.args[0] if exc.args else exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
