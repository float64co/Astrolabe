"""Command line front end."""

import argparse
import os
import sys

from . import __version__, atlas, dns, paths
from .store import Store

ACCENT = "\033[1;38;2;8;140;224m"  # #088ce0


def paint(text):
    colour = sys.stdout.isatty() and "NO_COLOR" not in os.environ
    return f"{ACCENT}{text}\033[0m" if colour else text


def print_rows(rows):
    for text, link in rows:
        if link and link[0] == "asncc":  # a TUI key; say how to get there
            text = f"  neighbours by country: run `astrolabe AS{link[1]}`, then press o"
        elif text == "  RPKI safety score" and link and link[0] == "score":
            text = f"  RPKI safety score: run `astrolabe score AS{link[1]}`"
        print(paint(text[2:]) if text.startswith("# ") else text, flush=True)


def show(page):
    title, rows = page
    print(paint(title))
    print_rows(rows)


def stream(store, node):
    """Print a page as it loads."""
    print(paint(atlas.title(store, node)), flush=True)
    done = 0

    def more(rows):
        nonlocal done
        print_rows(rows[done:])
        done = len(rows)

    more(atlas.page(store, node, more)[1])


def parser():
    p = argparse.ArgumentParser(prog="astrolabe", description="An atlas of the internet.",
                                formatter_class=argparse.RawDescriptionHelpFormatter,
                                epilog="""\
With no arguments, astrolabe opens the TUI. If the first argument is not a
command but is a domain (with a dot), IP address or AS number, the TUI opens
on it:

  astrolabe example.com
  astrolabe 1.1.1.1
  astrolabe AS13335

By Luke Brooks. MIT License.""")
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
    sub.add_parser("email", help="check MX, SPF and DMARC").add_argument("domain")
    sub.add_parser("overview", help="one-screen check of a domain").add_argument("domain")
    sub.add_parser("spf", help="expand SPF, following every include").add_argument("domain")
    tr = sub.add_parser("traceroute", help="live traceroute with loss and latency")
    tr.add_argument("target")
    tr.add_argument("--count", type=int, default=10, help="rounds to run (default 10)")
    cp = sub.add_parser("compare", help="show where the paths to two targets split")
    cp.add_argument("first")
    cp.add_argument("second")
    sub.add_parser("score", help="RPKI safety score of an AS").add_argument("asn")
    sub.add_parser("dnssec", help="decode keys and signatures").add_argument("domain")
    sub.add_parser("zones", help="list saved transfers")
    sub.add_parser("nets", help="group a transfer's hosts by subnet").add_argument("id", type=int)
    sub.add_parser("search", help="search all saved transfers").add_argument("text")
    s = sub.add_parser("show", help="review a saved transfer")
    s.add_argument("id", type=int)
    s.add_argument("--type", help="only this record type")
    s.add_argument("--grep", help="only lines containing this text")
    d = sub.add_parser("diff", help="compare two saved transfers")
    d.add_argument("old", type=int)
    d.add_argument("new", type=int)
    sub.add_parser("tui", help="interactive explorer").add_argument("target", nargs="?")
    return p


def is_target(value):
    """Whether a bare word is clearly a domain, IP or AS number."""
    try:
        kind, name = atlas.classify(value)
    except ValueError:
        return False
    # a domain needs a dot, so that a mistyped command is still an error
    return kind != "domain" or "." in name


def with_implied_tui(argv):
    """Turn `astrolabe [options] TARGET` into `astrolabe [options] tui TARGET`."""
    i = 0
    while i < len(argv) and argv[i].startswith("-"):
        i += 2 if argv[i] == "--db" else 1
    # no command name has a dot or looks like an address, so they never match
    if i < len(argv) and is_target(argv[i]):
        return argv[:i] + ["tui"] + argv[i:]
    return argv


def path_arg(value):
    kind, name = atlas.classify(value)
    if kind == "asn":
        raise ValueError("paths are traced to domains or IP addresses")
    return name


def traceroute(store, target, count):
    """Redraw the table in place on a terminal; otherwise print it once at the end."""
    drawn = 0

    def redraw(rows):
        nonlocal drawn
        if sys.stdout.isatty():
            if drawn:
                print(f"\033[{drawn}F\033[J", end="")
            print_rows(rows)
            drawn = len(rows)

    with atlas.watching(redraw):
        rows = paths.traceroute_page(store, target, rounds=count)
    if not sys.stdout.isatty():
        print_rows(rows)


def domain_arg(value):
    kind, name = atlas.classify(value)
    if kind != "domain":
        raise ValueError(f"expected a domain, got {value!r}")
    return name


def run(args):
    store = Store(args.db, args.refresh)
    if args.command == "look":
        stream(store, atlas.classify(args.target))
    elif args.command == "subdomains":
        stream(store, ("certs", domain_arg(args.domain)))
    elif args.command in ("email", "dnssec", "spf"):
        stream(store, (args.command, domain_arg(args.domain)))
    elif args.command == "overview":
        stream(store, ("report", domain_arg(args.domain)))
    elif args.command == "traceroute":
        traceroute(store, path_arg(args.target), max(1, args.count))
    elif args.command == "compare":
        stream(store, ("compare", f"{path_arg(args.first)} {path_arg(args.second)}"))
    elif args.command == "score":
        kind, value = atlas.classify(args.asn)
        if kind != "asn":
            raise ValueError("score needs an AS number, such as AS13335")
        with atlas.watching(None):
            show(atlas.page(store, ("score", value)))
    elif args.command == "nets":
        stream(store, ("nets", str(args.id)))
    elif args.command == "search":
        stream(store, ("search", args.text))
    elif args.command == "axfr":
        saved = atlas.transfer(store, domain_arg(args.zone), args.server, args.port, report=print)
        if not saved:
            return 1
        stream(store, ("zone", str(saved[0])))
    elif args.command == "zones":
        stream(store, ("zones", None))
    elif args.command == "show":
        title = atlas.title(store, ("zone", str(args.id)))
        show((title, atlas.zone_page(store, args.id, args.type, args.grep)))
    elif args.command == "diff":
        show(atlas.diff_page(store, args.old, args.new))
    else:
        from . import tui
        tui.run(store, atlas.classify(args.target) if args.target else None)
    return 0


def main(argv=None):
    args = parser().parse_args(
        with_implied_tui(sys.argv[1:] if argv is None else list(argv)))
    try:
        return run(args)
    except (ValueError, KeyError, OSError, dns.DNSError) as exc:
        if isinstance(exc, BrokenPipeError):  # piped into something like head
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
            return 0
        print(f"astrolabe: {exc.args[0] if exc.args else exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
