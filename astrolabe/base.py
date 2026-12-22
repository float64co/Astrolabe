"""Shared pieces for building pages.

Rows are added one at a time, and whoever asked for the page can watch them
arrive (see watching), which is how both front ends fill pages in as they load.
"""

import contextlib
import threading

from . import dns, sources

LOOKUP_ERRORS = (dns.DNSError, sources.SourceError, OSError)
_local = threading.local()


def clean(text):
    """Remote data must not be able to send escape sequences to the terminal."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


class Cancelled(Exception):
    """Nobody is waiting for this page any more."""


@contextlib.contextmanager
def watching(on_change, stop=None):
    """Call on_change(rows) for every row added by pages built in this thread.

    stop is a threading.Event that tells a long-running page to finish.
    """
    before = getattr(_local, "on_change", None), getattr(_local, "stop", None)
    _local.on_change, _local.stop = on_change, stop
    try:
        yield
    finally:
        _local.on_change, _local.stop = before


def stopped():
    stop = getattr(_local, "stop", None)
    return bool(stop and stop.is_set())


def publish(rows):
    """Show these rows now; used by pages that redraw themselves."""
    if stopped():
        raise Cancelled
    on_change = getattr(_local, "on_change", None)
    if on_change:
        on_change(rows)


class Rows(list):
    def add(self, text, link=None):
        self.append((clean(text), link))
        on_change = getattr(_local, "on_change", None)
        if on_change:
            on_change(self)


def section(rows, title, build):
    """Add a section, reporting a failed source without losing the page."""
    rows.add(f"# {title}")
    start = len(rows)
    try:
        for text, link in build():
            rows.add(f"  {text}", link)
    except LOOKUP_ERRORS as exc:
        rows.add(f"  unavailable: {exc}")
    except (KeyError, TypeError, IndexError, AttributeError, ValueError):
        rows.add("  unavailable: unexpected response format")
    if len(rows) == start:
        rows.add("  none")


def lookup(store, name, rtype):
    records = store.cached(f"dns:{rtype}:{name}", lambda: dns.query(name, rtype), ttl=600)
    return [r for r in records if r["type"] == rtype]
