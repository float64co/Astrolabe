"""Names and countries for AS numbers, from RIPE's published list."""

import copy
import re
import urllib.request

from . import __version__, sources

URL = "https://ftp.ripe.net/ripe/asnames/asn.txt"
WEEK = 7 * 86400
_memo = {}


def parse(text):
    """{asn: (name, country code)} from lines such as "174 COGENT-174 - Cogent, US"."""
    names = {}
    for line in text.splitlines():
        asn, _, rest = line.partition(" ")
        if not asn.isdigit():
            continue
        country = ""
        found = re.search(r",\s*([A-Z]{2})$", rest)
        if found:
            country, rest = found[1], rest[:found.start()]
        handle, _, name = rest.partition(" ")
        name = name.removeprefix("- ").strip()
        names[int(asn)] = (name or handle, country)
    return names


def _download():
    req = urllib.request.Request(URL, headers={"User-Agent": f"astrolabe/{__version__}"})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.read().decode("utf-8", "replace")
    except OSError as exc:
        raise sources.SourceError(f"AS name list: {exc}") from exc


def load(store):
    """The whole list, fetched at most weekly even when a page is refreshed."""
    cached = copy.copy(store)
    cached.refresh = False
    text = cached.cached("asnames", _download, ttl=WEEK)
    if _memo.get("text") != text:
        _memo.update(text=text, names=parse(text))
    return _memo["names"]


def countries():
    """{code: English name}, from the system's time zone data if present."""
    try:
        with open("/usr/share/zoneinfo/iso3166.tab", encoding="utf-8") as fh:
            return dict(line.rstrip("\n").split("\t", 1) for line in fh if line[:1].isalpha())
    except (OSError, ValueError):
        return {}
