"""Public data sources: RDAP, RIPEstat and crt.sh."""

import json
import socket
import time
import urllib.error
import urllib.parse
import urllib.request

from . import __version__

RIPESTAT = "https://stat.ripe.net/data/{}/data.json?resource={}"


class SourceError(Exception):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


def get_json(url, timeout=20, retry=True):
    req = urllib.request.Request(url, headers={"User-Agent": f"astrolabe/{__version__}",
                                               "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as exc:
        if exc.code == 429 and retry:  # rate limited: wait once, then try again
            wait = exc.headers.get("Retry-After", "")
            time.sleep(min(int(wait), 15) if wait.isdigit() else 10)
            return get_json(url, timeout, retry=False)
        raise SourceError(f"{urllib.parse.urlsplit(url).hostname}: HTTP {exc.code}",
                          exc.code) from exc
    except (OSError, ValueError) as exc:
        raise SourceError(f"{urllib.parse.urlsplit(url).hostname}: {exc}") from exc


def ripestat(store, call, resource, **params):
    url = RIPESTAT.format(call, urllib.parse.quote(str(resource)))
    if params:
        url += "&" + urllib.parse.urlencode(params)
    return store.cached(url, lambda: get_json(url))["data"]


def rdap(store, kind, value):
    url = f"https://rdap.org/{kind}/{urllib.parse.quote(value)}"
    return store.cached(url, lambda: get_json(url))


def rdap_summary(doc):
    """Pick the readable parts out of an RDAP document."""
    out = []
    for key in ("name", "handle", "country"):
        if doc.get(key):
            out.append((key, str(doc[key])))
    for event in doc.get("events", []):
        if event.get("eventAction") in ("registration", "expiration", "last changed"):
            out.append((event["eventAction"], str(event.get("eventDate", ""))[:10]))
    for entity in doc.get("entities", []):
        card = entity.get("vcardArray", [None, []])[1]
        names = [field[3] for field in card if field[0] == "fn" and field[3]]
        if names:
            out.append((", ".join(entity.get("roles", [])) or "entity", str(names[0])))
    return out


def whois(server, query, timeout=10):
    try:
        with socket.create_connection((server, 43), timeout) as sock:
            sock.sendall(query.encode("ascii") + b"\r\n")
            reply = b""
            while len(reply) < 100_000 and (chunk := sock.recv(4096)):
                reply += chunk
    except OSError as exc:
        raise SourceError(f"{server}: {exc}") from exc
    return reply.decode("utf-8", "replace")


WHOIS_FIELDS = {
    "registrar", "creation date", "created", "registered on", "registry expiry date",
    "expiry date", "updated date", "changed", "last updated", "status", "domain status",
    "registrant organization", "registrant country", "registered for", "registered by",
}
# second-level labels that are shared suffixes under country codes (ac.uk, com.au)
SHARED_LABELS = {"ac", "co", "com", "edu", "gov", "ltd", "net", "nhs", "org", "plc", "sch"}


def whois_summary(text):
    out = []
    lines = text.splitlines()
    for number, line in enumerate(lines):
        key, sep, value = line.partition(":")
        below = lines[number + 1] if number + 1 < len(lines) else ""
        if not value.strip() and below[:1].isspace():  # value on the next line
            value = below
        item = (key.strip().lower(), value.strip())
        if sep and item[0] in WHOIS_FIELDS and item[1] and item not in out:
            out.append(item)
    return out


def _whois_server(store, tld):
    text = store.cached(f"whois-server:{tld}", lambda: whois("whois.iana.org", tld))
    for line in text.splitlines():
        if line.lower().startswith("whois:") and line.split(":", 1)[1].strip():
            return line.split(":", 1)[1].strip()
    return None


def registration(store, name):
    """(registered domain, [(field, value)]) for a name or any subdomain of it.

    Asks RDAP about the name and then its parents. Many country endings have
    no RDAP, so WHOIS is the fallback.
    """
    labels = name.split(".")
    candidates = [".".join(labels[i:]) for i in range(len(labels) - 1)]
    if len(labels[-1]) == 2:
        candidates = [c for c in candidates
                      if not (c.count(".") == 1 and c.split(".")[0] in SHARED_LABELS)]
    if not candidates:
        raise SourceError("no registration data for a shared suffix")
    for candidate in candidates:
        try:
            return candidate, rdap_summary(rdap(store, "domain", candidate))
        except SourceError as exc:
            if exc.status != 404:
                break  # RDAP is unhappy; WHOIS may still answer
    if name.endswith(".ac.uk"):
        server = "whois.ja.net"  # run by Jisc, not the .uk registry
    else:
        server = _whois_server(store, labels[-1])
    if server:
        for candidate in candidates:
            text = store.cached(f"whois:{candidate}", lambda: whois(server, candidate))
            found = whois_summary(text)
            if found:
                return candidate, found
    raise SourceError(f"no public registration data for {name}")


def _under(names, domain):
    """The names that are the domain or below it, without wildcards."""
    found = set()
    for name in names:
        name = name.strip().lower().removeprefix("*.")
        if name == domain or name.endswith("." + domain):
            found.add(name)
    return sorted(found)


def crtsh_names(store, domain):
    url = "https://crt.sh/?output=json&q=" + urllib.parse.quote(domain)

    def fetch():
        certs = get_json(url, timeout=60)
        return _under((n for c in certs for n in c.get("name_value", "").split("\n")), domain)

    return store.cached(url, fetch)


def certspotter_names(store, domain):
    url = ("https://api.certspotter.com/v1/issuances?include_subdomains=true&expand=dns_names"
           "&domain=" + urllib.parse.quote(domain))

    def fetch():
        names, after = [], ""
        for page in range(5):  # the free service is rate limited
            try:
                certs = get_json(url + after)
            except SourceError:
                if not page:
                    raise
                break  # keep what we already have
            if not certs:
                break
            names += [n for c in certs for n in c.get("dns_names", [])]
            after = "&after=" + urllib.parse.quote(str(certs[-1]["id"]))
        return _under(names, domain)

    return store.cached("certspotter:" + domain, fetch)
