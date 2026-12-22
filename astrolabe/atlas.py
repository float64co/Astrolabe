"""The map itself. Both front ends render the pages built here.

A page is (title, rows). A row is (text, link), where link is None or a
(kind, value) node that can be explored in turn. Headings start with "# ".
"""

import ipaddress
import re
import time

from . import dns, sources

LOOKUP_ERRORS = (dns.DNSError, sources.SourceError)


def clean(text):
    """Remote data must not be able to send escape sequences to the terminal."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


def classify(target):
    target = target.strip()
    if re.fullmatch(r"(?i)as\d+", target):
        return "asn", target[2:]
    try:
        return "ip", str(ipaddress.ip_address(target))
    except ValueError:
        pass
    if "://" in target:
        target = target.split("://", 1)[1].split("/", 1)[0]
    name = target.rstrip(".").lower()
    if not name or not re.fullmatch(r"[\w.-]+", name):
        raise ValueError(f"not a domain, IP or AS number: {target!r}")
    try:
        return "domain", name.encode("idna").decode()
    except UnicodeError as exc:
        raise ValueError(f"not a valid domain: {target!r}") from exc


def _section(rows, title, build):
    """Add a section, reporting a failed source without losing the page."""
    rows.append((f"# {title}", None))
    try:
        found = list(build())
    except LOOKUP_ERRORS as exc:
        found = [(f"unavailable: {exc}", None)]
    except (KeyError, TypeError, IndexError, AttributeError):
        found = [("unavailable: unexpected response format", None)]
    rows.extend((f"  {clean(t)}", link) for t, link in found or [("none", None)])


def _lookup(store, name, rtype):
    return store.cached(f"dns:{rtype}:{name}", lambda: dns.query(name, rtype), ttl=600)


def _link_for(record):
    """Where a DNS record leads, if anywhere."""
    rtype, value = record["type"], record["value"]
    if rtype in ("A", "AAAA"):
        return "ip", value
    if rtype in ("NS", "CNAME", "PTR", "MX", "SRV"):
        target = value.split()[-1].rstrip(".")
        if target and "\\" not in target:
            return "domain", target
    return None


def domain_page(store, name):
    rows = []
    for rtype in ("A", "AAAA", "CNAME", "NS", "MX", "TXT", "SOA", "CAA"):
        _section(rows, rtype, lambda: [
            (r["value"], _link_for(r)) for r in _lookup(store, name, rtype) if r["type"] == rtype])
    def registration():
        registered, fields = sources.registration(store, name)
        if registered != name:
            yield f"registered as: {registered}", ("domain", registered)
        for k, v in fields:
            yield f"{k}: {v}", None

    _section(rows, "Registration", registration)
    rows.append(("# Explore", None))
    rows.append(("  subdomains seen in certificates", ("certs", name)))
    if "." in name:
        parent = name.split(".", 1)[1]
        if "." in parent:
            rows.append((f"  parent: {parent}", ("domain", parent)))
    return f"domain {name}", rows


def certs_page(store, name):
    rows = []
    _section(rows, "Names in certificate logs (crt.sh)", lambda: [
        (n, ("domain", n)) for n in sources.certificate_names(store, name)])
    return f"certificates for {name}", rows


def ip_page(store, ip):
    address = ipaddress.ip_address(ip)
    rows = []
    _section(rows, "Reverse DNS", lambda: [
        (r["value"], _link_for(r))
        for r in _lookup(store, address.reverse_pointer, "PTR") if r["type"] == "PTR"])
    if not address.is_global:
        rows += [("# Network", None), ("  private or reserved address: no public data", None)]
        return f"ip {ip}", rows

    def network():
        info = sources.ripestat(store, "network-info", ip)
        if info.get("prefix"):
            yield f"prefix {info['prefix']}", None
        for asn in info.get("asns", []):
            holder = sources.ripestat(store, "as-overview", f"AS{asn}").get("holder", "")
            yield f"AS{asn} {holder}", ("asn", str(asn))

    _section(rows, "Network (RIPEstat)", network)
    _section(rows, "Ownership (RDAP)", lambda: [
        (f"{k}: {v}", None) for k, v in sources.rdap_summary(sources.rdap(store, "ip", ip))])
    return f"ip {ip}", rows


def asn_page(store, asn):
    rows = []

    def overview():
        data = sources.ripestat(store, "as-overview", f"AS{asn}")
        yield f"holder: {data.get('holder') or 'unknown'}", None
        yield f"announced: {'yes' if data.get('announced') else 'no'}", None

    def neighbours():
        data = sources.ripestat(store, "asn-neighbours", f"AS{asn}")
        found = sorted(data.get("neighbours", []), key=lambda n: -n.get("power", 0))
        # "left" sits before this AS on observed routes (usually upstream)
        for n in found[:200]:
            yield f"AS{n['asn']:<8} {n.get('type', '')}", ("asn", str(n["asn"]))
        if len(found) > 200:
            yield f"({len(found) - 200} more not shown)", None

    def prefixes():
        found = sources.ripestat(store, "announced-prefixes", f"AS{asn}").get("prefixes", [])
        for p in found[:100]:
            yield p["prefix"], None
        if len(found) > 100:
            yield f"({len(found) - 100} more not shown)", None

    _section(rows, "Overview", overview)
    _section(rows, "Neighbours (left is usually upstream)", neighbours)
    _section(rows, "Announced prefixes", prefixes)
    return f"AS{asn}", rows


def when(stamp):
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(stamp))


def zones_page(store, _=None):
    rows = [("# Saved zone transfers", None)]
    for z in store.zones():
        rows.append((f"  #{z['id']}  {when(z['at'])}  {z['zone']}  "
                     f"{z['count']} records from {z['server']}", ("zone", str(z["id"]))))
    if len(rows) == 1:
        rows.append(("  none yet", None))
    return "saved transfers", rows


def record_line(r):
    return clean(f"{r['name']:<40} {r['ttl']:>7} {r['type']:<6} {r['value']}")


def zone_page(store, zone_id, rtype=None, grep=None):
    saved = store.zone(int(zone_id))
    records = [r for r in saved["records"]
               if (not rtype or r["type"] == rtype.upper())
               and (not grep or grep.lower() in record_line(r).lower())]
    rows = [(f"# {len(records)} of {len(saved['records'])} records, "
             f"from {clean(saved['server'])} at {when(saved['at'])}", None)]
    rows += [(record_line(r), _link_for(r)) for r in records]
    return f"transfer #{zone_id}: {clean(saved['zone'])}", rows


def diff_page(store, old_id, new_id):
    old, new = store.zone(int(old_id)), store.zone(int(new_id))
    if old["zone"] != new["zone"]:
        raise ValueError("those transfers are of different zones")
    # TTL is left out so that it alone does not count as a change
    key = lambda r: (r["name"].lower(), r["type"], r["value"])
    before, after = {key(r) for r in old["records"]}, {key(r) for r in new["records"]}
    rows = [(clean(f"{sign} {name} {rtype} {value}"), None)
            for sign, group in (("-", before - after), ("+", after - before))
            for name, rtype, value in sorted(group)]
    return f"{clean(old['zone'])}: #{old_id} -> #{new_id}", rows or [("no differences", None)]


def nameservers(zone):
    """(name, address) for each authoritative server of the zone."""
    names = [r["value"].rstrip(".") for r in dns.query(zone, "NS") if r["type"] == "NS"]
    if not names:
        raise dns.DNSError(f"no NS records for {zone}")
    out = []
    for name in names:
        for rtype in ("A", "AAAA"):
            try:
                out += [(name, r["value"]) for r in dns.query(name, rtype) if r["type"] == rtype]
            except dns.DNSError:
                pass
    return out


def transfer(store, zone, server=None, port=53, report=lambda line: None):
    """Try AXFR against server, or each nameserver in turn. Return saved IDs."""
    if server:
        try:
            address = str(ipaddress.ip_address(server))
        except ValueError:
            found = [r["value"] for r in dns.query(server, "A") if r["type"] == "A"]
            if not found:
                raise dns.DNSError(f"cannot resolve {server}")
            address = found[0]
        targets = [(server, address)]
    else:
        targets = nameservers(zone)
    saved, done = [], set()
    for name, address in targets:
        if name in done:  # one successful transfer per nameserver is enough
            continue
        label = name if name == address else f"{name} ({address})"
        try:
            records = dns.axfr(zone, address, port)
        except dns.DNSError as exc:
            report(clean(f"{label}: {exc}"))
            continue
        done.add(name)
        saved.append(store.save_zone(zone, label, records))
        report(clean(f"{label}: {len(records)} records, saved as #{saved[-1]}"))
    return saved


PAGES = {"domain": domain_page, "certs": certs_page, "ip": ip_page, "asn": asn_page,
         "zones": zones_page, "zone": zone_page}


def page(store, node):
    return PAGES[node[0]](store, node[1])
