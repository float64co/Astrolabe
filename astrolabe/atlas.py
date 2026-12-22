"""The map itself. Both front ends render the pages built here.

A page is (title, rows). A row is (text, link), where link is None or a
(kind, value) node that can be explored in turn. Headings start with "# ".
"""

import ipaddress
import re
import time

from . import dns, dnssec, mail, paths, report, score, sources, spf
from .base import Cancelled, Rows, clean, lookup, section, watching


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
    rows = Rows()
    for rtype in ("A", "AAAA", "CNAME", "NS", "MX", "TXT", "SOA", "CAA"):
        section(rows, rtype, lambda: [
            (r["value"], _link_for(r)) for r in lookup(store, name, rtype)])

    def registration():
        registered, fields = sources.registration(store, name)
        if registered != name:
            yield f"registered as: {registered}", ("domain", registered)
        for k, v in fields:
            yield f"{k}: {v}", None

    section(rows, "Registration", registration)
    rows.add("# Explore")
    rows.add("  one-screen overview", ("report", name))
    rows.add("  full SPF expansion", ("spf", name))
    rows.add("  subdomains seen in certificates", ("certs", name))
    rows.add("  email health", ("email", name))
    rows.add("  DNSSEC", ("dnssec", name))
    rows.add("  traceroute", ("traceroute", name))
    if "." in name:
        parent = name.split(".", 1)[1]
        if "." in parent:
            rows.add(f"  parent: {parent}", ("domain", parent))
    return rows


def certs_page(store, name):
    rows = Rows()

    def names():
        seen = set()
        for label, source in (("Cert Spotter", sources.certspotter_names),
                              ("crt.sh", sources.crtsh_names)):
            try:
                found = source(store, name)
            except sources.SourceError as exc:
                yield f"({label} unavailable: {exc})", None
                continue
            new = [n for n in found if n not in seen]
            seen.update(new)
            yield f"({label}: {len(found)} names, {len(new)} new)", None
            for n in new:
                yield n, ("domain", n)

    section(rows, "Names in certificate logs", names)
    return rows


RPKI = {
    "valid": "valid: a signed authorisation matches this origin",
    "unknown": "unknown: no authorisation published, so hijacks cannot be filtered",
    "invalid_asn": "INVALID: authorisations exist, but not for this network",
    "invalid_length": "INVALID: the announcement is more specific than authorised",
    "invalid": "INVALID: conflicts with the published authorisations",
}


def rpki_rows(store, asn, prefix):
    data = sources.ripestat(store, "rpki-validation", f"AS{asn}", prefix=prefix)
    status = data["status"]
    yield f"{prefix} from AS{asn}: {RPKI.get(status, status)}", ("asn", str(asn))
    for roa in data.get("validating_roas", []):
        yield f"  authorised: {roa['prefix']} up to /{roa['max_length']} by AS{roa['origin']}", None


def rpki_page(store, value):
    asn, prefix = value.split()
    rows = Rows()
    section(rows, "Route origin validation (RPKI)", lambda: rpki_rows(store, asn, prefix))
    return rows


def ip_page(store, ip):
    address = ipaddress.ip_address(ip)
    rows = Rows()
    section(rows, "Reverse DNS", lambda: [
        (r["value"], _link_for(r)) for r in lookup(store, address.reverse_pointer, "PTR")])
    rows.add("# Explore")
    rows.add("  traceroute", ("traceroute", ip))
    if not address.is_global:
        rows.add("# Network")
        rows.add("  private or reserved address: no public data")
        return rows

    announced = []

    def network():
        info = sources.ripestat(store, "network-info", ip)
        if info.get("prefix"):
            yield f"prefix {info['prefix']}", None
        for asn in info.get("asns", []):
            announced.append((asn, info.get("prefix")))
            holder = sources.ripestat(store, "as-overview", f"AS{asn}").get("holder", "")
            yield f"AS{asn} {holder}", ("asn", str(asn))

    def security():
        for asn, prefix in announced:
            yield from rpki_rows(store, asn, prefix)

    section(rows, "Network (RIPEstat)", network)
    section(rows, "Routing security (RPKI)", security)
    section(rows, "Ownership (RDAP)", lambda: [
        (f"{k}: {v}", None) for k, v in sources.rdap_summary(sources.rdap(store, "ip", ip))])
    return rows


def asn_page(store, asn):
    rows = Rows()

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
            yield p["prefix"], ("rpki", f"{asn} {p['prefix']}")
        if len(found) > 100:
            yield f"({len(found) - 100} more not shown)", None

    section(rows, "Overview", overview)
    rows.add("  RPKI safety score", ("score", asn))
    section(rows, "Neighbours (left is usually upstream)", neighbours)
    section(rows, "Announced prefixes (follow one to check its RPKI)", prefixes)
    return rows


def when(stamp):
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(stamp))


def zones_page(store, _=None):
    rows = Rows()
    rows.add("# Saved zone transfers")
    for z in store.zones():
        rows.add(f"  #{z['id']}  {when(z['at'])}  {z['zone']}  "
                 f"{z['count']} records from {z['server']}", ("zone", str(z["id"])))
    if len(rows) == 1:
        rows.add("  none yet")
    return rows


def record_line(r):
    return clean(f"{r['name']:<40} {r['ttl']:>7} {r['type']:<6} {r['value']}")


def zone_page(store, zone_id, rtype=None, grep=None):
    saved = store.zone(int(zone_id))
    records = [r for r in saved["records"]
               if (not rtype or r["type"] == rtype.upper())
               and (not grep or grep.lower() in record_line(r).lower())]
    rows = Rows()
    rows.add(f"# {len(records)} of {len(saved['records'])} records, "
             f"from {saved['server']} at {when(saved['at'])}")
    rows.add("hosts grouped by subnet", ("nets", str(zone_id)))
    for r in records:
        rows.add(record_line(r), _link_for(r))
    return rows


def subnets(records):
    """{network: [(address, name)]}, grouping by /24 for IPv4 and /64 for IPv6."""
    found = {}
    for r in records:
        if r["type"] in ("A", "AAAA"):
            address = ipaddress.ip_address(r["value"])
            net = ipaddress.ip_network((address, 24 if address.version == 4 else 64), strict=False)
            found.setdefault(net, set()).add((address, r["name"]))
    order = sorted(found, key=lambda n: (n.version, n))
    return {net: sorted(found[net]) for net in order}


def nets_page(store, zone_id):
    rows = Rows()
    for net, hosts in subnets(store.zone(int(zone_id))["records"]).items():
        rows.add(f"# {net}  ({len(hosts)})")
        rows.add("  about this network", ("ip", str(hosts[0][0])))
        for address, name in hosts:
            rows.add(f"  {str(address):<39} {name}", ("ip", str(address)))
    if not rows:
        rows.add("no address records in this transfer")
    return rows


def search_page(store, text):
    rows = Rows()
    needle, matches = text.lower(), 0
    for z in store.zones():
        records = store.zone(z["id"])["records"]
        found = [r for r in records if needle in record_line(r).lower()]
        if not found:
            continue
        rows.add(f"# #{z['id']}  {z['zone']}  from {z['server']}")
        rows.add("  open this transfer", ("zone", str(z["id"])))
        for r in found[:200]:
            rows.add("  " + record_line(r), _link_for(r))
        if len(found) > 200:
            rows.add(f"  ({len(found) - 200} more not shown)")
        matches += len(found)
    if not matches:
        rows.add("no matches in saved transfers")
    return rows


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


def axfr_page(store, zone):
    rows = Rows()
    rows.add("# Results")
    saved = transfer(store, zone, report=lambda line: rows.add(f"  {line}"))
    for i in saved:
        rows.add(f"  open transfer #{i}", ("zone", str(i)))
    if not saved:
        rows.add("  no server allowed the transfer")
    return rows


PAGES = {
    "domain": (domain_page, "domain {}"), "certs": (certs_page, "certificates for {}"),
    "ip": (ip_page, "ip {}"), "asn": (asn_page, "AS{}"), "rpki": (rpki_page, "routing AS{}"),
    "email": (mail.page, "email {}"), "dnssec": (dnssec.page, "dnssec {}"),
    "traceroute": (paths.traceroute_page, "traceroute to {}"), "zones": (zones_page, "saved transfers"),
    "zone": (zone_page, "transfer #{}"), "nets": (nets_page, "hosts in transfer #{}"),
    "search": (search_page, "search: {}"), "axfr": (axfr_page, "AXFR {}"),
    "report": (report.page, "overview of {}"), "spf": (spf.page, "SPF tree for {}"),
    "score": (score.page, "RPKI score for AS{}"),
    "compare": (paths.compare_page, "compare {}"),
}


def title(store, node):
    """A page's title, available before the page has loaded."""
    kind, value = node
    text = PAGES[kind][1].format(value)
    if kind in ("zone", "nets"):
        text += f": {store.zone(int(value))['zone']}"
    return clean(text)


def page(store, node, on_change=None, stop=None):
    """Build a page. on_change(rows) is called as rows arrive."""
    with watching(on_change, stop):
        return title(store, node), PAGES[node[0]][0](store, node[1])
