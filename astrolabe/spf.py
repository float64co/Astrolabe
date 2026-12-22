"""Full SPF expansion: follow every include and count the DNS lookups."""

import ipaddress
import re

from . import base, mail

TERM = re.compile(r"^([+\-~?]?)([a-z0-9]+)(?:([:=])([^/]*))?((?:/\d*)*)$", re.I)
MAX_RECORDS = 50


class Expansion:
    def __init__(self, store):
        self.store, self.lookups, self.records, self.voids = store, 0, 0, 0
        self.networks, self.problems = [], []

    def record(self, domain):
        found = mail._records(self.store, domain, "v=spf1")
        if len(found) != 1:
            self.problems.append(f"{domain}: {'no' if not found else 'more than one'} SPF record")
            return None
        return found[0]

    def addresses(self, name, types=("A", "AAAA")):
        found = [r["value"] for t in types for r in base.lookup(self.store, name, t)]
        if not found:
            self.voids += 1
        return found

    def hosts(self, kind, name, lengths):
        """The networks an a or mx term stands for."""
        names = [name]
        if kind == "mx":
            names = [r["value"].split()[-1].rstrip(".") for r in base.lookup(self.store, name, "MX")]
        sizes = re.match(r"(?:/(\d+))?(?://(\d+))?", lengths).groups()
        for host in [n for n in names if n][:10]:
            for address in self.addresses(host):
                ip = ipaddress.ip_address(address)
                size = sizes[0] if ip.version == 4 else sizes[1]
                yield ipaddress.ip_network(f"{ip}/{size or ip.max_prefixlen}", strict=False)

    def expand(self, domain, allowed=True, depth=0, seen=()):
        """Yield (indented text, link) for the record and everything under it."""
        pad = "  " * depth
        if domain in seen or depth > 10 or self.records >= MAX_RECORDS:
            self.problems.append(f"{domain}: include loop or too deeply nested")
            return
        self.records += 1
        record = self.record(domain)
        if record is None:
            yield f"{pad}(no usable record at {domain})", None
            return
        redirect = None
        has_all = False
        for term in record.split()[1:]:
            match = TERM.match(term)
            if not match or "%" in term:
                yield f"{pad}{term}  (not expanded: uses a macro or unknown syntax)", None
                if re.match(r"[+\-~?]?(include|exists|a|mx|ptr)\b|redirect=", term, re.I):
                    self.lookups += 1
                continue
            sign, kind, separator, value, lengths = match.groups()
            kind, sign = kind.lower(), sign or "+"
            passes = allowed and sign == "+"
            target = (value or domain).rstrip(".").lower()
            if kind == "redirect" and separator == "=":
                redirect = target
            elif separator == "=":
                continue  # exp= and other modifiers authorise nothing
            elif kind == "include":
                self.lookups += 1
                yield f"{pad}{term}", ("spf", target)
                yield from self.expand(target, passes, depth + 1, (*seen, domain))
            elif kind in ("ip4", "ip6"):
                yield f"{pad}{term}", None
                try:
                    network = ipaddress.ip_network(f"{value}{lengths}", strict=False)
                except ValueError:
                    self.problems.append(f"{domain}: bad address {term}")
                    continue
                if passes:
                    self.networks.append(network)
            elif kind in ("a", "mx"):
                self.lookups += 1
                found = list(self.hosts(kind, target, lengths))
                yield f"{pad}{term}  ({len(found)} addresses)", ("domain", target)
                for network in found:
                    yield f"{pad}  {network}", ("ip", str(network.network_address))
                if passes:
                    self.networks += found
            elif kind in ("ptr", "exists"):
                self.lookups += 1
                yield f"{pad}{term}  (depends on who is sending, so not expanded)", None
            elif kind == "all":
                has_all = True
                yield f"{pad}{term}", None
                if passes:
                    self.problems.append(f"{domain}: +all lets anyone send")
            else:
                yield f"{pad}{term}  (unknown)", None
        if redirect and not has_all:
            self.lookups += 1
            yield f"{pad}redirect={redirect}", ("spf", redirect)
            yield from self.expand(redirect, allowed, depth + 1, (*seen, domain))


def totals(networks):
    """(merged IPv4, merged IPv6) networks."""
    return tuple(list(ipaddress.collapse_addresses(n for n in networks if n.version == v))
                 for v in (4, 6))


def page(store, name):
    rows = base.Rows()
    found = Expansion(store)
    base.section(rows, "SPF tree", lambda: found.expand(name))

    def verdict():
        yield (f"{found.lookups} DNS lookups: " + ("over the limit of 10, so receivers give an error"
               if found.lookups > 10 else "within the limit of 10")), None
        if found.voids > 2:
            yield f"{found.voids} lookups found nothing, over the limit of 2", None
        for problem in found.problems:
            yield f"problem: {problem}", None

    def senders():
        four, six = totals(found.networks)
        yield f"{sum(n.num_addresses for n in four):,} IPv4 addresses in {len(four)} networks", None
        yield f"{len(six)} IPv6 networks", None
        for network in four + six:
            yield str(network), ("ip", str(network.network_address))

    base.section(rows, "Verdict", verdict)
    base.section(rows, "Who can send as this domain", senders)
    return rows
