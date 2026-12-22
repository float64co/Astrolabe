"""One-screen overview of a domain: a verdict per check, linking to the detail."""

import concurrent.futures

from . import base, chain, dnssec, mail, sources, spf


def _addresses(store, name):
    found = base.lookup(store, name, "A") + base.lookup(store, name, "AAAA")
    if not found:
        yield "Address    none", ("domain", name)
        return
    first = found[0]["value"]
    asns = sources.ripestat(store, "network-info", first).get("asns", [])
    holder = sources.ripestat(store, "as-overview", f"AS{asns[0]}").get("holder", "") if asns else ""
    more = f" (+{len(found) - 1} more)" if len(found) > 1 else ""
    yield f"Address    {first}{more}", ("ip", first)
    if asns:
        yield f"Network    AS{asns[0]} {holder}", ("asn", str(asns[0]))


def _routing(store, name):
    found = base.lookup(store, name, "A")[:4]
    results = {}
    for record in found:
        info = sources.ripestat(store, "network-info", record["value"])
        for asn in info.get("asns", []):
            status = sources.ripestat(store, "rpki-validation", f"AS{asn}", prefix=info["prefix"])["status"]
            results[f"{asn} {info['prefix']}"] = status
    if not results:
        yield "Routing    no announced IPv4 route to check", None
        return
    worst = next((r for r in results.items() if r[1].startswith("invalid")),
                 next((r for r in results.items() if r[1] != "valid"), next(iter(results.items()))))
    good = sum(s == "valid" for s in results.values())
    yield f"Routing    RPKI valid for {good} of {len(results)} routes", ("rpki", worst[0])


def _nameservers(store, name):
    zone = mail.organisation(name)
    hosts = [r["value"].rstrip(".") for r in base.lookup(store, zone, "NS")]
    providers = sorted({mail.organisation(h) for h in hosts})
    yield f"DNS        {len(hosts)} nameservers at {', '.join(providers) or 'none'}", ("domain", zone)


def _registration(store, name):
    registered, fields = sources.registration(store, name)
    values = dict(fields)
    expiry = next((values[k] for k in ("expiration", "registry expiry date", "expiry date")
                   if k in values), "unknown")
    yield f"Domain     {registered}, expires {expiry[:10]}", ("domain", registered)


def _mail(store, name):
    records = mail._records(store, name, "v=spf1")
    if len(records) != 1:
        yield f"SPF        {'missing' if not records else 'broken: several records'}", ("email", name)
    else:
        expansion = spf.Expansion(store)
        list(expansion.expand(name))
        ending = next((t for t in records[0].split() if t.lstrip("+-~?").lower() == "all"), "no 'all'")
        over = " (OVER the limit)" if expansion.lookups > 10 else ""
        yield f"SPF        {ending}, {expansion.lookups} lookups{over}", ("spf", name)
    source = name
    found = mail._records(store, f"_dmarc.{name}", "v=dmarc1")
    if not found and mail.organisation(name) != name:
        source = mail.organisation(name)
        found = mail._records(store, f"_dmarc.{source}", "v=dmarc1")
    values = mail.tags(found[0]) if len(found) == 1 else {}
    policy = values.get("sp" if source != name and "sp" in values else "p", "missing")
    yield f"DMARC      {policy}", ("email", name)


def _dnssec(store, name):
    try:
        steps = list(chain.walk(name, lambda n, t: dnssec.signed_records(store, n, t)))
    except chain.Broken as exc:
        yield f"DNSSEC     BROKEN: {exc}", ("dnssec", name)
        return
    signed = all(ok for ok, _ in steps)
    yield f"DNSSEC     {'verified from the root' if signed else 'not signed'}", ("dnssec", name)


def page(store, name):
    rows = base.Rows()
    checks = {"Address": _addresses, "Routing": _routing, "DNS": _nameservers,
              "Domain": _registration, "Mail": _mail, "DNSSEC": _dnssec}

    def run():
        # checks run together; results are shown in a fixed order as they finish
        with concurrent.futures.ThreadPoolExecutor(len(checks)) as pool:
            futures = [pool.submit(lambda c: list(c(store, name)), c) for c in checks.values()]
            for label, future in zip(checks, futures):
                try:
                    yield from future.result()
                except Exception as exc:  # one failed check must not lose the rest
                    yield f"{label:<11}unavailable: {exc}", None

    base.section(rows, "Overview (follow a line for detail)", run)
    return rows
