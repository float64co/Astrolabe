"""Pages about one autonomous system, written for people."""

import math

from . import asnames, base, sources

PER_GROUP = 100
BAR_KEY = "bars: AS paths seen, relative to the strongest neighbour (square root scale)"
# which side of this network a neighbour is seen on in routes
GROUPS = (("left", "Mostly upstream or peers", "up"),
          ("right", "Mostly downstream", "down"),
          ("uncertain", "Relationship unclear", "?"))


def bar(power, largest):
    """Up to eight blocks. Square root, as a few neighbours dwarf the rest."""
    if power <= 0 or largest <= 0:
        return ""
    return "█" * max(1, round(8 * math.sqrt(power / largest)))


def _names(store, problems):
    try:
        return asnames.load(store)
    except sources.SourceError as exc:
        problems.append(f"names unavailable: {exc}")
        return {}


def _neighbours(store, asn):
    found = sources.ripestat(store, "asn-neighbours", f"AS{asn}").get("neighbours", [])
    return sorted(found, key=lambda n: (-n.get("power", 0), n["asn"]))


def _who(neighbour, names):
    name, country = names.get(neighbour["asn"], ("(unnamed)", ""))
    number = f"AS{neighbour['asn']}"
    return f"{name:<40.40} {country:<2}  {number:<12}"


def page(store, asn):
    rows = base.Rows()
    problems = []  # reported under the summary, which has to come first
    names = _names(store, problems)
    name, country = names.get(int(asn), (None, ""))
    neighbours = prefixes = None
    try:
        neighbours = _neighbours(store, asn)
    except (sources.SourceError, KeyError, TypeError) as exc:
        problems.append(f"neighbours unavailable: {exc}")
    try:
        prefixes = sources.ripestat(store, "announced-prefixes", f"AS{asn}")["prefixes"]
    except (sources.SourceError, KeyError, TypeError) as exc:
        problems.append(f"prefixes unavailable: {exc}")
    if name is None:
        try:
            name = sources.ripestat(store, "as-overview", f"AS{asn}").get("holder") or "unknown holder"
        except sources.SourceError:
            name = "unknown holder"

    where = asnames.countries().get(country, country)
    count = lambda found: "?" if found is None else f"{len(found):,}"
    rows.add(f"# {name}{'  -  ' + where if where else ''}")
    rows.add(f"  AS{asn}: {count(neighbours)} neighbours, {count(prefixes)} announced prefixes")
    for problem in problems:
        rows.add(f"  {problem}")
    rows.add("  neighbours by country (o)", ("asncc", asn))
    rows.add("  RPKI safety score", ("score", asn))

    largest = max((n.get("power", 0) for n in neighbours or []), default=0)
    if neighbours:
        rows.add(f"  {BAR_KEY}")
    for kind, title, _ in GROUPS:
        group = [n for n in neighbours or [] if n.get("type") == kind]
        if not group:
            continue
        rows.add(f"# {title} ({len(group):,})")
        for neighbour in group[:PER_GROUP]:
            strength = bar(neighbour.get("power", 0), largest)
            rows.add(f"  {_who(neighbour, names)} {strength}", ("asn", str(neighbour["asn"])))
        if len(group) > PER_GROUP:
            rows.add(f"  ({len(group) - PER_GROUP:,} weaker ones not shown; see them by country)")

    def announced():
        for p in (prefixes or [])[:100]:
            yield p["prefix"], ("rpki", f"{asn} {p['prefix']}")
        if len(prefixes or []) > 100:
            yield f"({len(prefixes) - 100:,} more not shown)", None

    base.section(rows, "Announced prefixes (follow one to check its RPKI)", announced)
    return rows


def country_page(store, asn):
    rows = base.Rows()
    problems = []
    names = _names(store, problems)
    for problem in problems:
        rows.add(problem)
    neighbours = _neighbours(store, asn)
    largest = max((n.get("power", 0) for n in neighbours), default=0)
    by_country = {}
    for neighbour in neighbours:
        by_country.setdefault(names.get(neighbour["asn"], ("", ""))[1], []).append(neighbour)
    if neighbours:
        rows.add(f"  {BAR_KEY}")
    english = asnames.countries()
    tags = {kind: tag for kind, _, tag in GROUPS}
    for code, group in sorted(by_country.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        rows.add(f"# {english.get(code, code) or 'Country unknown'} ({len(group):,})")
        for neighbour in group:
            tag = tags.get(neighbour.get("type"), "?")
            strength = bar(neighbour.get("power", 0), largest)
            rows.add(f"  {_who(neighbour, names)} {tag:<4} {strength}", ("asn", str(neighbour["asn"])))
    if not neighbours:
        rows.add("no neighbours seen")
    return rows
