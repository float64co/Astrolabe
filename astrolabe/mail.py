"""Email health: MX, SPF, DMARC and transport security, in plain English."""

import re

from . import base
from .sources import SHARED_LABELS


def txt_value(value):
    """Join the quoted strings of a TXT record back into one."""
    parts = re.findall(r'"((?:\\.|[^"\\])*)"', value)
    return re.sub(r'\\(["\\])', r"\1", "".join(parts))


def _records(store, name, prefix):
    values = [txt_value(r["value"]) for r in base.lookup(store, name, "TXT")]
    return [v for v in values
            if v.lower() == prefix or v.lower().startswith((prefix + " ", prefix + ";"))]


def organisation(name):
    """The registered domain, near enough for DMARC fallback."""
    labels = name.split(".")
    keep = 3 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in SHARED_LABELS else 2
    return ".".join(labels[-keep:])


QUALIFIERS = {"+": "allow", "-": "reject", "~": "mark as suspicious", "?": "no opinion on"}


def explain_spf(record):
    """(text, link) for each term of an SPF record."""
    lookups = 0
    for term in record.split()[1:]:
        sign = term[0] if term[0] in QUALIFIERS else "+"
        body = term.lstrip("+-~?")
        key, _, value = re.split(r"([:=/])", body, maxsplit=1) if re.search(r"[:=/]", body) else (body, "", "")
        key = key.lower()
        link = None
        if key == "all":
            what = "everyone else"
        elif key in ("ip4", "ip6"):
            what = f"the addresses {value}"
        elif key in ("a", "mx"):
            what = f"the {key.upper()} hosts of {value or 'this domain'}"
            lookups += 1
        elif key in ("include", "redirect", "exists", "ptr"):
            lookups += 1
            what = f"whatever {value or 'this domain'} permits ({key})"
            if "%" not in value and value:
                link = ("email", value.rstrip("."))
        else:
            yield f"{term}: other setting", None
            continue
        verb = "defer to" if key == "redirect" else QUALIFIERS[sign]
        yield f"{term}: {verb} {what}", link
    if lookups > 10:
        yield f"problem: {lookups} DNS lookups, over the limit of 10", None
    else:
        yield f"{lookups} direct DNS lookups (limit 10; includes add their own)", None


def tags(record):
    pairs = (part.partition("=") for part in record.split(";"))
    return {k.strip().lower(): v.strip() for k, sep, v in pairs if sep}


POLICIES = {"reject": "reject it", "quarantine": "treat it as spam", "none": "deliver it as normal"}


def page(store, name):
    rows = base.Rows()

    def mx():
        found = base.lookup(store, name, "MX")
        if not found:
            yield "no MX record: mail would go to the domain's own address, if it has one", None
        for record in found:
            host = record["value"].split()[-1].rstrip(".")
            if not host:
                yield "null MX: this domain says it accepts no mail", None
            else:
                yield f"{record['value']}", ("domain", host)

    def spf():
        found = _records(store, name, "v=spf1")
        if not found:
            yield "missing: receivers cannot tell which servers may send for this domain", None
        elif len(found) > 1:
            yield "problem: more than one SPF record, which receivers treat as an error", None
        for record in found:
            yield record, None
            yield from explain_spf(record)

    def dmarc():
        source, found = name, _records(store, f"_dmarc.{name}", "v=dmarc1")
        parent = organisation(name)
        if not found and parent != name:
            source, found = parent, _records(store, f"_dmarc.{parent}", "v=dmarc1")
        if not found:
            yield "missing: nothing asks receivers to act on forged mail from this domain", None
            return
        if len(found) > 1:
            yield "problem: more than one DMARC record, so receivers ignore them all", None
            return
        yield found[0], None
        values = tags(found[0])
        policy = values.get("p", "").lower()
        if source != name:
            yield f"inherited from {source}", ("email", source)
            policy = values.get("sp", policy).lower()
        yield f"mail that fails the checks: {POLICIES.get(policy, 'invalid policy')}", None
        if values.get("pct", "100") != "100":
            yield f"applied to only {values['pct']}% of failing mail", None
        yield (f"reports go to {values['rua']}" if values.get("rua")
               else "no aggregate reports requested"), None

    def transport():
        sts = _records(store, f"_mta-sts.{name}", "v=stsv1")
        yield f"MTA-STS (require TLS for incoming mail): {'announced' if sts else 'not set up'}", None
        rpt = _records(store, f"_smtp._tls.{name}", "v=tlsrptv1")
        yield f"TLS reporting: {'set up' if rpt else 'not set up'}", None

    base.section(rows, "Where mail goes (MX)", mx)
    base.section(rows, "Who may send (SPF)", spf)
    rows.add("  full expansion, following every include", ("spf", name))
    base.section(rows, "What happens to forgeries (DMARC)", dmarc)
    base.section(rows, "Transport security", transport)
    rows.add("# Not checked")
    rows.add("  DKIM: its records can only be found if you know the selector name")
    return rows
