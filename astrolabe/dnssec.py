"""DNSSEC: show a zone's keys, delegation and signatures in readable form."""

import base64
import datetime
import hashlib
import struct

from . import base, chain, dns

ALGORITHMS = {5: "RSASHA1", 7: "RSASHA1-NSEC3", 8: "RSASHA256", 10: "RSASHA512",
              13: "ECDSAP256SHA256", 14: "ECDSAP384SHA384", 15: "ED25519", 16: "ED448"}
DIGESTS = {1: "sha1", 2: "sha256", 4: "sha384"}
FALLBACK = "1.1.1.1"  # for when the local resolver strips signatures


def algorithm(number):
    return ALGORITHMS.get(int(number), f"algorithm {number}")


def key_rdata(value):
    flags, protocol, alg, key = value.split(None, 3)
    return struct.pack("!HBB", int(flags), int(protocol), int(alg)) + base64.b64decode(key)


def key_tag(rdata):
    total = sum(b << 8 if i % 2 == 0 else b for i, b in enumerate(rdata))
    return (total + (total >> 16)) & 0xFFFF


def ds_matches(owner, dnskey, ds):
    """Whether a DS record value is the digest of a DNSKEY record value."""
    tag, alg, digest_type, digest = ds.split()
    rdata = key_rdata(dnskey)
    if int(tag) != key_tag(rdata) or int(alg) != rdata[3] or int(digest_type) not in DIGESTS:
        return False
    data = dns.encode_name(owner.lower()) + rdata
    return hashlib.new(DIGESTS[int(digest_type)], data).hexdigest() == digest.lower()


def fetch(name, rtype):
    """(records, validated by the resolver, resolver used)."""
    server = dns.system_resolver()
    try:
        records, validated = dns.query_dnssec(name, rtype, server)
        if records and not any(r["type"] == "RRSIG" for r in records):
            server = FALLBACK
            records, validated = dns.query_dnssec(name, rtype, server)
    except dns.DNSError as exc:
        if "SERVFAIL" not in str(exc):
            raise
        # probably failed validation: fetch it anyway and judge it ourselves
        server, validated = FALLBACK, False
        records, _ = dns.query_dnssec(name, rtype, server, unchecked=True)
    return records, validated, server


def signed_records(store, name, rtype):
    """Records with signatures and wire form, for checking the chain."""
    return store.cached(f"signed:{rtype}:{name}", lambda: fetch(name, rtype)[0], ttl=600)


def _signature(value, now):
    covered, alg, _, _, expires, began, tag, signer, _ = value.split(None, 8)
    end = datetime.datetime.strptime(expires, "%Y%m%d%H%M%S").replace(tzinfo=datetime.timezone.utc)
    start = datetime.datetime.strptime(began, "%Y%m%d%H%M%S")
    left = (end - now).days
    state = "EXPIRED" if end < now else f"{left} days left"
    return (f"{covered:<7} signed by {signer} key {tag} ({algorithm(alg)}), "
            f"{start:%Y-%m-%d} to {end:%Y-%m-%d}, {state}")


def page(store, name):
    rows = base.Rows()
    got = {}

    def get(rtype):
        if rtype not in got:
            got[rtype] = store.cached(f"dnssec2:{rtype}:{name}", lambda: fetch(name, rtype), ttl=600)
        return got[rtype]

    def of(rtype):
        return [r["value"] for r in get(rtype)[0] if r["type"] == rtype]

    def status():
        keys, delegations = of("DNSKEY"), of("DS")
        if not keys and not delegations:
            yield "not signed (no DNSKEY or DS at this name)", None
            if name.count(".") > 1:
                parent = name.split(".", 1)[1]
                yield f"keys live at the top of a zone; try {parent}", ("dnssec", parent)
            return
        if keys and not delegations:
            yield "signed, but the parent has no DS record, so the chain of trust is broken", None
        elif delegations and not keys:
            yield "problem: the parent expects signatures but there are no keys", None
        elif any(ds_matches(name, k, d) for k in keys for d in delegations):
            yield "signed, and a key matches the parent's DS record", None
        else:
            yield "problem: no key matches the parent's DS record", None
        _, validated, server = get("DNSKEY")
        verdict = "validated it" if validated else "did not mark it as validated"
        yield f"the resolver {server} {verdict}", None

    def delegation():
        keys = of("DNSKEY")
        for value in of("DS"):
            tag, alg, digest_type, _ = value.split()
            match = any(ds_matches(name, k, value) for k in keys)
            yield (f"key {tag}, {algorithm(alg)}, {DIGESTS.get(int(digest_type), digest_type)} digest: "
                   f"{'matches a key below' if match else 'no matching key'}"), None

    def keys():
        for value in of("DNSKEY"):
            flags, _, alg, _ = value.split(None, 3)
            role = "key-signing" if int(flags) & 1 else "zone-signing"
            revoked = ", REVOKED" if int(flags) & 0x80 else ""
            yield f"key {key_tag(key_rdata(value)):<6} {role:<13} {algorithm(alg)}{revoked}", None

    def signatures():
        now = datetime.datetime.now(datetime.timezone.utc)
        for rtype in ("DS", "DNSKEY", "SOA"):
            for record in get(rtype)[0]:
                if record["type"] == "RRSIG":
                    yield _signature(record["value"], now), None

    def verification():
        try:
            for ok, message in chain.walk(name, lambda n, t: signed_records(store, n, t)):
                yield f"{'ok ' if ok else '-- '} {message}", None
        except chain.Broken as exc:
            yield f"FAILED  {exc}", None
        except chain.verify.Unsupported as exc:
            yield f"cannot check: {exc}", None

    base.section(rows, "Status", status)
    base.section(rows, "Signature verification, from the root", verification)
    base.section(rows, "Delegation from the parent (DS)", delegation)
    base.section(rows, "Keys (DNSKEY)", keys)
    base.section(rows, "Signatures (RRSIG)", signatures)
    rows.add("# Limits")
    rows.add("  proofs that a record does not exist (NSEC, NSEC3) are not verified")
    return rows
