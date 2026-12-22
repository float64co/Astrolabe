"""Verify DNSSEC signatures along the chain of trust, from the root down."""

import hashlib
import struct
import time

from . import dns, verify

# the root zone's key-signing keys, as published by IANA (key tag, SHA-256 digest)
ROOT_ANCHORS = (
    "20326 8 2 e06d44b80b8f1d39a95c0b0d7c65d08458e880409bbc683457104237c7f8ec8d",
    "38696 8 2 683d2d0acb8c9b712a1948b27f741219298d0a450d612c483af444a4c0fb2b16",
)


class Broken(Exception):
    pass


def labels(name):
    return [part for part in name.rstrip(".").split(".") if part]


def signed_data(owner, records, rrsig_rdata):
    """The bytes an RRSIG signs (RFC 4034, section 3.1.8.1)."""
    covered, _, signed_labels, ttl = struct.unpack("!HBBI", rrsig_rdata[:8])
    signer_end = 18
    while rrsig_rdata[signer_end]:
        signer_end += 1 + rrsig_rdata[signer_end]
    signer_end += 1
    parts = labels(owner.lower())
    if len(parts) > signed_labels:  # expanded from a wildcard
        parts = ["*"] + parts[len(parts) - signed_labels:]
    head = dns.encode_name(".".join(parts)) + struct.pack("!HHI", covered, 1, ttl)
    body = b"".join(head + struct.pack("!H", len(r)) + r
                    for r in sorted({bytes.fromhex(x["wire"]) for x in records}))
    return rrsig_rdata[:18] + rrsig_rdata[18:signer_end].lower() + body, signer_end


def check_rrset(owner, rtype, answer, keys, zone, now=None):
    """Return the key tag that signed the rtype records, or raise Broken."""
    now = time.time() if now is None else now
    records = [r for r in answer if r["type"] == rtype]
    problems = []
    for record in answer:
        if record["type"] != "RRSIG" or not record["value"].startswith(rtype + " "):
            continue
        rdata = bytes.fromhex(record["wire"])
        algorithm = rdata[2]
        expires, began, tag = struct.unpack("!IIH", rdata[8:18])
        signer = record["value"].split()[7].rstrip(".").lower()
        if signer != zone.rstrip("."):
            continue
        if not began <= now <= expires:
            problems.append(f"signature by key {tag} is outside its validity dates")
            continue
        data, signature_at = signed_data(owner, records, rdata)
        for key in keys:
            if (dns_key_tag(key) == tag and key[3] == algorithm
                    and verify.verify(algorithm, key[4:], data, rdata[signature_at:])):
                return tag
        problems.append(f"signature by key {tag} does not verify")
    raise Broken(problems[0] if problems else f"no signature over the {rtype} records")


def dns_key_tag(rdata):
    total = sum(b << 8 if i % 2 == 0 else b for i, b in enumerate(rdata))
    return (total + (total >> 16)) & 0xFFFF


def trusted_by(key, owner, ds_value):
    tag, algorithm, digest_type, digest = ds_value.split()
    name = {"1": "sha1", "2": "sha256", "4": "sha384"}.get(digest_type)
    if not name or int(tag) != dns_key_tag(key) or int(algorithm) != key[3]:
        return False
    return hashlib.new(name, dns.encode_name(owner.lower()) + key).hexdigest() == digest.lower()


def zone_keys(zone, answer, ds_values):
    """The zone's keys, once a DS-matched key is shown to have signed them."""
    keys = [bytes.fromhex(r["wire"]) for r in answer if r["type"] == "DNSKEY"]
    anchored = [k for k in keys if any(trusted_by(k, zone, d) for d in ds_values)]
    if not anchored:
        raise Broken("no key matches the DS record")
    check_rrset(zone, "DNSKEY", answer, anchored, zone)
    return keys


def walk(name, fetch):
    """Yield (ok, message) for each step from the root to name.

    fetch(name, type) returns records with their signatures and wire form.
    """
    keys = zone_keys(".", fetch(".", "DNSKEY"), ROOT_ANCHORS)
    yield True, "root: keys match the built-in trust anchor and verify"
    zone, parts = ".", labels(name.lower())
    for depth in range(1, len(parts) + 1):
        child = ".".join(parts[-depth:])
        answer = fetch(child, "DS")
        ds = [r["value"] for r in answer if r["type"] == "DS"]
        if not ds:
            if any(r["type"] == "NS" for r in fetch(child, "NS")):
                yield None, f"{child}: delegated without a DS record, so not signed from here down"
                return
            continue  # not a zone of its own
        check_rrset(child, "DS", answer, keys, zone)
        keys = zone_keys(child, fetch(child, "DNSKEY"), ds)
        zone = child
        yield True, f"{child}: DS signed by the parent, keys match it and verify"
    for rtype in ("SOA", "A", "AAAA", "MX"):
        answer = fetch(name, rtype)
        # skip names answered through a CNAME, which lives under other keys
        if any(r["type"] == rtype and r["name"].rstrip(".").lower() == name for r in answer):
            tag = check_rrset(name, rtype, answer, keys, zone)
            yield True, f"{name} {rtype}: signature by key {tag} verifies"
