"""Traceroute without root, using the Linux socket error queue.

UDP probes are sent with a rising TTL. Each router that drops one answers with
ICMP, which the kernel hands back to us through IP_RECVERR.
"""

import ipaddress
import select
import socket
import struct
import time

from . import base, sources

MSG_ERRQUEUE = getattr(socket, "MSG_ERRQUEUE", 0x2000)
FIRST_PORT = 33434


def _probe(address, ttl, timeout):
    """(responder or None, milliseconds, reached the destination)."""
    v6 = ":" in address
    level = socket.IPPROTO_IPV6 if v6 else socket.IPPROTO_IP
    with socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(level, socket.IPV6_UNICAST_HOPS if v6 else socket.IP_TTL, ttl)
        sock.setsockopt(level, 25 if v6 else 11, 1)  # IPV6_RECVERR / IP_RECVERR
        sock.connect((address, FIRST_PORT + ttl))
        began = time.monotonic()
        sock.send(b"astrolabe")
        poller = select.poll()
        poller.register(sock, select.POLLIN | select.POLLERR)
        if not poller.poll(timeout * 1000):
            return None, None, False
        ms = (time.monotonic() - began) * 1000
        try:
            _, ancillary, _, _ = sock.recvmsg(512, 512, MSG_ERRQUEUE)
        except BlockingIOError:  # an ordinary reply: the destination answered
            return address, ms, True
        for _, _, data in ancillary:
            _, origin, icmp_type = struct.unpack("=IBB", data[:6])
            if origin not in (2, 3):  # not from ICMP or ICMPv6: a local error
                raise OSError("could not send the probe (no route?)")
            raw = data[24:40] if v6 else data[20:24]  # the offender's address
            unreachable = 1 if v6 else 3
            return str(ipaddress.ip_address(raw)), ms, icmp_type == unreachable
    return None, None, False


def hops(address, max_hops=30, timeout=1.5):
    """Yield (ttl, responder, ms, reached), giving up after five silent hops."""
    silent = 0
    for ttl in range(1, max_hops + 1):
        for _ in range(2):
            responder, ms, reached = _probe(address, ttl, timeout)
            if responder:
                break
        yield ttl, responder, ms, reached
        silent = 0 if responder else silent + 1
        if reached or silent >= 5:
            return


def _describe(store, address):
    """(text, link to the AS page) for a hop address."""
    if not ipaddress.ip_address(address).is_global:
        return "private network", None
    try:
        asns = sources.ripestat(store, "network-info", address).get("asns", [])
        if not asns:
            return "not announced", None
        holder = sources.ripestat(store, "as-overview", f"AS{asns[0]}").get("holder", "")
        return f"AS{asns[0]} {holder}", ("asn", str(asns[0]))
    except (sources.SourceError, KeyError):
        return "", None


def page(store, target):
    rows = base.Rows()

    def path():
        try:
            address = str(ipaddress.ip_address(target))
        except ValueError:
            found = base.lookup(store, target, "A")
            if not found:
                raise OSError(f"no IPv4 address for {target}")
            address = found[0]["value"]
        yield f"to {address}", ("ip", address)
        last_asn, reached = None, False
        for ttl, responder, ms, reached in hops(address):
            if not responder:
                yield f"{ttl:>2}  *", None
                continue
            where, asn = _describe(store, responder)
            # mark the point where the path crosses into another network
            if asn and asn != last_asn:
                yield f"    -> {where}", asn
                last_asn = asn
            yield f"{ttl:>2}  {responder:<39} {ms:7.1f} ms  {'' if asn else where}", ("ip", responder)
        if not reached:
            yield "the destination did not answer; many hosts and firewalls stay silent", None

    base.section(rows, "Path (hops are followable, as are the networks)", path)
    return rows
