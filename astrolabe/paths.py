"""Traceroute (loss and latency per hop, updating live) and path comparison."""

import concurrent.futures
import ipaddress
import time

from . import base, trace

ROUNDS = 600  # a traceroute left running stops by itself


def resolve(store, target):
    try:
        return str(ipaddress.ip_address(target))
    except ValueError:
        found = base.lookup(store, target, "A")
        if not found:
            raise OSError(f"no IPv4 address for {target}")
        return found[0]["value"]


class Hop:
    def __init__(self):
        self.address, self.sent, self.times = None, 0, []

    def add(self, address, ms):
        self.sent += 1
        if address:
            self.address = address
            self.times.append(ms)

    def line(self, ttl):
        loss = 100 * (self.sent - len(self.times)) / self.sent
        if not self.times:
            return f"{ttl:>2}  {'*':<39} {loss:4.0f}%"
        t = self.times
        return (f"{ttl:>2}  {self.address:<39} {loss:4.0f}% {t[-1]:7.1f} "
                f"{sum(t) / len(t):7.1f} {min(t):7.1f} {max(t):7.1f}")


def table(address, hops, rounds):
    rows = base.Rows()
    # append directly: the caller publishes once, when the whole table is ready
    rows.append((f"# to {address}, round {rounds}  (leave the page to stop)", None))
    rows.append((f"# {'':2}  {'hop':<39} loss    last     avg    best   worst", None))
    for ttl, hop in enumerate(hops, 1):
        rows.append((f"  {hop.line(ttl)}", ("ip", hop.address) if hop.address else None))
    return rows


def traceroute_page(store, target, rounds=ROUNDS, interval=1.0):
    address = resolve(store, target)
    rows = base.Rows()
    rows.add(f"# to {address}: finding the path...")
    path = list(trace.hops(address, timeout=1.0))
    reached = [ttl for ttl, _, _, done in path if done]
    last = max((ttl for ttl, responder, _, _ in path if responder), default=0)
    length = reached[0] if reached else last
    if not length:
        rows.add("  nothing on the path answered")
        return rows
    hops = [Hop() for _ in range(length)]
    with concurrent.futures.ThreadPoolExecutor(length) as pool:
        for number in range(1, rounds + 1):
            began = time.monotonic()
            replies = pool.map(lambda ttl: trace._probe(address, ttl, 1.0), range(1, length + 1))
            for hop, (responder, ms, _) in zip(hops, replies):
                hop.add(responder, ms)
            rows = table(address, hops, number)
            if base.stopped():
                break
            base.publish(rows)
            if number == rounds:
                break
            time.sleep(max(0, interval - (time.monotonic() - began)))
    return rows


def divergence(a, b):
    """Index of the first hop where both answered and differ, or None."""
    return next((i for i, (x, y) in enumerate(zip(a, b)) if x and y and x != y), None)


def compare_page(store, value):
    first, second = value.split()
    rows = base.Rows()
    rows.add(f"# tracing {first} and {second}...")
    addresses = [resolve(store, t) for t in (first, second)]
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        a, b = pool.map(lambda ip: [hop[1] for hop in trace.hops(ip)], addresses)
    split = divergence(a, b)
    shared = split if split is not None else min(len(a), len(b))
    described = {}

    def show(ttl, responder):
        if not responder:
            return f"{ttl:>2}  *", None
        if responder not in described:
            described[responder] = trace._describe(store, responder)[0]
        return f"{ttl:>2}  {responder:<39} {described[responder]}", ("ip", responder)

    def common():
        for i in range(shared):
            yield show(i + 1, a[i] or b[i])

    base.section(rows, "Shared path", common)
    if split is None:
        rows.add("# The paths did not differ at any hop that answered for both")
    else:
        rows.add(f"# They split at hop {split + 1}")
    for name, address, path in ((first, addresses[0], a), (second, addresses[1], b)):
        base.section(rows, f"Then to {name} ({address}), {len(path)} hops in all",
                     lambda: [show(i + 1, path[i]) for i in range(shared, len(path))])
    rows.add("# Note")
    rows.add("  load balancers can send probes different ways, which looks like a split")
    return rows
