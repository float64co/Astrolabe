"""How well a network's announced routes are covered by RPKI."""

import concurrent.futures

from . import base, sources

SAMPLE = 200  # prefixes checked, so large networks do not flood RIPEstat
WORKERS = 6   # RIPEstat asks for at most 8 requests at once


def sample(items, limit):
    """Up to limit items, spread evenly across the list."""
    if len(items) <= limit:
        return items
    return [items[i * len(items) // limit] for i in range(limit)]


def page(store, asn):
    def build(done, total, checked, counts, bad):
        rows = base.Rows()
        rows.add("# RPKI coverage")
        if total is None:
            rows.add("  fetching the announced prefixes...")
            return rows
        scope = f"all {total}" if total == checked else f"a sample of {checked} of {total}"
        rows.add(f"  {done}/{checked} checked ({scope} announced prefixes)")
        if done:
            share = lambda key: f"{counts.get(key, 0):>5}  {100 * counts.get(key, 0) / done:5.1f}%"
            rows.add(f"  valid    {share('valid')}")
            rows.add(f"  unknown  {share('unknown')}   no authorisation published")
            rows.add(f"  invalid  {share('invalid')}")
            if counts.get("failed"):
                rows.add(f"  failed   {share('failed')}   could not be checked")
        if done == checked and done > counts.get("failed", 0):
            score = 100 * counts.get("valid", 0) / (done - counts.get("failed", 0))
            rows.add(f"# Safety score: {score:.0f}/100" + ("  (with INVALID routes)" if bad else ""))
        if bad:
            rows.add("# Invalid routes")
            for prefix in bad:
                rows.add(f"  {prefix}", ("rpki", f"{asn} {prefix}"))
        return rows

    base.publish(build(0, None, 0, {}, []))
    try:
        found = sources.ripestat(store, "announced-prefixes", f"AS{asn}")["prefixes"]
    except (sources.SourceError, KeyError) as exc:
        rows = base.Rows()
        rows.add(f"unavailable: {exc}")
        return rows
    prefixes = [p["prefix"] for p in found]
    chosen, counts, bad = sample(prefixes, SAMPLE), {}, []
    if not chosen:
        rows = base.Rows()
        rows.add("this network announces no prefixes")
        return rows

    def status(prefix):
        for _ in range(2):
            try:
                return sources.ripestat(store, "rpki-validation", f"AS{asn}", prefix=prefix)["status"]
            except (sources.SourceError, KeyError):
                pass
        return "failed"

    pool = concurrent.futures.ThreadPoolExecutor(WORKERS)
    try:
        futures = {pool.submit(status, p): p for p in chosen}
        for done, future in enumerate(concurrent.futures.as_completed(futures), 1):
            result = future.result()
            if result.startswith("invalid"):
                result = "invalid"
                bad.append(futures[future])
            counts[result] = counts.get(result, 0) + 1
            rows = build(done, len(prefixes), len(chosen), counts, sorted(bad))
            base.publish(rows)
    finally:  # leaving the page early drops the checks not yet started
        pool.shutdown(wait=False, cancel_futures=True)
    return rows
