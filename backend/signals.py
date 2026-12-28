"""Local Wazuh enrichment. No alert-derived requests leave the lab."""

import ipaddress, json, time, re
from collections import Counter
from functools import lru_cache
import httpx
from sqlalchemy import select
from db import Item, put, now

FEED = "network:drop"
TTL = 7 * 86400


def download(version):
    with httpx.stream(
        "GET",
        f"https://www.spamhaus.org/drop/drop_v{version}.json",
        timeout=20,
        trust_env=False,
    ) as response:
        response.raise_for_status()
        data = bytearray()
        for chunk in response.iter_bytes():
            data.extend(chunk)
            if len(data) > 4_000_000:
                raise ValueError("Oversize list")
    lines = data.splitlines()
    meta = json.loads(lines.pop())
    if (
        not lines
        or meta["type"] != "metadata"
        or meta["records"] != len(lines)
        or not -600 <= time.time() - meta["timestamp"] < TTL
    ):
        raise ValueError("Expired or incomplete list")
    entries = {}
    for line in lines:
        row = json.loads(line)
        block = ipaddress.ip_network(row["cidr"])
        if (
            block.version != version
            or block.prefixlen < (8 if version == 4 else 16)
            or not re.fullmatch(r"SBL[0-9]+", row["sblid"])
        ):
            raise ValueError("Unexpected range")
        entries[str(block)] = row["sblid"]
    return entries, meta["timestamp"]


def refresh_drop(s):
    old = s.get(Item, FEED)
    previous = old.data if old else {}
    clock = time.time()
    if clock - previous.get("attempt", 0) < (21600 if previous.get("ok") else 3600):
        return
    try:
        v4, a = download(4)
        v6, b = download(6)
        values = dict(entries={**v4, **v6}, published=min(a, b), success=now(), ok=True)
    except (
        httpx.HTTPError,
        ValueError,
        TypeError,
        IndexError,
        KeyError,
        OverflowError,
    ):
        values = {**previous, "ok": False}
    values["attempt"] = clock
    put(s, "network_feed", FEED, "DROP", **values)
    s.commit()


def usable(feed):
    return bool(
        feed
        and feed.data.get("entries")
        and 0 <= time.time() - feed.data["published"] < TTL
    )


@lru_cache(maxsize=2)
def networks(items):
    return {
        (net.version, net.prefixlen, int(net.network_address)): ref
        for cidr, ref in items
        for net in [ipaddress.ip_network(cidr)]
    }


def enrich(s, row):
    data = row.get("data") or {}
    addresses = {}
    for name, field in (
        ("source", "srcip"),
        ("destination", "dstip"),
        ("destination", "destip"),
    ):
        raw = data.get(field)
        if not isinstance(raw, str) or len(raw) > 64:
            continue
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            continue
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if ip.is_global and not ip.is_multicast:
            addresses[ip] = name
    if not addresses:
        return {"status": "No public IP"}
    feed = s.get(Item, FEED)
    if not usable(feed):
        return {"status": "Feed unavailable"}
    index = networks(tuple(feed.data["entries"].items()))
    hits = []
    for ip, side in addresses.items():
        for prefix in range(ip.max_prefixlen, 0, -1):
            shift = ip.max_prefixlen - prefix
            ref = index.get((ip.version, prefix, (int(ip) >> shift) << shift))
            if ref:
                hits.append(f"{side} · {ref}")
                break
    return dict(
        status="DROP match" if hits else "No DROP match",
        matches=hits,
        checked=feed.data["success"],
    )


def notify(s, case, old):
    d = case.data
    if d["origin"] != "live":
        return
    if not old:
        reason = "Investigation opened"
    elif d["severity"] != old["severity"]:
        reason = "Severity increased"
    elif d.get("matches") and not old.get("matches"):
        reason = "Network match"
    else:
        return
    put(
        s,
        "notification",
        f"notice:{case.id}:{reason}:{d['severity']}",
        reason,
        case=case.id,
        severity=d["severity"],
        label=case.title,
        asset=d["asset"],
    )


def mapping(s, ids):
    result = []
    for tid in ids:
        if not re.fullmatch(r"T[0-9]{4}(?:\.[0-9]{3})?", tid):
            continue
        intel = s.get(Item, tid)
        known = intel and intel.kind == "intel" and intel.data.get("source") == "ATT&CK"
        result.append(
            dict(
                id=tid,
                name=intel.title if known else "Catalog entry unavailable",
                tactics=intel.data.get("tactics", []) if known else [],
            )
        )
    return result


def dashboard(s, start):
    feed = s.get(Item, FEED)
    data = feed.data if feed else {}
    stats = Counter()
    counts = Counter()
    latest = {}
    events = s.execute(
        select(Item.id, Item.data)
        .where(
            Item.kind == "event",
            Item.data["origin"].as_string() == "live",
            Item.at >= start,
        )
        .order_by(Item.at.desc(), Item.id)
        .limit(5000)
    )
    for key, d in events:
        stats["total"] += 1
        if d.get("techniques"):
            stats["tagged"] += 1
        status = d.get("network", {}).get("status", "Not checked")
        stats[status] += 1
        for tid in set(d.get("techniques", [])):
            counts[tid] += 1
            latest.setdefault(tid, d.get("case") or key)
    techniques = [
        dict(t, count=counts[t["id"]], target=latest[t["id"]])
        for t in mapping(s, dict(counts.most_common(30)))
    ]
    notices = [
        x.public()
        for x in s.scalars(
            select(Item)
            .where(Item.kind == "notification")
            .order_by(Item.at.desc(), Item.id)
            .limit(50)
        )
    ]
    return dict(
        stats=stats,
        techniques=techniques,
        notices=notices,
        feed=dict(
            active=usable(feed),
            updated=data.get("success"),
            failed=data.get("ok") is False,
            ranges=len(data.get("entries", {})),
        ),
    )
