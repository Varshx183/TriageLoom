from db import Item, rows, put


def score(cve, asset):
    weights = {
        "KEV": 45 if cve.get("kev") else 0,
        "CVSS": round((cve.get("cvss") or 0) * 2),
        "EPSS": round((cve.get("epss") or 0) * 10),
        "Internet": 15 if asset.get("external") else 0,
        "Importance": 2 * (asset.get("importance") or 0),
    }
    missing = [
        k
        for record, keys in [
            (cve, ["kev", "cvss", "epss"]),
            (asset, ["external", "importance"]),
        ]
        for k in keys
        if record.get(k) is None
    ]
    return dict(score=sum(weights.values()), weights=weights, unknown=missing)


def correlate(s):
    for asset in rows(s, "asset"):
        for cid in set(asset.data["findings"]):
            cve = s.get(Item, cid)
            key = f"fix:{asset.id}:{cid}"
            old = s.get(Item, key)
            put(
                s,
                "task",
                key,
                "Review vendor guidance and patch " + asset.title,
                asset=asset.id,
                cve=cid,
                status=old.data["status"] if old else "Proposed",
                **score(cve.data if cve else {}, asset.data),
            )
