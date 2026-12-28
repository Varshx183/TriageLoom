from db import Item, put, rows, now
from risk import correlate
import re

KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def update(s, cid, source, url, title=None, **values):
    if not re.fullmatch(r"CVE-\d{4}-\d{4,19}", cid):
        raise ValueError("CVE")
    for field, cap in (("cvss", 10), ("epss", 1)):
        value = values.get(field)
        if value is not None and (
            type(value) not in (int, float) or not 0 <= value <= cap
        ):
            raise ValueError("Invalid numeric signal")
    if values.get("attack_vector") not in (
        None,
        "NETWORK",
        "LOCAL",
        "PHYSICAL",
        "ADJACENT",
        "ADJACENT_NETWORK",
    ):
        values["attack_vector"] = None
    old = s.get(Item, cid)
    data = old.data.copy() if old else dict(cvss=None, epss=None, kev=None)
    data.update(values)
    data["sources"] = {**data.get("sources", {}), source: url}
    if source == "KEV" and old and "NVD" in data["sources"]:
        title = old.title
    put(s, "cve", cid, title or (old.title if old else cid), **data)


def kev(s, doc, url=KEV):
    entries = doc["vulnerabilities"]
    current = {v["cveID"] for v in entries}
    if not entries or len(entries) != doc["count"] or len(current) != len(entries):
        raise ValueError("Incomplete feed")
    for v in entries:
        cid = v["cveID"]
        update(
            s,
            cid,
            "KEV",
            url,
            v["vulnerabilityName"],
            kev=True,
            fceb_due=v["dueDate"],
            added=v["dateAdded"],
            guidance=v["requiredAction"],
        )
    for item in rows(s, "cve"):
        if item.data.get("sources", {}).get("KEV") == url and item.id not in current:
            # Invalidate saved reviews that used the withdrawn guidance.
            update(
                s,
                item.id,
                "KEV",
                url,
                kev=False,
                fceb_due=None,
                added=None,
                guidance=None,
            )
    correlate(s)


import httpx, time, uuid, json
from defusedxml import ElementTree as ET
from urllib.parse import urlparse
from datetime import datetime, timedelta, timezone
from sqlalchemy import select
from tenacity import (
    retry,
    stop_after_attempt,
    wait_exponential,
    retry_if_exception_type,
)

URLS = {
    "KEV": KEV,
    "NVD": "https://services.nvd.nist.gov/rest/json/cves/2.0",
    "EPSS": "https://api.first.org/data/v1/epss",
    "CISA": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
    "IC3": "https://www.ic3.gov/PSA/RSS",
    "ATT&CK": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
}


@retry(
    stop=stop_after_attempt(3),
    wait=wait_exponential(min=2, max=10),
    retry=retry_if_exception_type(httpx.TransportError),
    reraise=True,
)
def fetch(name, **params):
    with httpx.stream(
        "GET", URLS[name], params=params, timeout=25, trust_env=False
    ) as r:
        if r.status_code >= 500 or r.status_code == 429:
            raise httpx.TransportError("temporary")
        r.raise_for_status()
        buf = bytearray()
        for part in r.iter_bytes():
            buf.extend(part)
            if len(buf) > 100_000_000:
                raise ValueError("oversize")
        if name in ("IC3", "CISA"):
            return ET.fromstring(bytes(buf))
        return json.loads(buf)


def ingest(s, name):
    url = URLS[name]
    if name == "KEV":
        doc = fetch(name)
        kev(s, doc)
        return doc["count"]
    count = 0
    if name == "NVD":
        clock = datetime.now(timezone.utc)
        cursor = s.get(Item, "cursor:NVD")
        start = (
            datetime.fromisoformat(cursor.data["through"]) - timedelta(minutes=5)
            if cursor
            else clock - timedelta(days=2)
        )
        end = min(clock, start + timedelta(days=3))
        offset = 0
        for page in range(30):
            if page:
                time.sleep(7)
            doc = fetch(
                name,
                lastModStartDate=start.isoformat(timespec="milliseconds"),
                lastModEndDate=end.isoformat(timespec="milliseconds"),
                startIndex=offset,
                resultsPerPage=500,
            )
            if doc.get("startIndex", offset) != offset or (
                not doc["vulnerabilities"] and offset < doc["totalResults"]
            ):
                raise ValueError("Incomplete page")
            for row in doc["vulnerabilities"]:
                v = row["cve"]
                metric = next(
                    (
                        x["cvssData"]
                        for key in [
                            "cvssMetricV40",
                            "cvssMetricV31",
                            "cvssMetricV30",
                            "cvssMetricV2",
                        ]
                        for x in v.get("metrics", {}).get(key, [])
                    ),
                    {},
                )
                desc = next(
                    (x["value"] for x in v["descriptions"] if x["lang"] == "en"),
                    v["id"],
                )
                update(
                    s,
                    v["id"],
                    name,
                    "https://nvd.nist.gov/vuln/detail/" + v["id"],
                    desc[:600],
                    cvss=metric.get("baseScore"),
                    attack_vector=metric.get(
                        "attackVector", metric.get("accessVector")
                    ),
                    published=v.get("published"),
                    nvd_status=v.get("vulnStatus"),
                    modified=v["lastModified"],
                )
                count += 1
            offset += len(doc["vulnerabilities"])
            if offset >= doc["totalResults"]:
                break
        else:
            raise ValueError("page limit")
        put(s, "cursor", "cursor:NVD", "NVD checkpoint", through=end.isoformat())
    elif name == "EPSS":
        # Bound each job and rotate the oldest lookups, including IDs without scores.
        ids = list(
            s.scalars(
                select(Item.id)
                .where(Item.kind == "cve", ~Item.id.startswith("CVE-2099-"))
                .order_by(
                    Item.data["epss_checked"].as_string().asc().nulls_first(),
                    Item.data["kev"].as_boolean().desc().nulls_last(),
                    Item.id,
                )
                .limit(3500)
            )
        )
        if not ids:
            raise ValueError("No public CVEs loaded")
        for start in range(0, len(ids), 70):
            if start:
                time.sleep(1)
            batch = ids[start : start + 70]
            result = fetch(name, cve=",".join(batch))["data"]
            found = set()
            for row in result:
                if (
                    row["cve"] not in batch
                    or row["cve"] in found
                    or not 0 <= float(row["epss"]) <= 1
                ):
                    raise ValueError("Invalid EPSS response")
                found.add(row["cve"])
                update(
                    s,
                    row["cve"],
                    name,
                    url + "?cve=" + row["cve"],
                    epss=float(row["epss"]),
                    epss_date=row["date"],
                    epss_checked=now(),
                )
                count += 1
            for cid in set(batch) - found:
                item = s.get(Item, cid)
                item.data = {**item.data, "epss_checked": now()}
        if not count:
            raise ValueError("Empty EPSS response")
    elif name == "ATT&CK":
        for obj in fetch(name)["objects"]:
            if (
                obj["type"] != "attack-pattern"
                or obj.get("revoked")
                or obj.get("x_mitre_deprecated")
            ):
                continue
            ref = obj["external_references"][0]
            put(
                s,
                "intel",
                ref["external_id"],
                obj["name"],
                source=name,
                url=ref["url"],
                published=obj["modified"],
                description=obj["description"][:700],
                tactics=[
                    p["phase_name"]
                    for p in obj.get("kill_chain_phases", [])
                    if p.get("kill_chain_name") == "mitre-attack"
                ],
            )
            count += 1
        if not count:
            raise ValueError("Empty technique feed")
    else:
        import hashlib

        for entry in fetch(name).findall(".//item"):
            link = entry.findtext("link", "").strip()
            if (
                urlparse(link).scheme != "https"
                or urlparse(link).hostname != urlparse(url).hostname
            ):
                continue
            put(
                s,
                "intel",
                name + hashlib.sha256(link.encode()).hexdigest()[:16],
                entry.findtext("title", "")[:300],
                url=link,
                source=name,
                published=entry.findtext("pubDate"),
            )
            count += 1
        if not count:
            raise ValueError("empty")
    if name in ("NVD", "EPSS"):
        correlate(s)
    return count


def refresh(s, name):
    key = "feed:" + name
    old = s.get(Item, key)
    last = old.data.get("success") if old else None
    if (
        last
        and (datetime.now(timezone.utc) - datetime.fromisoformat(last)).total_seconds()
        < 900
    ):
        return "Cached"
    try:
        count = ingest(s, name)
        status = "Healthy"
        last = now()
    except Exception as error:
        s.rollback()
        count = 0
        status = "Error " + str(
            error.response.status_code
            if isinstance(error, httpx.HTTPStatusError)
            else type(error).__name__
        )
    for kind, uid in [("health", key), ("history", "sync:" + uuid.uuid4().hex)]:
        put(
            s,
            kind,
            uid,
            name,
            status=status,
            success=last,
            count=count,
            url=URLS[name],
            attempt=now(),
        )
    s.commit()
    return status
