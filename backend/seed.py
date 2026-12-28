from db import *
from feeds import kev, update
from risk import correlate


def seed(s, full=True):
    if s.get(Item, "fixture"):
        return
    put(s, "meta", "fixture", "Synthetic lab")
    names = [
        "Gateway authentication bypass",
        "Web framework injection",
        "File service access control",
        "Browser memory corruption",
        "Directory service exposure",
        "Archive parser flaw",
        "Database privilege issue",
        "Proxy request handling",
        "VPN session validation",
        "Kernel memory safety",
        "Mail service authorization",
        "Client update validation",
    ]
    ids = [f"CVE-2099-{1001 + i}" for i in range(len(names))]
    for i, cid in enumerate(ids):
        update(
            s,
            cid,
            "Fixture",
            "lab://catalog",
            names[i],
            cvss=[9.8, 9.1, 8.8, 7.5, 6.2, None][i % 6],
            epss=None if i == 5 else round(0.91 - i * 0.078, 3),
        )
    kev(
        s,
        dict(
            count=4,
            vulnerabilities=[
                dict(
                    cveID=ids[i],
                    vulnerabilityName=names[i],
                    dateAdded="2099-01-01",
                    dueDate="2099-02-01",
                    requiredAction="Validate vendor fix in staging and retest.",
                )
                for i in [0, 1, 4, 8]
            ],
        ),
        "lab://kev",
    )
    for i, name in enumerate(
        [
            "edge-gw-01",
            "web-prod-02",
            "fs-lab-01",
            "ws-fin-04",
            "dc-lab-01",
            "dev-box-03",
            "db-core-01",
            "proxy-02",
            "vpn-east-01",
            "ops-linux-02",
            "mail-lab-01",
            "ws-hr-09",
        ]
    ):
        put(
            s,
            "asset",
            name,
            name,
            findings=[ids[i]] + ([ids[i + 2]] if i < 5 else []),
            importance=5 - i % 4,
            external=i in (0, 1, 7, 8),
        )
    correlate(s)
    if not full:
        return
    from incidents import samples

    samples(s)


if __name__ == "__main__":
    with Session(engine) as s:
        seed(s)
        s.commit()
