"""Read a sanitized, locally exported JSONL file. Never connect to another lab."""

import argparse, json, os
import httpx
from incidents import Event


def normalize(source, row):
    if source == "Wazuh" and "rule" in row:
        level = int(row["rule"]["level"])
        return Event(
            source=source,
            at=row["timestamp"],
            asset=row["agent"]["name"],
            title=row["rule"]["description"][:140],
            severity="Critical"
            if level >= 13
            else "High"
            if level >= 10
            else "Medium"
            if level >= 6
            else "Low",
            indicator=row.get("data", {}).get("srcip", ""),
        )
    return Event.model_validate({**row, "source": source})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("source", choices=["Wazuh", "ShadowShield", "AWS AuditGuard"])
    parser.add_argument("export")
    args = parser.parse_args()
    with (
        open(args.export, encoding="utf8") as f,
        httpx.Client(trust_env=False, timeout=15) as client,
    ):
        for i, line in enumerate(f, 1):
            try:
                event = normalize(args.source, json.loads(line))
                result = client.post(
                    "http://127.0.0.1:8000/events",
                    headers={"Authorization": "Bearer " + os.environ["ANALYST_KEY"]},
                    json=event.model_dump(mode="json"),
                )
                result.raise_for_status()
            except Exception:
                raise SystemExit(
                    f"Stopped on line {i}. Check schema, key and API availability."
                ) from None
            print(i, result.json()["id"])
