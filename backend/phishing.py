import re, hashlib, json
from functools import lru_cache
from urllib.parse import urlsplit
from email.parser import Parser
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import precision_recall_fscore_support, confusion_matrix
from db import put
from pathlib import Path

reputation = json.loads(
    Path(__file__).with_name("reputation.json").read_text(encoding="utf8")
)
rules = {
    "Urgency": r"urgent|immediately|today|expire|final notice",
    "Account request": r"verify|password|login|sign in|unlock|confirm",
    "Payment language": r"invoice|transfer|payment|refund|prize",
    "Authentication failure": r"(spf|dkim|dmarc)=fail",
    "Link": r"https?://",
    "IP literal": r"https?://\d+\.",
    "Unencrypted link": r"http://",
    "Long hostname": r"https?://[^/ ]{32}",
}


def features(text):
    return [int(bool(re.search(pattern, text, re.I))) for pattern in rules.values()]


# Original abstract signal combinations, split by submission batch and disjoint domains.
train = [
    "urgent verify http://",
    "immediately login https://",
    "password expire http://",
    "payment today http://",
    "refund confirm https://",
    "prize urgent https://",
    "spf=fail login",
    "invoice dkim=fail http://",
    "final notice unlock",
    "transfer immediately",
    "http://192.0.2.1/ verify",
    "dmarc=fail refund",
    "verify password today",
    "urgent transfer https://",
    "spf=fail urgent http://",
    "meeting agenda",
    "invoice attached",
    "payment receipt https://",
    "lunch today",
    "password policy",
    "https://",
    "team update",
    "sign in guide https://",
    "verify attendance",
    "transfer complete",
    "urgent meeting",
    "release https://",
    "confirm meeting",
    "training today https://",
    "invoice summary",
]
test = [
    "urgent login http://",
    "payment immediately https://",
    "unlock https://",
    "spf=fail verify",
    "refund today http://",
    "prize notice",
    "dmarc=fail password",
    "invoice urgent https://",
    "calendar https://",
    "verify meeting today",
    "team lunch",
    "password seminar",
    "invoice copy https://",
    "urgent project",
    "payment approved",
    "login documentation https://",
]


def batch(data, group):
    return [
        features(t.replace("://", f"://{group}{i}.example/"))
        for i, t in enumerate(data)
    ]


@lru_cache
def model():
    return LogisticRegression(random_state=1).fit(
        batch(train, "train"), [1] * 15 + [0] * 15
    )


def benchmark():
    y = [1] * 8 + [0] * 8
    pred = model().predict(batch(test, "holdout"))
    p, r, f, _ = precision_recall_fscore_support(
        y, pred, average="binary", zero_division=0
    )
    tn, fp, fn, tp = confusion_matrix(y, pred).ravel()
    return dict(
        precision=p,
        recall=r,
        f1=f,
        false_positive_rate=float(fp / (fp + tn)),
        matrix=[int(x) for x in [tn, fp, fn, tp]],
    )


def defang(value):
    return value.replace(".", "[.]").replace("@", "[@]").replace("://", "[:]//")


def analyze(s, text):
    values = features(text)
    indicators = [label for label, v in zip(rules, values) if v]
    msg = Parser().parsestr(text)
    if (
        msg.get("Reply-To")
        and msg.get("From", "").split("@")[-1] != msg["Reply-To"].split("@")[-1]
    ):
        indicators.append("Reply domain differs")
    hosts = set()
    for match in re.findall(r"https?://[^\s<>]+", text, re.I)[:20]:
        try:
            host = urlsplit(match).hostname
            if host and re.fullmatch(r"[a-z0-9.-]{1,253}", host):
                hosts.add(defang(host))
        except ValueError:
            continue
    matches = {
        host: reputation[host.replace("[.]", ".")]
        for host in hosts
        if host.replace("[.]", ".") in reputation
    }
    probability = round(float(model().predict_proba([values])[0, 1]), 3)
    return put(
        s,
        "phish",
        "mail:" + hashlib.sha256(text.encode()).hexdigest()[:16],
        "Suspicious message"
        if probability >= 0.5
        else "Lower signal · verify manually",
        indicators=indicators,
        hosts=sorted(hosts),
        score=round(100 * probability),
        reputation=matches or "Unknown · no external submission",
        status="Needs review",
    )


if __name__ == "__main__":
    print(json.dumps(benchmark(), indent=2))
