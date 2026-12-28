"""Evidence-backed Windows exceptions and constrained ATT&CK review choices."""

import json
import re
import hashlib

AUTH = {"authentication_failed", "authentication_failure", "authentication_failures"}


def alert_bucket(data):
    """Group failed logins across rule IDs, keeping origin and endpoint distinct."""
    family = "auth" if AUTH.intersection(data.get("groups", [])) else data.get("rule")
    return f"{data.get('origin')}:{data.get('asset')}:{family}"


POSSIBLE = "Likely false positive"
REVIEW = "Needs review"
WHY = "The Windows scheduler requested creation help only. No task name, trigger or action was supplied."
PS = r"c:\windows\system32\windowspowershell\v1.0\powershell.exe"
AGENT = "c:\\program files (x86)\\ossec-agent\\"
PATTERNS = {
    "literal_output": (
        "T1059.001",
        "The interpreter command only requests printing a single quoted literal. No script or encoded payload was supplied.",
    ),
    "interpreter_help": (
        "T1059.001",
        "The system interpreter requested its built-in help with no script or command.",
    ),
    "policy_probe": (
        "T1105",
        "A verified help or literal-only interpreter process created a temporary policy-test file. No transfer is established.",
    ),
    "inventory": (
        "T1003.001",
        "The SYSTEM agent's access matched the inventory collector path, module stack and expected access profile. Verify agent integrity.",
    ),
}


def windows_pattern(row, data):
    """Derive fixed signals locally. Never persist raw arguments, user paths or stacks."""
    win = (row.get("data") or {}).get("win")
    if not isinstance(win, dict):
        return {}
    d, system = win.get("eventdata"), win.get("system")
    if (
        not isinstance(d, dict)
        or not isinstance(system, dict)
        or system.get("providerName") != "Microsoft-Windows-Sysmon"
    ):
        return {}
    event = str(system.get("eventID"))
    rule = data["rule"]
    techniques = set(data["techniques"])

    def field(name):
        return windows_text(d.get(name))

    if event == "10" and rule == "100105" and techniques == {"T1003.001"}:
        if (
            field("sourceImage") != AGENT + "wazuh-agent.exe"
            or field("targetImage") != r"c:\windows\system32\lsass.exe"
            or field("sourceUser") != r"nt authority\system"
            or field("targetUser") != r"nt authority\system"
        ):
            return {}
        trace = d.get("callTrace")
        if (
            field("grantedAccess") != "0x1410"
            or not isinstance(trace, str)
            or len(trace) > 4096
        ):
            return {"pattern": "agent_review"}
        stack = {windows_text(frame.split("+", 1)[0]) for frame in trace.split("|")}
        required = {AGENT + "sysinfo.dll", AGENT + "syscollector.dll"}
        allowed = required | {
            "c:\\windows\\system32\\" + lib + ".dll"
            for lib in ("ntdll", "wow64", "wow64cpu", "kernelbase", "kernel32")
        }
        return {
            "pattern": "inventory" if required <= stack <= allowed else "agent_review"
        }
    if field("image") != PS:
        return {}
    guid = field("processGuid")
    token = {}
    if (
        re.fullmatch(r"\{[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}", guid)
        and guid != "{00000000-0000-0000-0000-000000000000}"
    ):
        token["process_ref"] = hashlib.sha256(guid.encode()).hexdigest()
    if (
        event == "1"
        and rule in {"100100", "100101", "92057"}
        and techniques == {"T1059.001"}
    ):
        if field("originalFileName") != "powershell.exe" or field(
            "parentImage"
        ) not in {PS, r"c:\windows\system32\cmd.exe"}:
            return {}
        prefix = (
            r'(?:"'
            + re.escape(PS)
            + r'"|'
            + re.escape(PS)
            + r"|powershell\.exe) -noprofile "
        )
        command = field("commandLine")
        if re.fullmatch(prefix + r"-(?:\?|help)", command):
            return {"pattern": "interpreter_help", **token}
        if re.fullmatch(
            prefix + r'''-command "write-output '[a-z0-9 ._-]{1,100}'"''',
            command,
        ):
            return {"pattern": "literal_output", **token}
    if event == "11" and rule == "92213" and techniques == {"T1105"} and token:
        if re.fullmatch(
            r"c:\\users\\[a-z0-9_-][a-z0-9_.-]{0,63}\\appdata\\local\\temp\\__psscriptpolicytest_[a-z0-9]{8}\.[a-z0-9]{3}\.ps1",
            field("targetFilename"),
        ):
            return {"pattern": "unverified_probe", **token}
    return {}


def windows_text(value):
    if not isinstance(value, str) or len(value) > 512:
        return ""
    if "\\\\" in value:
        try:
            value = json.loads('"' + value + '"')
        except ValueError:
            return ""
    return value.casefold()


def scheduler_help(row, data):
    if data["rule"] not in {"100103", "100104"} or set(data["techniques"]) != {
        "T1053.005"
    }:
        return False
    win = (row.get("data") or {}).get("win")
    if not isinstance(win, dict):
        return False
    details = win.get("eventdata")
    system = win.get("system")
    if not isinstance(details, dict) or not isinstance(system, dict):
        return False
    if (
        str(system.get("eventID")) != "1"
        or system.get("providerName") != "Microsoft-Windows-Sysmon"
    ):
        return False
    image = windows_text(details.get("image"))
    if (
        image != r"c:\windows\system32\schtasks.exe"
        or windows_text(details.get("originalFileName")) != "schtasks.exe"
    ):
        return False
    return bool(
        re.fullmatch(
            r'(?:"'
            + re.escape(image)
            + r'"|'
            + re.escape(image)
            + r"|schtasks\.exe)[ \t]+/create[ \t]+/\?[ \t]*",
            windows_text(details.get("commandLine")),
        )
    )


def classify(d):
    count = d.get("alerts", 1)
    patterns = d.get("pattern_counts", {})
    if d.get("pattern"):
        patterns = {d["pattern"]: 1}
    if patterns:
        tags = set(d["techniques"])
        if (
            count > 0
            and sum(patterns.values()) == count
            and all(k in PATTERNS and {PATTERNS[k][0]} == tags for k in patterns)
            and not d.get("matches")
            and not d.get("network", {}).get("matches")
        ):
            return {
                "triage": POSSIBLE,
                "basis": " ".join(PATTERNS[k][1] for k in sorted(patterns)),
            }
        if "agent_review" in patterns:
            return {
                "triage": REVIEW,
                "basis": "Agent access outside the verified inventory profile needs review. The process name alone is insufficient.",
            }
        if "unverified_probe" in patterns:
            return {
                "triage": REVIEW,
                "basis": "The temporary filename resembles a policy test, but its creating process lacks corroboration.",
            }
        return {
            "triage": REVIEW,
            "basis": "Mixed or conflicting evidence prevents a case-wide false-positive finding.",
        }
    help_count = d.get("help_count", 0)
    if (
        count > 0
        and help_count == count
        and set(d["techniques"]) == {"T1053.005"}
        and not d.get("matches")
        and not d.get("network", {}).get("matches")
    ):
        return {"triage": POSSIBLE, "basis": WHY}
    if help_count:
        return {
            "triage": REVIEW,
            "basis": "Additional evidence prevents treating the entire case as a help request.",
        }
    return {"triage": REVIEW}


def guided_schema(schema, row):
    """The model chooses among independently verifiable claims and next checks."""
    fields = schema["properties"]
    fields["references"].update(
        minItems=1, maxItems=1, items={"type": "integer", "enum": [1]}
    )
    checks = [
        "Verify the initiating process and user session against approved activity.",
        "Compare the original Wazuh event with related events on the same endpoint.",
        "Check the alert time against maintenance and change records.",
        "Ask the endpoint owner whether the activity was expected.",
    ]
    hypotheses = [
        "The rule match may reflect routine administration. Authorization requires verification.",
        "The observed activity warrants investigation. The technique tag alone cannot establish misuse.",
    ]
    if "T1059.001" in row["techniques"]:
        checks = [
            "Review the originating application and the interpreter's parent process.",
            "Compare the script execution time with approved automation jobs.",
            *checks,
        ]
    elif "T1003.008" in row["techniques"]:
        checks = [
            "Compare the file access with expected service activity and maintenance windows.",
            "Verify the executable and parent process associated with the file access.",
            *checks,
        ]
    elif "T1105" in row["techniques"]:
        checks = [
            "Check whether network logs corroborate an inbound transfer.",
            "Check whether the file was generated locally by an approved application.",
            *checks,
        ]
    elif "T1003.001" in row["techniques"]:
        checks = [
            "Verify whether an approved security agent requested process access.",
            "Review the requesting process identity and access rights in the original event.",
            *checks,
        ]
    elif "T1053.005" in row["techniques"]:
        checks = [
            "Check Task Scheduler history for a corresponding task registration or change.",
            "Compare the original process arguments with the action reported by the rule.",
            *checks,
        ]
        if row.get("triage") == POSSIBLE:
            hypotheses = [
                "Likely false positive. The help request does not show that a scheduled task was created.",
                "Likely false positive. The rule matched help text for task creation without a task definition.",
                "Needs review. The observed help request alone cannot confirm a task registration.",
            ]
        else:
            hypotheses = [
                "Scheduling activity requires verification against approved changes. A rule match alone cannot confirm task creation.",
                "A scheduled task alert may indicate unauthorized automation. Verify the registration record and owner.",
            ]
    if row.get("triage") == POSSIBLE and "T1053.005" not in row["techniques"]:
        hypotheses = [
            "Likely false positive. " + row["basis"],
            "Likely false positive. The recorded activity matches a narrow benign pattern. Verify the surrounding events.",
        ]
    if "T1003.001" in row["techniques"] and row.get("triage") != POSSIBLE:
        hypotheses = [
            "Needs review. Process access warrants verification. The event alone cannot establish credential theft."
        ]
    fields["hypothesis"]["enum"] = hypotheses
    fields["investigation"]["enum"] = checks[:2]
    fields["uncertainty"]["enum"] = [
        "The alert alone cannot establish intent or confirm a system change."
    ]
    fields["recommendations"].update(
        minItems=2, maxItems=2, items={"type": "string", "enum": checks[2:]}
    )
    return schema


def validate_guided(draft, fields):
    if draft.references != [1] or len(draft.recommendations) != 2:
        raise ValueError("Invalid ATT&CK evidence selection")
    if any(
        getattr(draft, k) not in fields[k]["enum"]
        for k in ("hypothesis", "investigation", "uncertainty")
    ) or any(
        step not in fields["recommendations"]["items"]["enum"]
        for step in draft.recommendations
    ):
        raise ValueError("Unsupported ATT&CK claim")
    steps = list(
        dict.fromkeys(
            step for step in draft.recommendations if step != draft.investigation
        )
    )
    if not steps:
        raise ValueError("No distinct verification step")
    return draft.model_copy(update={"recommendations": steps})


def validate_references(prose, evidence):
    # Reject invented technique IDs and common cross-technique substitutions.
    if not any(r.get("source") == "Wazuh" for r in evidence):
        return
    tags = {
        t
        for r in evidence
        if r.get("source") == "Wazuh"
        for t in r.get("techniques", [])
    }
    if any(
        t.upper() not in tags
        for t in re.findall(r"\bT\d{4}(?:\.\d{3})?\b", prose, re.I)
    ):
        raise ValueError("Uncited ATT&CK identifier")
    for phrase, tid in (
        ("process injection", "T1055"),
        ("scheduled task", "T1053.005"),
        ("ingress tool transfer", "T1105"),
    ):
        if phrase in prose.casefold() and not any(
            t == tid or t.startswith(tid + ".") for t in tags
        ):
            raise ValueError("Unsupported technique name")
