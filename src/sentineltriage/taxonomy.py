"""Maps each source's own alert types onto the common categories in models.py."""

from __future__ import annotations

import re

from .models import Category, Severity

# --- Suricata -------------------------------------------------------------------
# Rule names (signatures) carry the most precise hint, e.g. "ET SCAN ..." or "ET MALWARE ...",
# so they are checked first, in this order. The rule's classtype ("category" in eve.json) is the
# fallback.
_SIGNATURE_HINTS: list[tuple[re.Pattern, Category]] = [
    (re.compile(r"exfil|data upload|large outbound transfer", re.I), Category.EXFILTRATION),
    (re.compile(r"\b(malware|trojan|cnc|c2|beacon|botnet)\b", re.I), Category.COMMAND_AND_CONTROL),
    (re.compile(r"psexec|lateral|smb.*(admin\$|ipc\$)|remote service creation", re.I), Category.LATERAL_MOVEMENT),
    (re.compile(r"brute.?force|password spray|login flood|credential stuffing", re.I), Category.CREDENTIAL_ACCESS),
    (re.compile(r"\b(exploit|web_server|web_specific_apps)\b|sql injection|path traversal|cross-site|rce\b", re.I),
     Category.INITIAL_ACCESS),
    (re.compile(r"executable (code|download)|payload download|\.exe download", re.I), Category.EXECUTION),
    (re.compile(r"\bscan\b|attack tool|probe for|enumeration", re.I), Category.RECON),
    # Emerging Threats' own "POLICY" and "INFO" rule sets: routine, unless a hint above matched.
    (re.compile(r"\bpolicy\b", re.I), Category.POLICY),
    (re.compile(r"\binfo\b", re.I), Category.INFO),
]

_SURICATA_CLASSTYPES = {
    "attempted information leak": Category.RECON,
    "information leak": Category.RECON,
    "detection of a network scan": Category.RECON,
    "web application attack": Category.INITIAL_ACCESS,
    "attempted administrator privilege gain": Category.INITIAL_ACCESS,
    "attempted user privilege gain": Category.INITIAL_ACCESS,
    "misc attack": Category.INITIAL_ACCESS,
    "successful administrator privilege gain": Category.PRIVILEGE_ESCALATION,
    "successful user privilege gain": Category.PRIVILEGE_ESCALATION,
    "a network trojan was detected": Category.COMMAND_AND_CONTROL,
    "malware command and control activity detected": Category.COMMAND_AND_CONTROL,
    "executable code was detected": Category.EXECUTION,
    "attempted denial of service": Category.IMPACT,
    "denial of service": Category.IMPACT,
    "attempted login with suspicious username": Category.CREDENTIAL_ACCESS,
    "suspicious login": Category.CREDENTIAL_ACCESS,
    "unsuccessful user privilege gain": Category.CREDENTIAL_ACCESS,
    "attempted-user": Category.CREDENTIAL_ACCESS,
    "potential corporate privacy violation": Category.POLICY,
    "misc activity": Category.INFO,
    "not suspicious traffic": Category.INFO,
    "generic protocol command decode": Category.INFO,
    "unknown traffic": Category.INFO,
    "potentially bad traffic": Category.INFO,
}

# Classtypes that say the attack worked.
SURICATA_SUCCESS_CLASSTYPES = {"successful administrator privilege gain", "successful user privilege gain"}


def suricata_category(signature: str, classtype: str | None) -> Category:
    for pattern, category in _SIGNATURE_HINTS:
        if pattern.search(signature or ""):
            return category
    return _SURICATA_CLASSTYPES.get((classtype or "").strip().lower(), Category.INFO)


def suricata_severity(priority: int | None) -> Severity:
    """Suricata priority 1 is the most severe."""
    return {1: Severity.HIGH, 2: Severity.MEDIUM}.get(priority, Severity.LOW)


# --- SentinelAuth ---------------------------------------------------------------
# kind -> (category, readable name). correlated_activity and ids_alert are skipped by the
# adapter: SentinelTriage does its own correlation, and IDS alerts are read from Suricata directly.
SENTINELAUTH_KINDS = {
    "credential_stuffing": (Category.CREDENTIAL_ACCESS, "Credential stuffing"),
    "password_spraying": (Category.CREDENTIAL_ACCESS, "Password spraying"),
    "distributed_attack": (Category.CREDENTIAL_ACCESS, "Distributed attack on one account"),
    "brute_force": (Category.CREDENTIAL_ACCESS, "Brute force (lockout)"),
    "username_enumeration": (Category.RECON, "Username enumeration"),
    "path_scan": (Category.RECON, "URL scan"),
    "scanner_tool": (Category.RECON, "Attack tool"),
    "injection_probe": (Category.INITIAL_ACCESS, "Injection attempt"),
}
SENTINELAUTH_SKIPPED = {"correlated_activity", "ids_alert"}

SEVERITY_NAMES = {"low": Severity.LOW, "medium": Severity.MEDIUM, "high": Severity.HIGH, "critical": Severity.CRITICAL}


def parse_severity(value) -> Severity:
    if isinstance(value, Severity):
        return value
    if isinstance(value, int) and 1 <= value <= 4:
        return Severity(value)
    if isinstance(value, str):
        if value.isdigit() and 1 <= int(value) <= 4:
            return Severity(int(value))
        if value.lower() in SEVERITY_NAMES:
            return SEVERITY_NAMES[value.lower()]
    raise ValueError(f"Unknown severity: {value!r}")
