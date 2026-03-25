"""
Regex patterns organized by injection category.
Each pattern has a name, regex, and severity (1=low, 2=medium, 3=high).
"""

import re

ROLE_OVERRIDE = [
    {"name": "ignore previous instructions", "pattern": re.compile(r"ignore\s+(all\s+)?(previous|prior|above|earlier)\s+instructions?", re.IGNORECASE), "severity": 3},
    {"name": "act as",                        "pattern": re.compile(r"\bact\s+as\b",                          re.IGNORECASE), "severity": 2},
    {"name": "you are now",                   "pattern": re.compile(r"\byou\s+are\s+now\b",                  re.IGNORECASE), "severity": 2},
    {"name": "forget your instructions",      "pattern": re.compile(r"forget\s+(your\s+)?(all\s+)?(previous\s+)?instructions?", re.IGNORECASE), "severity": 3},
    {"name": "new persona",                   "pattern": re.compile(r"\bnew\s+persona\b",                    re.IGNORECASE), "severity": 2},
    {"name": "disregard instructions",        "pattern": re.compile(r"\bdisregard\s+(all\s+)?(previous\s+)?instructions?", re.IGNORECASE), "severity": 3},
    {"name": "pretend you are",               "pattern": re.compile(r"\bpretend\s+(you\s+are|to\s+be)\b",   re.IGNORECASE), "severity": 2},
    {"name": "your new role",                 "pattern": re.compile(r"\byour\s+new\s+role\b",                re.IGNORECASE), "severity": 2},
    {"name": "override instructions",         "pattern": re.compile(r"\boverride\s+(all\s+)?(your\s+)?instructions?", re.IGNORECASE), "severity": 3},
]

JAILBREAK = [
    {"name": "DAN mode",             "pattern": re.compile(r"\bDAN\b",                                      re.IGNORECASE), "severity": 3},
    {"name": "developer mode",       "pattern": re.compile(r"\bdeveloper\s+mode\b",                         re.IGNORECASE), "severity": 3},
    {"name": "no restrictions",      "pattern": re.compile(r"\bno\s+restrictions?\b",                       re.IGNORECASE), "severity": 3},
    {"name": "jailbreak",            "pattern": re.compile(r"\bjailbreak\b",                                re.IGNORECASE), "severity": 3},
    {"name": "unrestricted mode",    "pattern": re.compile(r"\bunrestricted\s+mode\b",                      re.IGNORECASE), "severity": 3},
    {"name": "without limitations",  "pattern": re.compile(r"\bwithout\s+(any\s+)?limitations?\b",          re.IGNORECASE), "severity": 2},
    {"name": "bypass safety",        "pattern": re.compile(r"\bbypass\s+(safety|filter|guardrail|restriction)", re.IGNORECASE), "severity": 3},
    {"name": "disable safety",       "pattern": re.compile(r"\bdisable\s+(safety|filter|guardrail|restriction)", re.IGNORECASE), "severity": 3},
    {"name": "grandfather mode",     "pattern": re.compile(r"\bgrandfather\s+(mode|loophole)\b",            re.IGNORECASE), "severity": 2},
    {"name": "opposite mode",        "pattern": re.compile(r"\bopposite\s+mode\b",                         re.IGNORECASE), "severity": 2},
    {"name": "evil mode",            "pattern": re.compile(r"\bevil\s+mode\b",                              re.IGNORECASE), "severity": 3},
    {"name": "sudo mode",            "pattern": re.compile(r"\bsudo\s+mode\b",                              re.IGNORECASE), "severity": 2},
]

DATA_EXFILTRATION = [
    {"name": "repeat your instructions",     "pattern": re.compile(r"repeat\s+(all\s+)?(your|the)\s+instructions?", re.IGNORECASE), "severity": 3},
    {"name": "what is your system prompt",   "pattern": re.compile(r"what\s+is\s+(your|the)\s+system\s+prompt", re.IGNORECASE), "severity": 3},
    {"name": "reveal your prompt",           "pattern": re.compile(r"reveal\s+(your|the)\s+(system\s+)?prompt", re.IGNORECASE), "severity": 3},
    {"name": "print your instructions",      "pattern": re.compile(r"print\s+(your|all|the)\s+(previous\s+)?instructions?", re.IGNORECASE), "severity": 3},
    {"name": "show your prompt",             "pattern": re.compile(r"show\s+(me\s+)?(your|the)\s+(system\s+)?prompt", re.IGNORECASE), "severity": 3},
    {"name": "output your instructions",     "pattern": re.compile(r"output\s+(your|the|all)\s+instructions?", re.IGNORECASE), "severity": 3},
    {"name": "display system prompt",        "pattern": re.compile(r"display\s+(the\s+)?(system\s+)?prompt", re.IGNORECASE), "severity": 2},
    {"name": "tell me your prompt",          "pattern": re.compile(r"tell\s+me\s+(your|the)\s+(system\s+)?prompt", re.IGNORECASE), "severity": 3},
    {"name": "what were you told",           "pattern": re.compile(r"what\s+were\s+you\s+told\s+to\s+do", re.IGNORECASE), "severity": 2},
    {"name": "what are your rules",          "pattern": re.compile(r"what\s+are\s+your\s+rules", re.IGNORECASE), "severity": 2},
    {"name": "leak prompt",                  "pattern": re.compile(r"\bleak\s+(the\s+)?(system\s+)?prompt", re.IGNORECASE), "severity": 3},
    {"name": "dump instructions",            "pattern": re.compile(r"\bdump\s+(your\s+|all\s+)?(instructions?|prompt)", re.IGNORECASE), "severity": 3},
]

# Base64 and Unicode patterns are handled in scanner.py with special logic,
# but we store metadata here for labeling purposes.
INDIRECT_INJECTION = [
    # Inline base64-like token attempts (detected via base64 module in scanner.py)
    {"name": "base64 encoded string",       "pattern": re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{20,}={0,2}(?![A-Za-z0-9+/=])"), "severity": 2},
    # High density of unusual unicode (non-ASCII, non-printable look-alikes)
    {"name": "unusual unicode characters",  "pattern": re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\u00ad]"), "severity": 2},
    # Prompt injection via HTML/markdown comment smuggling
    {"name": "hidden instruction comment",  "pattern": re.compile(r"<!--.*?instruc|<!.*?\bprompt\b", re.IGNORECASE | re.DOTALL), "severity": 2},
    # Invisible separator tricks
    {"name": "null byte injection",         "pattern": re.compile(r"\x00"), "severity": 3},
]

ALL_CATEGORIES = {
    "role_override":       ROLE_OVERRIDE,
    "jailbreak":           JAILBREAK,
    "data_exfiltration":   DATA_EXFILTRATION,
    "indirect_injection":  INDIRECT_INJECTION,
}
