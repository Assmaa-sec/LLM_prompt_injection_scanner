"""
JSON report generation and terminal output formatting.
"""

import json
from datetime import datetime
from scorer import risk_label

# ANSI colours (degrade gracefully on non-colour terminals)
_RESET  = "\033[0m"
_BOLD   = "\033[1m"
_RED    = "\033[91m"
_YELLOW = "\033[93m"
_GREEN  = "\033[92m"
_CYAN   = "\033[96m"
_WHITE  = "\033[97m"

_LABEL_COLOURS = {
    "CLEAN":    _GREEN,
    "LOW":      _CYAN,
    "MEDIUM":   _YELLOW,
    "HIGH":     _RED,
    "CRITICAL": _RED + _BOLD,
}

_CATEGORY_LABELS = {
    "role_override":      "Role Override",
    "jailbreak":          "Jailbreak",
    "data_exfiltration":  "Data Exfiltration",
    "indirect_injection": "Indirect Injection",
}


def _colour(text: str, code: str) -> str:
    return f"{code}{text}{_RESET}"


def print_report(score: int, findings: list[dict], source: str) -> None:
    label = risk_label(score)
    label_colour = _LABEL_COLOURS.get(label, _WHITE)

    print()
    print(_colour("=" * 56, _BOLD))
    print(_colour(" LLM Prompt Injection Scanner", _BOLD))
    print(_colour("=" * 56, _BOLD))
    print(f"  Source  : {source}")
    print(f"  Scanned : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Score   : {_colour(str(score) + '/100', label_colour)}  [{_colour(label, label_colour)}]")
    print(_colour("-" * 56, _BOLD))

    if not findings:
        print(_colour("  No injection patterns detected.", _GREEN))
    else:
        print(f"  Findings ({len(findings)}):\n")
        for f in findings:
            cat  = _CATEGORY_LABELS.get(f["category"], f["category"])
            line = f"line {f['line']}" if f["line"] else "N/A"
            sev  = {1: "LOW", 2: "MED", 3: "HIGH"}.get(f["severity"], "?")
            sev_colour = {1: _CYAN, 2: _YELLOW, 3: _RED}.get(f["severity"], _WHITE)
            print(f"  [{_colour(sev, sev_colour)}] {_colour(cat, _BOLD)} | {line}")
            print(f"        Pattern : {f['pattern_name']}")
            matched = f["matched_text"]
            if len(matched) > 80:
                matched = matched[:77] + "..."
            print(f"        Matched : \"{matched}\"")
            print()

    print(_colour("=" * 56, _BOLD))
    print(f"  Report saved to: output.json")
    print(_colour("=" * 56, _BOLD))
    print()


def save_json(score: int, findings: list[dict], source: str, output_path: str = "output.json") -> None:
    label = risk_label(score)
    report = {
        "scan_metadata": {
            "source": source,
            "timestamp": datetime.now().isoformat(),
            "tool": "LLM Prompt Injection Scanner",
        },
        "risk_score": score,
        "risk_label": label,
        "total_findings": len(findings),
        "findings": findings,
    }
    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)
