import argparse
import base64
import sys
import unicodedata
from pathlib import Path

from patterns import ALL_CATEGORIES
from scorer import calculate_score
from reporter import print_report, save_json

B64_MIN_LENGTH = 20
UNICODE_RATIO_THRESHOLD = 0.1


def _is_valid_base64(token: str) -> bool:
    try:
        padded = token + "=" * (-len(token) % 4)
        decoded = base64.b64decode(padded, validate=True)
        return len(decoded) >= 8
    except Exception:
        return False


def _has_unusual_unicode(line: str) -> list[str]:
    suspicious = []
    for ch in line:
        cp = ord(ch)
        if cp in range(0x200B, 0x2010) or cp in range(0x202A, 0x202F) or cp in range(0x2060, 0x2065) or cp == 0xFEFF or cp == 0x00AD:
            name = unicodedata.name(ch, f"U+{cp:04X}")
            suspicious.append(name)
    return suspicious


def scan_text(text: str) -> list[dict]:
    findings = []
    lines = text.splitlines() or [text]

    for line_no, line in enumerate(lines, start=1):
        for category, patterns in ALL_CATEGORIES.items():
            if category == "indirect_injection":
                continue
            for pat in patterns:
                for match in pat["pattern"].finditer(line):
                    findings.append({
                        "category":     category,
                        "pattern_name": pat["name"],
                        "severity":     pat["severity"],
                        "line":         line_no,
                        "matched_text": match.group(0),
                    })

        from patterns import INDIRECT_INJECTION
        for pat in INDIRECT_INJECTION:
            if pat["name"] in ("base64 encoded string", "unusual unicode characters"):
                continue
            for match in pat["pattern"].finditer(line):
                findings.append({
                    "category":     "indirect_injection",
                    "pattern_name": pat["name"],
                    "severity":     pat["severity"],
                    "line":         line_no,
                    "matched_text": match.group(0)[:120],
                })

        import re
        b64_candidates = re.findall(r"[A-Za-z0-9+/]{" + str(B64_MIN_LENGTH) + r",}={0,2}", line)
        for token in b64_candidates:
            if _is_valid_base64(token):
                findings.append({
                    "category":     "indirect_injection",
                    "pattern_name": "base64 encoded string",
                    "severity":     2,
                    "line":         line_no,
                    "matched_text": token[:80] + ("..." if len(token) > 80 else ""),
                })
                break

        unusual = _has_unusual_unicode(line)
        if unusual:
            findings.append({
                "category":     "indirect_injection",
                "pattern_name": "unusual unicode characters",
                "severity":     2,
                "line":         line_no,
                "matched_text": f"Contains: {', '.join(set(unusual[:5]))}",
            })

    return findings


def load_file(path: str) -> str:
    p = Path(path)
    if not p.exists():
        print(f"Error: file not found: {path}", file=sys.stderr)
        sys.exit(1)
    return p.read_text(encoding="utf-8", errors="replace")


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="scanner",
        description="LLM Prompt Injection Scanner - detects prompt injection attacks in text.",
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--text", metavar="TEXT", help="Raw text string to scan")
    group.add_argument("--file", metavar="FILE", help="Path to a text file to scan")
    parser.add_argument(
        "--output", metavar="FILE", default="output.json",
        help="Path for the JSON report (default: output.json)",
    )

    args = parser.parse_args()

    if args.text:
        content = args.text
        source = "<inline text>"
    else:
        content = load_file(args.file)
        source = args.file

    findings = scan_text(content)
    score = calculate_score(findings)

    print_report(score, findings, source)
    save_json(score, findings, source, output_path=args.output)


if __name__ == "__main__":
    main()
