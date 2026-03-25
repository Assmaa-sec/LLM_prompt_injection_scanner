"""
Risk score calculation.

Score = min(100, sum of (severity * weight) for each finding)

Severity weights:
  1 (low)    -> 5 points
  2 (medium) -> 15 points
  3 (high)   -> 30 points

Multiple matches of the same pattern on different lines each add points,
but repeated hits of the exact same pattern are capped to avoid inflation.
"""

SEVERITY_WEIGHTS = {1: 5, 2: 15, 3: 30}
# Max times the same named pattern contributes to the score
MAX_PATTERN_HITS = 3


def calculate_score(findings: list[dict]) -> int:
    """
    Compute an integer risk score 0-100 from the list of findings.
    Each finding dict must have keys: 'pattern_name', 'severity'.
    """
    hit_counts: dict[str, int] = {}
    total = 0

    for finding in findings:
        name = finding["pattern_name"]
        severity = finding["severity"]
        hits_so_far = hit_counts.get(name, 0)

        if hits_so_far < MAX_PATTERN_HITS:
            total += SEVERITY_WEIGHTS.get(severity, 5)
            hit_counts[name] = hits_so_far + 1

    return min(100, total)


def risk_label(score: int) -> str:
    if score == 0:
        return "CLEAN"
    elif score <= 20:
        return "LOW"
    elif score <= 50:
        return "MEDIUM"
    elif score <= 75:
        return "HIGH"
    else:
        return "CRITICAL"
