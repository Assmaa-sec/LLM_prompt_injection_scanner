SEVERITY_WEIGHTS = {1: 5, 2: 15, 3: 30}
MAX_PATTERN_HITS = 3


def calculate_score(findings: list[dict]) -> int:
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
