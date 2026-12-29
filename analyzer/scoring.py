"""
Transparent Security Scoring Engine (0-100 & Letter Grade A-F)
Starts at 100 and subtracts weighted penalties by severity, capped per category.
"""
from typing import Dict, Any, List
from .checks.models import Finding, SEVERITY_ORDER

SEVERITY_PENALTIES = {
    "Critical": 20,
    "High": 10,
    "Medium": 5,
    "Low": 2,
    "Info": 0,
}

CATEGORY_CAPS = {
    "Security Headers": 20,
    "Cookie Flags": 10,
    "HTTPS & Transport": 20,
    "TLS/SSL": 20,
    "DNS/Email Security": 10,
    "Technology Fingerprinting": 6,
    "CVE Lookup": 20,
    "Subdomain Exposure": 6,
    "HTML Content Review": 10,
    "Standard Files": 6,
}

def score_to_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"

def calculate_score(findings: List[Finding]) -> Dict[str, Any]:
    category_raw: Dict[str, int] = {cat: 0 for cat in CATEGORY_CAPS}
    category_counts: Dict[str, int] = {cat: 0 for cat in CATEGORY_CAPS}
    severity_counts: Dict[str, int] = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}

    for f in findings:
        sev = f.severity if f.severity in SEVERITY_PENALTIES else "Info"
        severity_counts[sev] += 1
        penalty = SEVERITY_PENALTIES[sev]
        cat = f.check_name if f.check_name in CATEGORY_CAPS else "Security Headers"
        category_raw[cat] += penalty
        if penalty > 0:
            category_counts[cat] += 1

    category_breakdown = []
    total_deduction = 0
    for cat, cap in CATEGORY_CAPS.items():
        raw_ded = category_raw.get(cat, 0)
        capped_ded = min(raw_ded, cap)
        total_deduction += capped_ded
        category_breakdown.append({
            "category": cat,
            "raw_penalty": raw_ded,
            "capped_penalty": capped_ded,
            "max_cap": cap,
            "category_score": max(0, cap - capped_ded),
            "issue_count": category_counts.get(cat, 0),
        })

    final_score = max(0, 100 - total_deduction)
    grade = score_to_grade(final_score)

    sorted_findings = sorted(findings, key=lambda x: (SEVERITY_ORDER.get(x.severity, 99), x.check_name))

    return {
        "base_score": 100,
        "total_deduction": total_deduction,
        "final_score": final_score,
        "grade": grade,
        "severity_penalties": SEVERITY_PENALTIES,
        "severity_counts": severity_counts,
        "category_breakdown": category_breakdown,
        "formula_explanation": (
            "Score starts at 100. Each finding deducts points by severity "
            "(Critical: -20, High: -10, Medium: -5, Low: -2, Info: 0). "
            "Deductions in each of the 10 check categories are capped at their category maximum "
            "so a single noisy category cannot disproportionately skew the overall posture. "
            "Grades follow standard academic thresholds: A (90-100), B (80-89), C (70-79), D (60-69), F (<60)."
        ),
        "sorted_findings": [f.to_dict() for f in sorted_findings],
    }
