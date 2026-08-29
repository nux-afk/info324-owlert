"""Priority scoring, factor breakdown, and executive-summary templates.

Formula (weights are fixed and documented in README.md):

    cvss_n = cvss / 10
    epss_n = epss
    kev_n  = 1 if on_kev else 0
    crit_n = asset_criticality / 5
    inet_n = 1 if internet_facing else 0

    priority_score = 100 * (
        0.30 * cvss_n +
        0.25 * epss_n +
        0.25 * kev_n +
        0.15 * crit_n +
        0.05 * inet_n
    )

rounded to 1 decimal. Bands: Critical >= 75, High >= 50, Medium >= 25, Low < 25.
"""

from __future__ import annotations

from typing import Any

WEIGHT_CVSS = 0.30
WEIGHT_EPSS = 0.25
WEIGHT_KEV = 0.25
WEIGHT_CRIT = 0.15
WEIGHT_INET = 0.05

REMEDIATION = {
    "Critical": "remediate within 48 hours",
    "High": "remediate within 7 days",
    "Medium": "remediate within 30 days",
    "Low": "remediate in the next patch cycle",
}

# Window fragment used by the Gemini prompt ("remediate within {WINDOW}").
SUMMARY_WINDOW = {
    "Critical": "48 hours",
    "High": "7 days",
    "Medium": "30 days",
    "Low": "next patch cycle",
}


def severity_band(score: float) -> str:
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


def _points(weight: float, normalized: float) -> float:
    return round(weight * normalized * 100, 1)


def _epss_pct_label(epss: float) -> str:
    pct = epss * 100
    if abs(pct - round(pct)) < 1e-9:
        return f"{int(round(pct))}%"
    return f"{pct:.1f}%"


def epss_percent_number(epss: float) -> str:
    """Numeric percent for prompts (no % sign)."""
    return _epss_pct_label(epss).rstrip("%")


def compute_score(
    cvss: float,
    epss: float,
    on_kev: bool,
    asset_criticality: int,
    internet_facing: bool,
) -> tuple[float, str, list[dict[str, Any]]]:
    """Return (priority_score, severity, factors). Computed once at import."""
    cvss_n = cvss / 10.0
    epss_n = float(epss)
    kev_n = 1.0 if on_kev else 0.0
    crit_n = asset_criticality / 5.0
    inet_n = 1.0 if internet_facing else 0.0

    raw = 100.0 * (
        WEIGHT_CVSS * cvss_n
        + WEIGHT_EPSS * epss_n
        + WEIGHT_KEV * kev_n
        + WEIGHT_CRIT * crit_n
        + WEIGHT_INET * inet_n
    )
    score = round(raw, 1)
    severity = severity_band(score)

    kev_label = "Listed on CISA KEV" if on_kev else "Not listed on CISA KEV"
    inet_label = "Internet-facing asset" if internet_facing else "Not internet-facing"

    factors = [
        {
            "label": f"CVSS {cvss:.1f}",
            "raw": cvss,
            "weight": WEIGHT_CVSS,
            "points": _points(WEIGHT_CVSS, cvss_n),
        },
        {
            "label": f"EPSS {_epss_pct_label(epss)}",
            "raw": epss,
            "weight": WEIGHT_EPSS,
            "points": _points(WEIGHT_EPSS, epss_n),
        },
        {
            "label": kev_label,
            "raw": on_kev,
            "weight": WEIGHT_KEV,
            "points": _points(WEIGHT_KEV, kev_n),
        },
        {
            "label": f"Asset criticality {asset_criticality}/5",
            "raw": asset_criticality,
            "weight": WEIGHT_CRIT,
            "points": _points(WEIGHT_CRIT, crit_n),
        },
        {
            "label": inet_label,
            "raw": internet_facing,
            "weight": WEIGHT_INET,
            "points": _points(WEIGHT_INET, inet_n),
        },
    ]
    return score, severity, factors


def generate_summary(record: dict[str, Any]) -> str:
    """Deterministic plain-language executive summary. No LLM."""
    severity = record["severity"]
    band = severity.upper()
    cve_id = record["cve_id"]
    title = record["title"]
    asset = record["asset_name"]
    owner = record["asset_owner"]
    unit = record["business_unit"]
    on_kev = bool(record["on_kev"])
    internet_facing = bool(record["internet_facing"])
    epss_pct = _epss_pct_label(float(record["epss"]))

    if on_kev:
        kev_sentence = (
            "This vulnerability is on CISA's Known Exploited Vulnerabilities "
            "catalog — active exploitation is confirmed in the wild."
        )
    else:
        kev_sentence = (
            "This vulnerability is not listed on CISA's Known Exploited "
            "Vulnerabilities catalog."
        )

    if internet_facing:
        inet_sentence = "The asset is internet-facing."
    else:
        inet_sentence = "The asset is not internet-facing."

    window = REMEDIATION[severity]
    return (
        f"{band}: {cve_id} ({title}) affects {asset}, owned by {owner} ({unit}). "
        f"{kev_sentence} Estimated exploitation probability: {epss_pct}. "
        f"{inet_sentence} Recommended action: {window}."
    )
