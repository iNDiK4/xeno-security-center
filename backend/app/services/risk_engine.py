from app.models.finding import Finding
from app.models.asset import Asset, CriticalityEnum


# CVSS max is 10.0, normalize to 0-1
CVSS_MAX = 10.0

# Asset criticality mappings
CRIT_MAP = {
    CriticalityEnum.critical: 1.0,
    CriticalityEnum.high: 0.75,
    CriticalityEnum.medium: 0.5,
    CriticalityEnum.low: 0.25,
}

# Weights
W_CVSS = 0.30
W_EPSS = 0.25
W_KEV = 0.20
W_EXPOSURE = 0.15
W_ASSET = 0.10


def calculate_risk(finding: Finding, asset: Asset | None = None) -> float:
    """
    Calculate risk score for a finding.

    Formula: (0.30*CVSS_norm + 0.25*EPSS + 0.20*KEV + 0.15*Exposure + 0.10*Asset_Crit) * Confidence
    Result is scaled to 0-10 range.
    """
    # CVSS normalized to 0-1
    cvss_norm = (finding.cvss_score or 0.0) / CVSS_MAX

    # EPSS is already 0-1
    epss = finding.epss_score or 0.0

    # KEV is 0 or 1
    kev = 1.0 if finding.kev_active else 0.0

    # Exposure: infer from finding data
    # If evidence contains public-facing indicators, assume public
    exposure = 0.5  # default: internal
    if asset is None:
        exposure = 0.5
    elif asset.ip_address:
        import ipaddress
        try:
            ip = ipaddress.ip_address(asset.ip_address)
            if not ip.is_private:
                exposure = 1.0
            else:
                exposure = 0.5
        except ValueError:
            exposure = 0.5

    # Asset criticality
    if asset:
        asset_crit = CRIT_MAP.get(asset.criticality, 0.5)
    else:
        asset_crit = 0.5

    # Weighted sum (0-1 range)
    raw = W_CVSS * cvss_norm + W_EPSS * epss + W_KEV * kev + W_EXPOSURE * exposure + W_ASSET * asset_crit

    # Scale to 0-10 and apply scanner confidence
    risk_score = round(raw * 10.0 * finding.scanner_confidence, 2)
    finding.risk_factors = {
        "model": "XENO Priority Score v1",
        "severity": {"value": round(cvss_norm, 3), "weight": W_CVSS},
        "threat_likelihood": {"value": round(epss, 5), "weight": W_EPSS},
        "known_exploitation": {"value": kev, "weight": W_KEV},
        "exposure": {"value": exposure, "weight": W_EXPOSURE},
        "business_criticality": {"value": asset_crit, "weight": W_ASSET},
        "detection_confidence": round(finding.scanner_confidence, 3),
        "score": risk_score,
    }
    return risk_score
