"""
Threat Classification and Indicator Extraction for ScamXRay.
Derives deterministic categories, classification criteria, radar indicator scores,
and URL legitimacy verdicts from actual rule matches, model scores, and URL inspections.
"""

from services.rule_engine import has_job_context

SPECIFIC_CATEGORY_PRIORITY = {
    "UPI / Payment Fraud": 12,
    "Authority Impersonation (Digital Arrest)": 11,
    "Loan-App Extortion": 10,
    "Customer-Care / Remote-Access Scam": 9,
    "Gift-Card / Impersonation Scam": 8,
    "Lottery / Prize / Scholarship Scam": 7,
    "Investment Scam": 6,
    "Delivery / Parcel Fee Scam": 5,
    "Utility Disconnection Scam": 4,
    "Phishing / Account Verification": 3,
    "Task / Part-Time Job Scam": 3,
    "Fake Job Posting": 2,
    "Potential Recruitment Scam": 1,
    "Suspicious Job Offer": 0,
}

RECRUITMENT_FRAUD_RULES = {
    "Unverified CV or resume solicitation on chat apps",
    "Withheld interview address or venue",
    "Anonymous recruiter or vague job portal",
    "Rapid next-day interview pressure",
    "Multiple clustered job roles in informal notice",
}


def classify_threat(
    text: str,
    url: str,
    matches: list,
    categories: list,
    url_result: dict,
    ml_score: float,
    risk_score: int,
) -> dict:
    """
    Returns:
    - scam_category: String
    - classification_criteria: List[str]
    - radar_indicators: Dict[str, int]
    - url_verdict: String ('Likely Legitimate' | 'Suspicious / Potentially Fraudulent' | 'Unverified')
    - url_verdict_reason: String
    """
    text = (text or "").strip()
    url = (url or "").strip()
    matches = matches or []
    categories = categories or []
    url_result = url_result or {}
    url_flags = url_result.get("url_flags", [])
    raw_url_score = url_result.get("url_score")
    url_score = int(raw_url_score) if raw_url_score is not None else 0
    hostname = url_result.get("hostname", "")
    is_trusted = bool(url_result.get("is_trusted", False))
    is_reserved_example = bool(url_result.get("is_reserved_example", False))

    # 1. URL Verdict Determination (Three distinct categories: Likely Legitimate, Suspicious / Potentially Fraudulent, Unverified)
    url_verdict = None
    url_verdict_reason = None

    if url:
        if not hostname:
            url_verdict = "Unverified"
            url_verdict_reason = (
                "Could not extract a valid resolvable hostname from this URL. "
                "The link may be malformed or invalid."
            )
        elif is_reserved_example:
            url_verdict = "Unverified"
            url_verdict_reason = (
                f"The domain '{hostname}' is an RFC 2606 / RFC 6761 reserved example domain "
                "designated exclusively for documentation and testing. It does not represent an active, "
                "verified commercial or business entity."
            )
        elif is_trusted:
            url_verdict = "Likely Legitimate"
            url_verdict_reason = (
                f"The domain '{hostname}' is an established, recognized organization in ScamXRay's "
                "verified registry, operating over secure HTTPS with no structural deception detected."
            )
        elif url_score >= 60:
            url_verdict = "Suspicious / Potentially Fraudulent"
            reasons = "; ".join(url_flags[:3]) if url_flags else "Multiple critical deception indicators detected."
            url_verdict_reason = (
                f"The link exhibits high-risk indicators commonly associated with cyber threats: {reasons}. "
                "Do not enter passwords, payment details, or personal information."
            )
        elif url_score >= 20:
            url_verdict = "Suspicious / Potentially Fraudulent"
            reasons = "; ".join(url_flags[:2]) if url_flags else "Cautionary structural indicators found."
            url_verdict_reason = (
                f"The link contains suspicious characteristics: {reasons}. "
                "Exercise caution and verify the destination independently."
            )
        else:
            url_verdict = "Unverified"
            url_verdict_reason = (
                f"The domain '{hostname}' has no obvious malicious patterns in its syntax, but it is not "
                "a recognized verified business in ScamXRay's trusted registry. Without external registry, "
                "SSL certificate, or reputation telemetry, legitimacy cannot be confirmed."
            )

    # 2. Derive Radar Indicator Scores (0-100) using honest detection signals
    urgency_rules = {
        "Urgency or threat",
        "Rapid next-day interview pressure",
        "Utility disconnection threat",
        "Account-block phishing",
        "Invoice / attachment phishing",
    }
    urgency_matches = [m for m in matches if m.get("rule") in urgency_rules]
    urgency_score = min(100, sum(m.get("severity", 0) for m in urgency_matches) * 2) if urgency_matches else 0

    payment_rules = {
        "Unexpected payment request",
        "Upfront fee for a job",
        "UPI collect-request / refund trick",
        "Delivery or parcel fee scam",
        "Investment scam",
        "Lottery or prize scam",
        "Lottery, prize, or scholarship scam",
        "Gift-card / boss-impersonation request",
        "Loan-app extortion",
    }
    payment_matches = [m for m in matches if m.get("rule") in payment_rules]
    payment_score = min(100, sum(m.get("severity", 0) for m in payment_matches) * 2) if payment_matches else 0

    impersonation_rules = {
        "Impersonation indicators",
        "Anonymous recruiter or vague job portal",
        "Authority impersonation",
        "Gift-card / boss-impersonation request",
        "Remote-access / customer-care scam",
        "Account-block phishing",
    }
    impersonation_matches = [
        m for m in matches
        if m.get("rule") in impersonation_rules or str(m.get("rule", "")).startswith("Contact domain does not match")
    ]
    brand_imitated = any("imitates" in f for f in url_flags)
    impersonation_score = 0
    if impersonation_matches:
        impersonation_score = min(100, sum(m.get("severity", 0) for m in impersonation_matches) * 2)
    if brand_imitated:
        impersonation_score = max(impersonation_score, 75)

    radar_indicators = {
        "urgency": urgency_score,
        "payment": payment_score,
        "url_risk": url_score if url else None,
        "ml_score": int(ml_score) if ml_score is not None else 0,
        "impersonation": impersonation_score,
    }

    # 3. Deterministic Scam Category Classification
    matched_rules = {m.get("rule") for m in matches}
    scam_category = "Unclassified"
    criteria = []

    # Case A: URL-only scan
    if url and not text:
        if is_reserved_example:
            scam_category = "Unverified (Reserved Example Domain)"
            criteria = ["Domain is reserved under RFC 2606 for documentation/testing", "Not a verified commercial entity"]
        elif is_trusted:
            scam_category = "Likely Legitimate URL"
            criteria = ["Recognized authoritative domain in trusted registry", "Secure HTTPS protocol verified", "No deceptive syntax"]
        elif any("imitates" in f for f in url_flags):
            scam_category = "Brand Impersonation Link"
            criteria = [f for f in url_flags if "imitates" in f]
        elif any("kyc" in f or "login" in f or "verify" in f or "otp" in f for f in url_flags):
            scam_category = "Phishing Link"
            criteria = [f for f in url_flags if any(k in f for k in ["kyc", "login", "verify", "otp"])]
        elif any("Telegram" in f or "WhatsApp" in f for f in url_flags):
            scam_category = "Suspicious Communication Link"
            criteria = ["Link directs to unofficial messaging platform (Telegram/WhatsApp)."]
        elif url_score >= 60:
            scam_category = "Potentially Fraudulent Link"
            criteria = url_flags[:3]
        elif url_score >= 20:
            scam_category = "Suspicious Link"
            criteria = url_flags[:2]
        else:
            scam_category = "Unverified URL"
            criteria = ["Domain syntax is standard, but domain is not in verified trusted registry", "Independent reputation verification required"]

    # Case B: Text or OCR scan
    else:
        job_ctx = has_job_context(text)
        has_task_scam = "Task / part-time job scam" in matched_rules
        has_upi_trick = "UPI collect-request / refund trick" in matched_rules
        has_authority_imp = "Authority impersonation" in matched_rules
        has_upfront_job_fee = "Upfront fee for a job" in matched_rules
        has_lottery_scholarship = (
            "Lottery, prize, or scholarship scam" in matched_rules
            or "Lottery or prize scam" in matched_rules
            or "Prize or reward bait" in matched_rules
        )

        category_points: dict[str, int] = {}
        category_criteria: dict[str, list[str]] = {}

        def _add_points(cat_name: str, pts: int, criterion: str):
            category_points[cat_name] = category_points.get(cat_name, 0) + pts
            category_criteria.setdefault(cat_name, []).append(criterion)

        for m in matches:
            rname = m.get("rule", "")
            rcat = m.get("category", "")
            pts = int(m.get("severity", 0))
            ev = m.get("evidence", "")
            crit = f"{rname}: matched '{ev}'"

            if rname in ("Account-block phishing", "Invoice / attachment phishing", "Credential or KYC request"):
                _add_points("Phishing / Account Verification", pts, crit)
            elif rname == "PIN, OTP, or password harvesting":
                if rcat == "upi_payment" or has_upi_trick:
                    _add_points("UPI / Payment Fraud", pts, crit)
                else:
                    _add_points("Phishing / Account Verification", pts, crit)
            elif rname == "Sensitive ID / bank details requested":
                if has_lottery_scholarship:
                    _add_points("Lottery / Prize / Scholarship Scam", pts, crit)
                elif has_upi_trick:
                    _add_points("UPI / Payment Fraud", pts, crit)
                else:
                    _add_points("Phishing / Account Verification", pts, crit)
            elif rname == "UPI collect-request / refund trick":
                _add_points("UPI / Payment Fraud", pts, crit)
            elif rname == "Authority impersonation":
                _add_points("Authority Impersonation (Digital Arrest)", pts, crit)
            elif rname == "Impersonation indicators":
                ev_low = ev.lower()
                if has_authority_imp or any(k in ev_low for k in ("customs", "police", "digital arrest")):
                    _add_points("Authority Impersonation (Digital Arrest)", pts, crit)
                else:
                    _add_points("Phishing / Account Verification", pts, crit)
            elif rname == "Delivery or parcel fee scam":
                _add_points("Delivery / Parcel Fee Scam", pts, crit)
            elif rname == "Utility disconnection threat":
                _add_points("Utility Disconnection Scam", pts, crit)
            elif rname == "Investment scam":
                _add_points("Investment Scam", pts, crit)
            elif rname == "Task / part-time job scam":
                _add_points("Task / Part-Time Job Scam", pts, crit)
            elif rname in ("Lottery, prize, or scholarship scam", "Lottery or prize scam", "Prize or reward bait"):
                _add_points("Lottery / Prize / Scholarship Scam", pts, crit)
            elif rname == "Remote-access / customer-care scam":
                _add_points("Customer-Care / Remote-Access Scam", pts, crit)
            elif rname == "Loan-app extortion":
                _add_points("Loan-App Extortion", pts, crit)
            elif rname == "Gift-card / boss-impersonation request":
                _add_points("Gift-Card / Impersonation Scam", pts, crit)
            elif job_ctx:
                if rname == "Upfront fee for a job":
                    _add_points("Fake Job Posting", pts, crit)
                elif rname == "Unexpected payment request" and has_upfront_job_fee:
                    _add_points("Fake Job Posting", pts, crit)
                elif rname in RECRUITMENT_FRAUD_RULES or (
                    rname.startswith("Contact domain does not match") and rcat == "job"
                ):
                    _add_points("Potential Recruitment Scam", pts, crit)
                elif rname in ("Suspicious job offer", "Unrealistic earnings"):
                    if has_task_scam:
                        _add_points("Task / Part-Time Job Scam", pts, crit)
                    else:
                        _add_points("Suspicious Job Offer", pts, crit)

        if category_points:
            # Pick the specific category with the highest total points (tie-break by specificity)
            scam_category = max(
                category_points.keys(),
                key=lambda c: (category_points[c], SPECIFIC_CATEGORY_PRIORITY.get(c, 0)),
            )
            criteria = list(category_criteria.get(scam_category, []))
            # Include any supporting generic matches in criteria for transparency
            for m in matches:
                crit = f"{m.get('rule')}: matched '{m.get('evidence')}'"
                if crit not in criteria and len(criteria) < 5:
                    criteria.append(crit)
        elif any("imitates" in f for f in url_flags):
            scam_category = "Phishing / Account Verification"
            criteria = [f for f in url_flags if "imitates" in f]
        elif matches and risk_score > 30:
            scam_category = "Suspicious Communication"
            criteria = [f"{m.get('rule')}: matched '{m.get('evidence')}'" for m in matches]
        elif risk_score > 30:
            scam_category = "Suspicious Communication"
            criteria = [f"Potential threat cues flagged with risk score {risk_score}/100."]
        elif matches:
            scam_category = "Suspicious Communication"
            criteria = [f"{m.get('rule')}: matched '{m.get('evidence')}'" for m in matches]
        else:
            scam_category = "Unclassified"
            criteria = ["No explicit scam indicators or high-risk rule patterns matched."]

    return {
        "scam_category": scam_category,
        "classification_criteria": criteria,
        "radar_indicators": radar_indicators,
        "url_verdict": url_verdict,
        "url_verdict_reason": url_verdict_reason,
    }
