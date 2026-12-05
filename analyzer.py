from categories import ScanCategory
from rules import common, email, job_offer, url as url_rules


_RULES_BY_CATEGORY = {
    ScanCategory.MESSAGE: (common.RULES,),
    ScanCategory.EMAIL: (common.RULES, email.RULES),
    ScanCategory.JOB_OFFER: (common.RULES, job_offer.RULES),
    ScanCategory.URL: (),
}


def _matching_findings(content: str, rule_sets: tuple[tuple, ...]) -> list[dict[str, object]]:
    findings = []
    for rule_set in rule_sets:
        for code, severity, pattern, explanation in rule_set:
            if pattern.search(content):
                findings.append(
                    {"code": code, "severity": severity, "explanation": explanation}
                )
    return findings


def analyze(
    scan_type: str | ScanCategory,
    text: str = "",
    sender: str = "",
    url: str = "",
    subject: str = "",
) -> dict[str, object]:
    """Run registered local rules; submitted URLs are parsed but never fetched."""
    category = ScanCategory(scan_type)
    message_content = "\n".join(part for part in (subject, text) if part)
    content = "\n".join(part for part in (message_content, sender, url) if part)
    findings = _matching_findings(content, _RULES_BY_CATEGORY[category])

    if category is ScanCategory.JOB_OFFER:
        personal_contact = job_offer.personal_email_finding(url_rules.sender_domain(sender))
        if personal_contact:
            findings.append(personal_contact)

    url_candidates = [url] if url.strip() else []
    url_candidates.extend(url_rules.extract_urls(message_content))
    if category is ScanCategory.URL and not url_candidates:
        url_candidates.append(text)

    sender_email_domain = (
        url_rules.sender_domain(sender) if category is ScanCategory.EMAIL else None
    )
    seen_urls: set[str] = set()
    analyzed_urls: list[dict[str, str]] = []
    for candidate in url_candidates:
        candidate = candidate.strip()
        if not candidate or candidate.lower() in seen_urls:
            continue
        seen_urls.add(candidate.lower())
        details = url_rules.url_details(candidate)
        if details:
            analyzed_urls.append(details)
        findings.extend(url_rules.findings(candidate))

        hostname = url_rules.url_hostname(candidate)
        if sender_email_domain and hostname and not url_rules.domains_related(
            hostname, sender_email_domain
        ):
            findings.append(
                {
                    "code": "sender_link_domain_mismatch",
                    "severity": 20,
                    "explanation": (
                        "The link domain differs from the sender's email domain. "
                        "Organizations can use third-party links, so verify the destination independently."
                    ),
                }
            )

    score = min(100, sum(int(item["severity"]) for item in findings))
    if score >= 60:
        level = "High"
    elif score >= 30:
        level = "Moderate"
    else:
        level = "Low"

    recommendations = [
        "Verify the sender using contact details from an official website you locate independently.",
        "Never share passwords, one-time codes, or banking details in response to an unsolicited message.",
        "Do not pay fees to receive a job, internship, prize, or account refund.",
        "Do not open suspicious links; navigate to the organization’s official site yourself.",
    ]
    if not findings:
        recommendations.insert(
            0,
            "No configured warning signs were detected. This is not proof that the content or site is safe.",
        )

    return {
        "scan_type": category.value,
        "risk_score": score,
        "risk_level": level,
        "indicators": findings,
        "analyzed_urls": analyzed_urls,
        "recommendations": recommendations,
        "disclaimer": (
            "Automated checks are advisory and cannot guarantee that content or a website is safe. "
            "They may miss scams or flag legitimate content."
        ),
    }
