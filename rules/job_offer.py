import re


RULES = (
    (
        "unusually_high_pay",
        12,
        re.compile(r"\b(?:earn|salary|pay)\b.{0,45}\b(?:\$|₹|€|£)?\d{4,}\b", re.IGNORECASE),
        "Promises unusually high pay without enough detail to verify the role.",
    ),
    (
        "vague_job_details",
        8,
        re.compile(r"\b(?:no experience needed|work from home|easy money)\b", re.IGNORECASE),
        "Uses broad, low-detail job claims that are worth checking against the employer's official listing.",
    ),
    (
        "guaranteed_selection",
        20,
        re.compile(
            r"\b(?:guaranteed\s+(?:job|selection|placement|hiring)|"
            r"(?:job|selection|placement)\s+guaranteed|100\s*%\s*(?:selection|job|placement))\b",
            re.IGNORECASE,
        ),
        "Promises guaranteed selection or placement; legitimate hiring usually involves a verifiable selection process.",
    ),
    (
        "no_interview_claim",
        12,
        re.compile(
            r"\b(?:no interview|without (?:an? )?interview|instant hiring|direct selection)\b",
            re.IGNORECASE,
        ),
        "Claims hiring without a normal interview or selection process; verify the role directly with the employer.",
    ),
)

PERSONAL_EMAIL_DOMAINS = {
    "gmail.com",
    "yahoo.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "aol.com",
    "icloud.com",
    "proton.me",
    "protonmail.com",
}


def personal_email_finding(sender_domain: str | None) -> dict[str, object] | None:
    if sender_domain not in PERSONAL_EMAIL_DOMAINS:
        return None
    return {
        "code": "personal_email_recruiter",
        "severity": 10,
        "explanation": (
            "The recruiter contact uses a common personal email service rather than a company domain. "
            "This can be legitimate, but verify the recruiter through the company's official site."
        ),
    }
