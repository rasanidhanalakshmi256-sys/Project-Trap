import re


RULES = (
    (
        "account_verification_request",
        15,
        re.compile(
            r"\b(?:verify|confirm|restore|unlock)\s+(?:your\s+)?"
            r"(?:account|identity|payment|details)\b",
            re.IGNORECASE,
        ),
        "Requests account or identity verification, a common phishing pretext. Verify through the organization's official website.",
    ),
    (
        "link_action_request",
        10,
        re.compile(r"\b(?:click|follow)\s+(?:the\s+)?(?:link|button)\b", re.IGNORECASE),
        "Urges you to follow a link; independently check the destination before taking action.",
    ),
)
