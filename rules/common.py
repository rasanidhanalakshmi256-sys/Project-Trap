import re


RULES = (
    (
        "urgency",
        18,
        re.compile(
            r"\b(?:act now|immediately|urgent|within \d+ hours?|expires today|"
            r"last chance|account will be (?:closed|suspended)|respond now)\b",
            re.IGNORECASE,
        ),
        "Pressures you to act quickly, which can discourage careful verification.",
    ),
    (
        "payment_request",
        25,
        re.compile(
            r"\b(?:pay|payment|wire transfer|gift cards?|crypto(?:currency)?|"
            r"processing fee|application fee|registration fee|upfront fee|deposit)\b",
            re.IGNORECASE,
        ),
        "Mentions payment or an upfront fee; legitimate employers generally do not charge applicants.",
    ),
    (
        "credential_request",
        28,
        re.compile(
            r"\b(?:password|one[- ]time password|otp|verification code|"
            r"bank details|credit card number|social security number)\b",
            re.IGNORECASE,
        ),
        "Requests sensitive credentials or financial information that should not be shared in a message.",
    ),
    (
        "threatening_language",
        15,
        re.compile(
            r"\b(?:legal action|arrest|police|penalty|fine|you will be prosecuted|"
            r"permanently blocked)\b",
            re.IGNORECASE,
        ),
        "Uses threats or intimidating consequences to force a response.",
    ),
    (
        "impersonation",
        15,
        re.compile(
            r"\b(?:pretending to be|on behalf of|official support|your bank|"
            r"government agency|tax department|recruiter)\b",
            re.IGNORECASE,
        ),
        "Claims an official or trusted identity; verify it through a separately found contact channel.",
    ),
    (
        "link_present",
        0,
        re.compile(r"https?://|www\.", re.IGNORECASE),
        "Contains a link. Verify the destination independently before opening it.",
    ),
)
