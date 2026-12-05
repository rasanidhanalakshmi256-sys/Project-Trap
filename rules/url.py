import ipaddress
import re
from email.utils import parseaddr
from urllib.parse import urlparse


_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly"}
_SUSPICIOUS_TLDS = {"click", "top", "work", "zip", "country", "gq", "tk", "ml"}
_WELL_KNOWN_BRANDS = {
    "paypal",
    "google",
    "microsoft",
    "apple",
    "amazon",
    "facebook",
    "instagram",
    "netflix",
    "linkedin",
    "whatsapp",
    "dropbox",
}
_MULTI_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.in", "com.br", "co.jp", "com.cn", "co.nz", "org.nz", "co.za",
    "com.sg", "com.my", "com.mx", "com.tr", "com.tw", "com.hk",
}
_URL_PATTERN = re.compile(r"(?:https?://|www\.)[^\s<>]+", re.IGNORECASE)


def normalized_domain(hostname: str) -> str:
    hostname = hostname.rstrip(".").lower()
    try:
        return hostname.encode("idna").decode("ascii")
    except UnicodeError:
        return hostname


def sender_domain(sender: str) -> str | None:
    address = parseaddr(sender)[1]
    if "@" not in address:
        return None
    domain = address.rsplit("@", 1)[1].strip().rstrip(".")
    if not domain or any(char.isspace() for char in domain):
        return None
    return normalized_domain(domain)


def domains_related(first: str, second: str) -> bool:
    first = normalized_domain(first)
    second = normalized_domain(second)
    return first == second or first.endswith("." + second) or second.endswith("." + first)


def _as_url(candidate: str) -> str:
    return candidate if "://" in candidate else "https://" + candidate


def extract_urls(content: str) -> list[str]:
    urls = []
    for match in _URL_PATTERN.findall(content):
        cleaned = match.rstrip(".,;:!?)]}")
        if cleaned:
            urls.append(cleaned)
    return urls


def url_details(candidate: str) -> dict[str, str] | None:
    try:
        parsed = urlparse(_as_url(candidate))
        if not parsed.hostname:
            return None
        return {"scheme": parsed.scheme, "domain": parsed.hostname.rstrip(".").lower()}
    except ValueError:
        return None


def url_hostname(candidate: str) -> str | None:
    details = url_details(candidate)
    return details["domain"] if details else None


def _one_edit_away(first: str, second: str) -> bool:
    if first == second or abs(len(first) - len(second)) > 1:
        return False

    left = right = edits = 0
    while left < len(first) and right < len(second):
        if first[left] == second[right]:
            left += 1
            right += 1
            continue
        edits += 1
        if edits > 1:
            return False
        if len(first) >= len(second):
            left += 1
        if len(second) >= len(first):
            right += 1

    if left < len(first) or right < len(second):
        edits += 1
    return edits == 1


def _lookalike_brand(hostname: str) -> str | None:
    hostname = normalized_domain(hostname)
    labels = hostname.split(".")
    suffix = ".".join(labels[-2:])
    domain_label_index = len(labels) - 2
    if suffix in _MULTI_LABEL_SUFFIXES and len(labels) >= 3:
        domain_label_index = len(labels) - 3

    for index, label in enumerate(labels):
        for token in label.split("-"):
            for brand in _WELL_KNOWN_BRANDS:
                if token == brand and index == domain_label_index and label == brand:
                    continue
                if token == brand or _one_edit_away(token, brand):
                    return brand
    return None


def findings(raw_url: str) -> list[dict[str, object]]:
    candidate = raw_url.strip()
    if not candidate:
        return []
    candidate = _as_url(candidate)

    try:
        parsed = urlparse(candidate)
        hostname = (parsed.hostname or "").rstrip(".").lower()
        if not hostname:
            return [{
                "code": "invalid_url",
                "severity": 10,
                "explanation": "The URL could not be parsed as a valid web address.",
            }]
    except ValueError:
        return [{
            "code": "invalid_url",
            "severity": 10,
            "explanation": "The URL could not be parsed as a valid web address.",
        }]

    result: list[dict[str, object]] = []

    def add(code: str, severity: int, explanation: str) -> None:
        result.append({"code": code, "severity": severity, "explanation": explanation})

    if parsed.scheme != "https":
        add("unencrypted_url", 8, "This address does not use HTTPS; avoid entering sensitive information.")
    else:
        add(
            "https_not_proof_of_legitimacy",
            0,
            "HTTPS encrypts the connection but does not prove who owns this site or that it is legitimate.",
        )
    if parsed.username or parsed.password:
        add("embedded_credentials", 25, "The address embeds credentials before the hostname, a common deceptive URL pattern.")
    if hostname in _SHORTENERS:
        add("shortened_url", 15, "The shortened link hides its final destination.")
    if hostname.startswith("xn--") or ".xn--" in hostname:
        add("encoded_domain", 18, "The domain contains internationalized encoding that can obscure lookalike characters.")
    try:
        ipaddress.ip_address(hostname.strip("[]"))
    except ValueError:
        pass
    else:
        add("ip_address_host", 18, "The link uses a raw IP address instead of a recognizable domain.")
    if hostname.count(".") >= 4:
        add("many_subdomains", 12, "The address has many subdomains; check which domain is actually registered.")
    brand = _lookalike_brand(hostname)
    if brand:
        add(
            "possible_lookalike_domain",
            20,
            f"The domain contains a name similar to or invoking {brand}; verify the registered domain carefully.",
        )
    if any(ord(char) > 127 for char in hostname):
        add("non_ascii_domain", 18, "The domain contains non-ASCII characters that could resemble another domain.")
    tld = hostname.rsplit(".", 1)[-1]
    if tld in _SUSPICIOUS_TLDS:
        add("uncommon_tld", 8, "This domain ending is less common and deserves independent verification.")
    if len(hostname) > 50:
        add("long_domain", 8, "The domain is unusually long, which can make its true identity harder to notice.")
    return result
