from enum import Enum


class ScanCategory(str, Enum):
    MESSAGE = "message"
    EMAIL = "email"
    JOB_OFFER = "job_offer"
    URL = "url"


SCAN_CATEGORIES = {
    ScanCategory.MESSAGE: {"label": "Message"},
    ScanCategory.EMAIL: {"label": "Email"},
    ScanCategory.JOB_OFFER: {"label": "Job offer / internship"},
    ScanCategory.URL: {"label": "Website URL"},
}
