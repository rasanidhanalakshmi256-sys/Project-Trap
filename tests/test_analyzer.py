import unittest

from analyzer import analyze
from categories import SCAN_CATEGORIES, ScanCategory


class AnalyzerTests(unittest.TestCase):
    def test_every_scan_category_has_ui_metadata(self):
        self.assertEqual(set(SCAN_CATEGORIES), set(ScanCategory))
        for category in ScanCategory:
            self.assertEqual(analyze(category)["scan_type"], category.value)

    def test_detects_urgent_credential_and_payment_requests(self):
        result = analyze(
            "message",
            "URGENT: Pay the processing fee now and send your OTP within 2 hours.",
        )
        codes = {item["code"] for item in result["indicators"]}
        self.assertTrue({"urgency", "payment_request", "credential_request"} <= codes)
        self.assertGreaterEqual(result["risk_score"], 60)
        self.assertLessEqual(result["risk_score"], 100)

    def test_url_scan_parses_but_does_not_fetch_url(self):
        result = analyze("url", url="http://user:pass@bit.ly/login")
        codes = {item["code"] for item in result["indicators"]}
        self.assertTrue({"unencrypted_url", "embedded_credentials", "shortened_url"} <= codes)
        self.assertEqual(
            result["analyzed_urls"],
            [{"scheme": "http", "domain": "bit.ly"}],
        )

    def test_clean_text_is_not_declared_safe(self):
        result = analyze("email", "Thank you for your application.")
        self.assertEqual(result["risk_score"], 0)
        self.assertIn("cannot guarantee", result["disclaimer"])
        self.assertIn("not proof", result["recommendations"][0])

    def test_job_offer_rules_are_limited_to_job_scans(self):
        text = "Easy money, no experience needed. Earn $5000 weekly."
        job_result = analyze("job_offer", text)
        email_result = analyze("email", text)
        self.assertIn("unusually_high_pay", {item["code"] for item in job_result["indicators"]})
        self.assertNotIn("unusually_high_pay", {item["code"] for item in email_result["indicators"]})

    def test_email_subject_and_phishing_cues_are_analyzed(self):
        result = analyze(
            "email",
            "Click the link to restore your account.",
            sender="security@example.test",
            subject="Urgent account notice",
        )
        codes = {item["code"] for item in result["indicators"]}
        self.assertTrue(
            {"urgency", "account_verification_request", "link_action_request"} <= codes
        )

    def test_email_detects_link_domain_mismatch_from_body(self):
        result = analyze(
            "email",
            "Review this offer: https://careers-example.test/apply.",
            sender="Recruiting Team <jobs@acme.test>",
        )
        self.assertIn(
            "sender_link_domain_mismatch",
            {item["code"] for item in result["indicators"]},
        )

    def test_email_does_not_flag_sender_subdomain_as_mismatch(self):
        result = analyze(
            "email",
            "Review this offer: https://careers.acme.com/apply",
            sender="recruiter@acme.com",
        )
        self.assertNotIn(
            "sender_link_domain_mismatch",
            {item["code"] for item in result["indicators"]},
        )

    def test_url_scan_flags_lookalike_domain(self):
        result = analyze("url", url="https://paypa1-example.com/login")
        self.assertIn(
            "possible_lookalike_domain",
            {item["code"] for item in result["indicators"]},
        )

    def test_https_is_explained_without_increasing_risk_score(self):
        result = analyze("url", url="https://example.com")
        codes = {item["code"] for item in result["indicators"]}
        self.assertIn("https_not_proof_of_legitimacy", codes)
        self.assertEqual(result["risk_score"], 0)

    def test_link_presence_is_informational_not_a_suspicion_signal(self):
        result = analyze("message", "More details: https://example.com")
        link_indicator = next(
            item for item in result["indicators"] if item["code"] == "link_present"
        )

        self.assertEqual(link_indicator["severity"], 0)
        self.assertEqual(result["risk_score"], 0)

    def test_job_offer_detects_registration_fee_request(self):
        result = analyze("job_offer", "Pay a registration fee to confirm your internship.")
        self.assertIn(
            "payment_request",
            {item["code"] for item in result["indicators"]},
        )

    def test_job_offer_flags_guaranteed_selection_and_personal_recruiter_email(self):
        result = analyze(
            "job_offer",
            "100% selection guaranteed, no interview required.",
            sender="Recruiter <hiring@gmail.com>",
        )
        codes = {item["code"] for item in result["indicators"]}
        self.assertTrue(
            {"guaranteed_selection", "no_interview_claim", "personal_email_recruiter"} <= codes
        )


if __name__ == "__main__":
    unittest.main()
