import unittest
from unittest.mock import patch

import main


class ScanEndpointTests(unittest.TestCase):
    @patch("main.save_scan", return_value=1)
    @patch("main.explain_with_llm")
    def test_local_scan_does_not_call_gemini_by_default(
        self, mock_explain, _mock_save
    ):
        request = main.ScanRequest(
            scan_type="url",
            url="https://example.com",
        )

        result = main.scan(request)

        mock_explain.assert_not_called()
        self.assertFalse(result["llm_enabled"])
        self.assertIsNone(result["llm_error"])

    @patch("main.save_scan", return_value=1)
    @patch("main.explain_with_llm")
    def test_gemini_is_called_only_after_explicit_opt_in(
        self, mock_explain, _mock_save
    ):
        mock_explain.return_value = {
            "enabled": True,
            "explanation": None,
            "error": "Google Gemini request timed out.",
        }
        request = main.ScanRequest(
            scan_type="url",
            url="https://example.com",
            include_llm=True,
        )

        result = main.scan(request)

        mock_explain.assert_called_once()
        self.assertTrue(result["llm_enabled"])
        self.assertEqual(result["llm_error"], "Google Gemini request timed out.")
        self.assertEqual(result["risk_score"], 0)


if __name__ == "__main__":
    unittest.main()
