import io
import json
import os
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from llm_explanation import explain_with_llm


class LLMExplanationTests(unittest.TestCase):
    @patch.dict(
        os.environ,
        {"SCAM_ENABLE_LLM": "true"},
        clear=True,
    )
    def test_requires_gemini_api_key(self):
        result = explain_with_llm("message", "text", "", "", [])

        self.assertIn("GEMINI_API_KEY is not set", result["error"])

    @patch.dict(
        os.environ,
        {"SCAM_ENABLE_LLM": "true", "GEMINI_API_KEY": "test-key"},
        clear=True,
    )
    @patch("llm_explanation.urlopen")
    def test_sends_gemini_request_and_extracts_text(self, mock_urlopen):
        mock_urlopen.return_value = io.BytesIO(
            json.dumps(
                {
                    "candidates": [
                        {"content": {"parts": [{"text": "Check the sender independently."}]}}
                    ]
                }
            ).encode("utf-8")
        )

        result = explain_with_llm("message", "text", "", "", [])

        request = mock_urlopen.call_args[0][0]
        self.assertEqual(
            request.full_url,
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-4-hydrogen:generateContent",
        )
        self.assertEqual(request.get_header("X-goog-api-key"), "test-key")
        request_body = json.loads(request.data.decode("utf-8"))
        self.assertIn("systemInstruction", request_body)
        self.assertEqual(request_body["generationConfig"]["maxOutputTokens"], 220)
        self.assertEqual(request_body["contents"][0]["role"], "user")
        self.assertEqual(result["explanation"], "Check the sender independently.")
        self.assertIsNone(result["error"])

    @patch.dict(
        os.environ,
        {"SCAM_ENABLE_LLM": "true", "GEMINI_API_KEY": "test-key"},
        clear=True,
    )
    @patch("llm_explanation.urlopen")
    def test_includes_gemini_403_reason(self, mock_urlopen):
        mock_urlopen.side_effect = HTTPError(
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-4-neon:generateContent",
            403,
            "Forbidden",
            {},
            io.BytesIO(
                json.dumps(
                    {"error": {"message": "Model access is not enabled for this account."}}
                ).encode("utf-8")
            ),
        )

        result = explain_with_llm("message", "text", "", "", [])

        self.assertIn("Model access is not enabled for this account.", result["error"])

    @patch.dict(
        os.environ,
        {"SCAM_ENABLE_LLM": "true", "GEMINI_API_KEY": "test-key"},
        clear=True,
    )
    @patch("llm_explanation.urlopen")
    def test_uses_generic_guidance_for_unreadable_google_error(self, mock_urlopen):
        mock_urlopen.side_effect = HTTPError(
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-4-neon:generateContent",
            403,
            "Forbidden",
            {},
            io.BytesIO(b"not-json"),
        )

        result = explain_with_llm("message", "text", "", "", [])

        self.assertIn("Check that GEMINI_API_KEY is valid", result["error"])

    @patch.dict(
        os.environ,
        {"SCAM_ENABLE_LLM": "true", "GEMINI_API_KEY": "test-key"},
        clear=True,
    )
    @patch("llm_explanation.urlopen")
    def test_includes_gemini_429_reason_and_retry_time(self, mock_urlopen):
        mock_urlopen.side_effect = HTTPError(
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-4-hydrogen:generateContent",
            429,
            "Too Many Requests",
            {"Retry-After": "30"},
            io.BytesIO(
                json.dumps(
                    {"error": {"message": "Quota exceeded for this model."}}
                ).encode("utf-8")
            ),
        )

        result = explain_with_llm("message", "text", "", "", [])

        self.assertIn("Quota exceeded for this model.", result["error"])
        self.assertIn("Retry after 30", result["error"])

    @patch.dict(
        os.environ,
        {"SCAM_ENABLE_LLM": "true", "GEMINI_API_KEY": "test-key"},
        clear=True,
    )
    @patch("llm_explanation.urlopen")
    def test_explains_gemini_503_as_temporary_and_includes_retry_time(self, mock_urlopen):
        mock_urlopen.side_effect = HTTPError(
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-4-hydrogen:generateContent",
            503,
            "Service Unavailable",
            {"Retry-After": "15"},
            io.BytesIO(
                json.dumps(
                    {"error": {"message": "The service is temporarily overloaded."}}
                ).encode("utf-8")
            ),
        )

        result = explain_with_llm("message", "text", "", "", [])

        self.assertIn("temporarily unavailable or overloaded (HTTP 503)", result["error"])
        self.assertIn("temporarily overloaded", result["error"])
        self.assertIn("Retry after 15", result["error"])
        self.assertIsNone(result["explanation"])

    @patch.dict(
        os.environ,
        {"SCAM_ENABLE_LLM": "true", "GEMINI_API_KEY": "test-key"},
        clear=True,
    )
    @patch("llm_explanation.urlopen")
    def test_includes_network_reason_when_gemini_is_unreachable(self, mock_urlopen):
        mock_urlopen.side_effect = URLError("Name resolution failed")

        result = explain_with_llm("message", "text", "", "", [])

        self.assertIn("Could not connect to Google Gemini API", result["error"])
        self.assertIn("Name resolution failed", result["error"])


if __name__ == "__main__":
    unittest.main()
