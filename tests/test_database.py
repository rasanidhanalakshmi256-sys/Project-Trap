import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import database


class DatabaseTests(unittest.TestCase):
    def test_scan_history_stores_metadata_without_submitted_content_fields(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "scans.sqlite"
            with patch.object(database, "DB_PATH", db_path):
                database.initialize_database()
                database.save_scan(
                    {
                        "scan_type": "message",
                        "risk_score": 28,
                        "risk_level": "Low",
                        "indicators": [
                            {
                                "code": "credential_request",
                                "severity": 28,
                                "explanation": "Requests sensitive information.",
                            }
                        ],
                    }
                )
                history = database.get_history()

            self.assertEqual(len(history), 1)
            self.assertEqual(history[0]["scan_type"], "message")
            self.assertEqual(history[0]["risk_score"], 28)
            self.assertIn("created_at", history[0])
            self.assertTrue(
                {"text", "sender", "url", "password", "otp"}.isdisjoint(history[0])
            )


if __name__ == "__main__":
    unittest.main()
