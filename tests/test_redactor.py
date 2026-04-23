import unittest
from pathlib import Path
import tempfile

from pii_shield.config import load_config
from pii_shield.redactor import Redactor
from pii_shield.scanner import scan_directory


class RedactorTests(unittest.TestCase):
    def test_scrubs_multiple_sensitive_values(self) -> None:
        text = (
            "Card 4242 4242 4242 4242, SSN 123-45-6789, "
            "AWS AKIAIOSFODNN7EXAMPLE, token Bearer abcDEF1234567890_xyz."
        )
        result = Redactor().scrub(text)
        self.assertIn("<CREDIT_CARD_NUMBER>", result.redacted_text)
        self.assertIn("<US_SSN>", result.redacted_text)
        self.assertIn("<AWS_ACCESS_KEY>", result.redacted_text)
        self.assertIn("<BEARER_TOKEN>", result.redacted_text)

    def test_rejects_non_luhn_card_like_number(self) -> None:
        text = "Number 1234 5678 9012 3456 should stay."
        result = Redactor().scrub(text)
        self.assertEqual(text, result.redacted_text)
        self.assertEqual([], result.detections)

    def test_entropy_detection(self) -> None:
        text = "Potential key: A1b2C3d4E5f6G7h8I9j0KlmNOPqrstUVWxyz"
        result = Redactor(entropy_threshold=3.8).scrub(text)
        labels = [d.label for d in result.detections]
        self.assertIn("HIGH_ENTROPY_SECRET", labels)

    def test_load_config_json(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = Path(temp_dir) / "config.json"
            config_path.write_text(
                (
                    '{"entropy_threshold": 3.5, "include_globs": ["*.txt"], '
                    '"exclude_globs": ["ignore/*"], "max_file_size_bytes": 1000}'
                ),
                encoding="utf-8",
            )
            config = load_config(str(config_path))
            self.assertEqual(3.5, config.entropy_threshold)
            self.assertEqual(["*.txt"], config.include_globs)
            self.assertEqual(["ignore/*"], config.exclude_globs)
            self.assertEqual(1000, config.max_file_size_bytes)

    def test_scan_directory_with_include_exclude(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "app.log").write_text("CC: 4242 4242 4242 4242", encoding="utf-8")
            (root / "skip.txt").write_text("CC: 4242 4242 4242 4242", encoding="utf-8")
            (root / "data.bin").write_bytes(b"\x00\x01\x02")

            findings = scan_directory(
                directory=str(root),
                redactor=Redactor(),
                include_globs=["*.log", "*.txt"],
                exclude_globs=["skip.txt"],
                max_file_size_bytes=1024,
            )
            self.assertEqual(1, len(findings))
            self.assertTrue(findings[0].path.endswith("app.log"))


if __name__ == "__main__":
    unittest.main()
