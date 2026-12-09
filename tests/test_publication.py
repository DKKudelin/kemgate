import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from check_publication import file_errors


class PublicationTests(unittest.TestCase):
    def test_detects_private_key_without_echoing_its_content(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "innocent.txt").write_text("-----BEGIN OPENSSH PRIVATE" + " KEY-----\nsecret")
            self.assertEqual(file_errors(root, "innocent.txt"), ["credential-shaped content"])

    def test_generated_files_and_symlinks_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "test.pem").write_text("temporary certificate")
            self.assertIn("private or generated path", file_errors(root, "test.pem"))
            (root / "alias.txt").symlink_to(root / "test.pem")
            self.assertEqual(file_errors(root, "alias.txt"), ["symlink"])

    def test_regular_document_is_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "README.md").write_text("# KEMGate\n")
            self.assertEqual(file_errors(root, "README.md"), [])
