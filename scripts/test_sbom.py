"""Test the SBOM tool against isolated repositories."""

import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


GENERATOR = Path(__file__).with_name("sbom.py")
DOCUMENTS = {"LICENSE.md": b"Sample license\n", "README.md": b"# Test guide\n"}


class SbomTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.bom = self.root / "sbom.cdx.json"
        self.git("init", "--quiet")
        script_dir = self.root / "scripts"
        script_dir.mkdir()
        shutil.copyfile(GENERATOR, script_dir / GENERATOR.name)
        for path, content in DOCUMENTS.items():
            (self.root / path).write_bytes(content)
        self.git("add", ".")

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.root, check=True, capture_output=True)

    def run_generator(self, *args, expected_status=0):
        result = subprocess.run(
            [sys.executable, "scripts/sbom.py", *args],
            cwd=self.root,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, expected_status, result.stderr)
        return result.stderr

    def test_inventory_is_deterministic_and_matches_git_blobs(self):
        (self.root / "README.md").write_text("Unstaged content\n", encoding="utf-8")
        self.run_generator()
        original = self.bom.read_bytes()
        self.run_generator()
        self.assertEqual(self.bom.read_bytes(), original)
        self.run_generator("--check")
        bom = json.loads(original)
        self.assertEqual(bom["specVersion"], "1.6")
        root = bom["metadata"]["component"]
        self.assertEqual(root["type"], "data")
        self.assertEqual(bom["dependencies"], [{"ref": root["bom-ref"], "dependsOn": []}])
        self.assertEqual(
            [component["name"] for component in bom["components"]], sorted(DOCUMENTS)
        )
        for component in bom["components"]:
            self.assertEqual(component["type"], "file")
            expected_hash = hashlib.sha256(DOCUMENTS[component["name"]]).hexdigest()
            self.assertEqual(component["hashes"], [{"alg": "SHA-256", "content": expected_hash}])

    def test_missing_and_tampered_bom_fail_without_writing(self):
        error = self.run_generator("--check", expected_status=1)
        self.assertIn("missing or stale", error)
        self.assertFalse(self.bom.exists())

        self.bom.write_bytes(b"{}\n")
        self.run_generator("--check", expected_status=1)
        self.assertEqual(self.bom.read_bytes(), b"{}\n")

    def test_staged_document_changes_make_bom_stale(self):
        self.run_generator()
        original = self.bom.read_bytes()
        (self.root / "README.md").write_text("Revised guide\n", encoding="utf-8")
        (self.root / "Notes on privacy.md").write_text("New guide\n", encoding="utf-8")
        self.git("add", "README.md", "Notes on privacy.md")

        self.run_generator("--check", expected_status=1)
        self.assertEqual(self.bom.read_bytes(), original)
        self.run_generator()
        self.run_generator("--check")
        names = [entry["name"] for entry in json.loads(self.bom.read_bytes())["components"]]
        self.assertIn("Notes on privacy.md", names)

    def test_new_manifest_requires_coverage_review(self):
        self.run_generator()
        original = self.bom.read_bytes()
        (self.root / "package.json").write_text("{}\n", encoding="utf-8")
        self.git("add", "package.json")

        for args in [(), ("--check",)]:
            error = self.run_generator(*args, expected_status=1)
            self.assertIn("unclassified tracked file 'package.json'", error)
        self.assertEqual(self.bom.read_bytes(), original)

    def test_tracked_symlink_is_rejected(self):
        (self.root / "alias.md").symlink_to("README.md")
        self.git("add", "alias.md")

        error = self.run_generator(expected_status=1)
        self.assertIn("expected a regular, resolved Git index entry", error)
        self.assertFalse(self.bom.exists())

    def test_missing_required_document_is_rejected(self):
        self.git("rm", "--cached", "LICENSE.md")

        error = self.run_generator(expected_status=1)
        self.assertIn("required guide files missing from index: LICENSE.md", error)
        self.assertFalse(self.bom.exists())


if __name__ == "__main__":
    unittest.main()
