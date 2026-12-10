import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


GENERATOR = Path(__file__).resolve().parents[1] / "tools" / "generate_sbom.py"


class SbomTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.git("init", "-q")
        self.bom = self.root / "sbom.cdx.json"

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.root, check=True, capture_output=True)

    def add(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        self.git("add", "--", name)

    def generate(self, *args, expected=0):
        result = subprocess.run(
            [sys.executable, GENERATOR, *args],
            cwd=self.root,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, expected, result.stderr)
        return result.stderr

    def test_inventory_is_reproducible_and_marks_partial_provenance(self):
        archive = "samples/example.war"
        contents = b"\x00fixture data"
        self.add(archive, contents)
        self.add("Fuzzing/FUZZDB_example.txt", b"fixture text")
        self.add("Discovery/SVNDigger/example.txt", b"fixture text")
        self.add("Scripts/laudanum-0.8/README.md", b"fixture")
        self.generate()
        report = json.loads(self.bom.read_bytes())
        self.assertEqual(report["compositions"][0]["aggregate"], "incomplete")
        components = {item["name"]: item for item in report["components"]}
        self.assertEqual(set(components), {"FuzzDB", "Laudanum", "SVNDigger", archive})
        self.assertNotIn("version", components["Laudanum"])
        self.assertEqual(
            components[archive]["hashes"],
            [{"alg": "SHA-256", "content": hashlib.sha256(contents).hexdigest()}],
        )
        self.git("add", str(self.bom))
        self.generate("--check")

    def test_catches_edits_and_new_tracked_files(self):
        self.add("sample.txt", b"original")
        self.generate()
        (self.root / "sample.txt").write_bytes(b"changed")
        self.assertIn("stale", self.generate("--check", expected=1))
        self.generate()
        self.generate("--check")
        self.add("another.txt", b"new sample")
        self.assertIn("stale", self.generate("--check", expected=1))

    def test_requires_generated_bom(self):
        self.assertIn("missing", self.generate("--check", expected=1))
        self.bom.write_text("invalid JSON\n", encoding="utf-8")
        self.assertIn("stale", self.generate("--check", expected=1))

    def test_rejects_unmodeled_dependency_manifest(self):
        self.add("example/requirements-extra.txt", b"fixture==1")
        self.assertIn("dependency manifest", self.generate(expected=1))

    def test_rejects_unsupported_git_file_type(self):
        self.add("sample.txt", b"fixture")
        (self.root / "link.txt").symlink_to("sample.txt")
        self.git("add", "link.txt")
        self.assertIn("Unsupported Git index entry", self.generate(expected=1))


if __name__ == "__main__":
    unittest.main()
