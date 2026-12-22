"""CHANGELOG.md bölümlerinden GitHub Release notu üretimi."""
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIGEST = "sha256:" + "a" * 64
DOTNET_DIGEST = "sha256:" + "b" * 64
CHANGELOG = """# Değişiklik günlüğü

## [Yayımlanmadı]

- Henüz çıkmayan

## [v9.1.0] - 2030-02-01

### Eklendi

- Yeni özellik

## [v9.0.0] - 2030-01-01

- İlk
"""


class ReleaseNotesTest(unittest.TestCase):
    def run_script(self, tag, *extra, text=CHANGELOG):
        with tempfile.TemporaryDirectory() as tmp:
            changelog = Path(tmp) / "CHANGELOG.md"
            changelog.write_text(text, encoding="utf-8")
            return subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "release_notes.py"), tag, "--repo", "Owner/security-toolkit",
                 "--digest", DIGEST, "--dotnet-digest", DOTNET_DIGEST, "--changelog", str(changelog), *extra],
                capture_output=True, text=True, encoding="utf-8", env={**os.environ, "PYTHONUTF8": "1"})

    def test_notes_contain_only_the_requested_version(self):
        proc = self.run_script("v9.1.0")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("- Yeni özellik", proc.stdout)
        self.assertNotIn("Henüz çıkmayan", proc.stdout)
        self.assertNotIn("- İlk", proc.stdout)

    def test_notes_pin_both_images_and_the_signer_of_this_tag(self):
        notes = self.run_script("v9.1.0").stdout
        self.assertIn(f"ghcr.io/owner/security-toolkit@{DIGEST}", notes)
        self.assertIn(f"ghcr.io/owner/security-toolkit@{DOTNET_DIGEST}", notes)
        self.assertIn("https://github.com/Owner/security-toolkit/.github/workflows/docker-publish.yml@refs/tags/v9.1.0", notes)

    def test_missing_or_empty_section_fails(self):
        for tag, text in (("v9.2.0", CHANGELOG), ("v9.1.0", "## [v9.1.0] - 2030-02-01\n\n## [v9.0.0] - 2030-01-01\n\n- İlk\n")):
            with self.subTest(tag=tag):
                proc = self.run_script(tag, text=text)
                self.assertEqual(proc.returncode, 1)
                self.assertIn(tag, proc.stderr)
                self.assertEqual(proc.stdout, "")

    def test_version_is_not_matched_as_a_prefix(self):
        self.assertEqual(self.run_script("v9.1").returncode, 1)

    def test_malformed_digest_is_rejected(self):
        # Boş ya da hatalı digest ile yayımlanan doğrulama komutu kullanıcıyı yanıltır
        self.assertEqual(self.run_script("v9.1.0", "--digest", "null").returncode, 2)


class ChangelogTest(unittest.TestCase):
    def test_default_toolkit_version_is_documented(self):
        default = re.search(r"^toolkit_ref:.*?^\s+default: (\S+)$",
                            (ROOT / "copier.yml").read_text(encoding="utf-8"), re.M | re.S).group(1)
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertRegex(changelog, rf"(?m)^## \[{re.escape(default)}\] - \d{{4}}-\d{{2}}-\d{{2}}$")


if __name__ == "__main__":
    unittest.main()
