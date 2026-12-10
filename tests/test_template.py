"""Workflow ve şablon dosyalarının güvenlik özellikleri."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRECOMMIT_FILES = (ROOT / "pre-commit" / ".pre-commit-config.yaml",
                   ROOT / "template" / "project" / ".pre-commit-config.yaml")


def read(*parts):
    return ROOT.joinpath(*parts).read_text(encoding="utf-8")


class CheckoutCredentialsTest(unittest.TestCase):
    def test_scan_checkouts_do_not_persist_the_token(self):
        # Taranan projenin kodu (pip-audit'in paket derlemesi, Gradle) job token'ını diskten okuyamamalı
        for name in ("security-scan.yml", "deep-scan.yml"):
            lines = read(".github", "workflows", name).splitlines()
            for i, line in enumerate(lines):
                if "uses: actions/checkout@" not in line:
                    continue
                step = []
                for following in lines[i + 1:]:
                    if re.match(r"\s{0,6}- ", following):  # sonraki adım
                        break
                    step.append(following.strip())
                self.assertIn("persist-credentials: false", step, f"{name}:{i + 1}")


class ForbiddenFilesTest(unittest.TestCase):
    BLOCKED = (".env", "api/.env", ".env.local", ".env.production", ".ENV", "prod.env", "deploy/Staging.env", ".envrc",
               "id_rsa", ".ssh/id_ed25519", "id_ecdsa", "server.key", "cert.PEM", "app.p12", "release.keystore",
               "service-account.json", "gcp/service_account.json", "google-services.json", "android/key.properties")
    ALLOWED = (".env.example", "api/.env.sample", ".env.template", "id_rsa.pub", "environment.py", "src/env.ts",
               "docs/keys.md", "monkey.py", "keyboard.json", "prod.env.example", "package.json")

    def test_secret_files_are_blocked_and_examples_allowed(self):
        for path in PRECOMMIT_FILES:
            hook = path.read_text(encoding="utf-8").split("id: forbid-env-files")[1]
            files = re.search(r"^\s+files: '(.+)'$", hook, re.M).group(1)
            exclude = re.search(r"^\s+exclude: '(.+)'$", hook, re.M).group(1)

            def blocked(name):
                return bool(re.search(files, name)) and not re.search(exclude, name)

            for name in self.BLOCKED:
                self.assertTrue(blocked(name), f"engellenmeli: {name}")
            for name in self.ALLOWED:
                self.assertFalse(blocked(name), f"engellenmemeli: {name}")


class VersionPinTest(unittest.TestCase):
    def test_dependabot_does_not_bump_the_toolkit_alone(self):
        # Dependabot yalnızca `uses:` satırını değiştirir; toolkit-ref eskide kalırdı
        actions = read("template", "project", ".github", "dependabot.yml.jinja").split("{%- if 'python'")[0]
        self.assertRegex(actions, r'ignore:\n(\s*#.*\n)*\s+- dependency-name: "\{\{ github_owner \}\}/security-toolkit\*"')

    def test_example_matches_the_template_default(self):
        default = re.search(r"^toolkit_ref:.*?^\s+default: (\S+)$", read("copier.yml"), re.M | re.S).group(1)
        example = read("examples", "security.yml")
        self.assertEqual(re.search(r"security-scan\.yml@(\S+)", example).group(1), default)
        self.assertEqual(re.search(r"toolkit-ref: (\S+)", example).group(1), default)


if __name__ == "__main__":
    unittest.main()
