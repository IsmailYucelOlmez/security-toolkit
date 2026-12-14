"""Workflow ve şablon dosyalarının güvenlik özellikleri."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRECOMMIT_FILES = (ROOT / "pre-commit" / ".pre-commit-config.yaml",
                   ROOT / "template" / "project" / ".pre-commit-config.yaml")
REUSABLE_WORKFLOWS = ("security-scan.yml", "deep-scan.yml")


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
        default = template_default_ref()
        example = read("examples", "security.yml")
        self.assertEqual(re.search(r"security-scan\.yml@(\S+)", example).group(1), default)
        self.assertEqual(re.search(r"toolkit-ref: (\S+)", example).group(1), default)

    def test_workflow_defaults_match_the_template_default(self):
        # Çağıran `@vX` ile sabitleyip toolkit-ref vermezse betikler aynı sürümden gelmeli, main'den değil
        for name in REUSABLE_WORKFLOWS:
            workflow = read(".github", "workflows", name)
            default = re.search(r"^\s+toolkit-ref:\n(?:\s+\w+:.*\n)*?\s+default: (\S+)", workflow, re.M).group(1)
            self.assertEqual(default, template_default_ref(), name)

    def test_workflows_warn_on_branch_refs(self):
        validator = re.search(r"regex_search\('(.+?)'\)", read("copier.yml")).group(1).replace("\\\\", "\\")
        for name in REUSABLE_WORKFLOWS:
            workflow = read(".github", "workflows", name)
            self.assertIn("TOOLKIT_REF: ${{ inputs.toolkit-ref }}", workflow, name)
            self.assertIn(f'"$TOOLKIT_REF" =~ {validator}', workflow, name)


class ToolVersionDriftTest(unittest.TestCase):
    def test_precommit_gitleaks_matches_the_installed_binary(self):
        # Commit anında ve CI'da farklı gitleaks sürümü farklı kurallar demektir
        pinned = re.search(r"^gitleaks (\S+) ", read("scripts", "tool-checksums.txt"), re.M).group(1)
        for path in PRECOMMIT_FILES:
            config = path.read_text(encoding="utf-8")
            rev = re.search(r"gitleaks/gitleaks\n\s+rev: v(\S+)", config).group(1)
            self.assertEqual(rev, pinned, path.relative_to(ROOT))


class PythonLockTest(unittest.TestCase):
    LOCKS = ("requirements-tools", "requirements-deep", "requirements-strix")

    def test_every_locked_package_has_a_hash(self):
        for name in self.LOCKS:
            for block in re.split(r"\n(?=\S)", read("scripts", f"{name}.txt")):
                if block.startswith("#"):
                    continue
                self.assertIn("--hash=sha256:", block, f"{name}.txt: {block.splitlines()[0]}")

    def test_lock_matches_its_source(self):
        # Dependabot yalnızca birini güncellerse kurulan sürüm .in'dekinden farklı olurdu
        for name in self.LOCKS:
            locked = dict(re.findall(r"^([\w.-]+)(?:\[[^\]]*\])?==(\S+)", read("scripts", f"{name}.txt"), re.M))
            pins = re.findall(r"^([\w.-]+)(?:\[[^\]]*\])?==(\S+)", read("scripts", f"{name}.in"), re.M)
            self.assertTrue(pins, f"{name}.in")
            for package, version in pins:
                self.assertEqual(locked.get(package), version,
                                 f"{name}: {package} — scripts/update-python-locks.sh çalıştırın")


class InstallIntegrityTest(unittest.TestCase):
    def test_consumer_workflows_install_python_packages_with_hashes(self):
        # Projelerin secret'larıyla çalışan işler hash'siz paket kurmamalı
        for name in REUSABLE_WORKFLOWS:
            for line in read(".github", "workflows", name).splitlines():
                if "pip install" in line:
                    self.assertIn("--require-hashes", line, f"{name}: {line.strip()}")
                    self.assertIn("--only-binary=:all:", line, f"{name}: {line.strip()}")

    def test_dotnet_is_installed_from_a_verified_archive(self):
        installer = read("scripts", "install-tools.sh")
        self.assertNotIn("dot.net/v1/dotnet-install", installer)
        self.assertRegex(read("scripts", "tool-checksums.txt"), r"(?m)^dotnet-sdk \S+ \S+linux-x64\.tar\.gz [0-9a-f]{128}$")

    def test_flutter_version_is_pinned(self):
        workflow = read(".github", "workflows", "deep-scan.yml")
        default = re.search(r"^\s+flutter-version:\n(?:\s+\w+:.*\n)*?\s+default: \"(.*)\"", workflow, re.M).group(1)
        self.assertRegex(default, r"^\d+\.\d+\.\d+$")
        self.assertIn("flutter-version: ${{ inputs.flutter-version }}", workflow)

    def test_docker_image_does_not_run_as_root(self):
        users = re.findall(r"^USER (\S+)", read("docker", "Dockerfile"), re.M)
        self.assertTrue(users)
        self.assertNotIn(users[-1], ("root", "0"))


def template_default_ref():
    return re.search(r"^toolkit_ref:.*?^\s+default: (\S+)$", read("copier.yml"), re.M | re.S).group(1)


if __name__ == "__main__":
    unittest.main()
