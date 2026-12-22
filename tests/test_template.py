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


class DeepScanConcurrencyTest(unittest.TestCase):
    def test_deep_scans_queue_instead_of_running_in_parallel(self):
        # İki derin tarama aynı staging'e aynı anda saldırı trafiği göndermemeli; çalışan tarama da yarıda kesilmemeli
        template = read("template", "project", ".github", "workflows",
                        "{% if deep_scan %}security-deep.yml{% endif %}.jinja")
        block = re.search(r"^concurrency:\n((?:\s+.*\n)+)", template, re.M)
        self.assertIsNotNone(block, "concurrency tanımlı olmalı")
        self.assertRegex(block.group(1), r"group: security-deep\n")
        self.assertIn("cancel-in-progress: false", block.group(1))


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
    LOCKS = ("requirements-tools", "requirements-deep", "requirements-strix", "requirements-dev")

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


class ReleaseGateTest(unittest.TestCase):
    # Etiket en son taşınır: önceki adımlardan biri kırılırsa latest/sürüm etiketi taranmamış ya da imzasız imaja gitmez
    PUBLISH = ("Duman testi", "Digest olarak yükle", "İmaj taraması", "Cosign ile imzala", "Build provenance", "SBOM",
               "SBOM attestation", "İmza ve attestation'ları doğrula", "Etiketle")
    PUBLISH_PATH = ("docker-publish.yml", "selftest.yml")

    def setUp(self):
        self.workflow = read(".github", "workflows", "docker-publish.yml")
        self.top, self.jobs = self.workflow.split("\njobs:\n", 1)
        self.build, self.release = self.jobs.split("\n  build:\n", 1)[1].split("\n  release:\n", 1)
        self.steps = {m.group(1): m.start() for m in re.finditer(r"(?m)^      - name: (.+)$", self.build)}

    def step(self, name):
        start = self.steps[name]
        later = [pos for pos in self.steps.values() if pos > start]
        return self.build[start:min(later, default=len(self.build))]

    def test_publish_waits_for_tests_and_self_scan(self):
        self.assertIn("workflow_call:", read(".github", "workflows", "selftest.yml"))
        self.assertRegex(self.jobs, r"(?m)^  selftest:\n    uses: \./\.github/workflows/selftest\.yml$")
        self.assertRegex(self.build.split("\n    steps:\n")[0], r"(?m)^    needs: selftest$")

    def test_only_main_and_version_tags_publish(self):
        self.assertIn("if: github.ref == 'refs/heads/main' || startsWith(github.ref, 'refs/tags/v')", self.build)

    def test_signing_permissions_are_scoped_to_the_publish_job(self):
        # Testler ve self-scan (projenin kodunu çalıştırır) OIDC token alamamalı
        code = lambda text: "\n".join(line.split("#")[0] for line in text.splitlines())  # noqa: E731
        self.assertNotRegex(code(self.top), r": write\b")
        self.assertNotIn("id-token", code(self.jobs.split("\n  build:\n")[0]))
        self.assertNotRegex(code(read(".github", "workflows", "selftest.yml")), r": write\b")
        self.assertEqual(self.workflow.count("id-token: write"), 1)

    def test_publish_steps_run_in_order(self):
        missing = [name for name in self.PUBLISH if name not in self.steps]
        self.assertEqual(missing, [])
        self.assertEqual([self.steps[name] for name in self.PUBLISH], sorted(self.steps[name] for name in self.PUBLISH))

    def test_only_the_last_step_moves_tags(self):
        # Etiketleri yalnızca imagetools create taşır; yükleme digest olarak yapılır
        upload = self.step("Digest olarak yükle")
        self.assertIn("push-by-digest=true", upload)
        self.assertNotRegex(upload, r"(?m)^\s+tags:")
        self.assertEqual(len(re.findall(r"steps\.meta\.outputs\.tags", self.build)), 1)
        self.assertIn("steps.meta.outputs.tags", self.step("Etiketle"))
        self.assertIn("imagetools create --prefer-index=false", self.step("Etiketle"))

    def test_image_scan_blocks_on_fixable_high_and_critical(self):
        scan = self.step("İmaj taraması")
        for flag in ('--severity "HIGH,CRITICAL"', "--ignore-unfixed", "--exit-code 1", '"$IMAGE@$DIGEST"'):
            self.assertIn(flag, scan)

    def test_image_gate_skips_only_third_party_binaries(self):
        # Debian ve Python paketleri yayını durdurur; yalnızca araç ikilileri ve .NET SDK kapı dışıdır
        scan = self.step("İmaj taraması")
        gate = scan[scan.index("--exit-code 1"):]
        self.assertIn("--ignorefile docker/trivyignore.yaml", gate)
        self.assertEqual(re.findall(r"--skip-(?:files|dirs) (\S+)", gate),
                         ["'opt/security-tools/bin/*'", "opt/security-tools/dotnet"])

    def test_image_gate_exceptions_expire(self):
        ignores = read("docker/trivyignore.yaml")
        ids = re.findall(r"(?m)^  - id: (\S+)", ignores)
        self.assertTrue(ids)
        self.assertEqual(len(re.findall(r"(?m)^    expired_at: \d{4}-\d{2}-\d{2}$", ignores)), len(ids))
        self.assertEqual(len(re.findall(r"(?m)^    statement: \S", ignores)), len(ids))

    def test_verification_pins_identity_and_predicates(self):
        verify = self.step("İmza ve attestation'ları doğrula")
        self.assertIn("docker-publish.yml@$GITHUB_REF", verify)
        self.assertEqual(verify.count('--signer-workflow "$REPO/.github/workflows/docker-publish.yml"'), 2)
        self.assertIn("--predicate-type https://cyclonedx.org/bom", verify)

    def test_debian_updates_do_not_come_from_the_layer_cache(self):
        # Önbellekten gelen apt katmanı yeni güvenlik düzeltmelerini almaz, imaj taraması da yayını durdurur
        dockerfile = read("docker", "Dockerfile")
        self.assertLess(dockerfile.index("ARG APT_REFRESH"), dockerfile.index("RUN apt-get update"))
        for step in ("Derle", "Digest olarak yükle"):   # ikisi aynı değeri kullanmazsa sınanan ve yüklenen imaj ayrışır
            self.assertIn("APT_REFRESH=${{ github.run_id }}-${{ github.run_attempt }}", self.step(step), step)

    def test_release_is_created_only_for_tags_after_the_image_is_published(self):
        self.assertRegex(self.release, r"(?m)^    needs: build$")
        self.assertIn("if: startsWith(github.ref, 'refs/tags/v')", self.release)
        self.assertIn("scripts/release_notes.py", self.release)
        self.assertIn("--verify-tag", self.release)

    def test_repo_write_permission_is_scoped_to_the_release_job(self):
        self.assertEqual(self.workflow.count("contents: write"), 1)
        self.assertIn("contents: write", self.release)
        self.assertNotIn("id-token", self.release)
        self.assertNotIn("packages: write", self.release)

    def test_readme_verifies_the_same_signer(self):
        readme = read("README.md")
        self.assertIn(r"/\.github/workflows/docker-publish\.yml@refs/(heads/main|tags/v.+)", readme)
        self.assertEqual(readme.count('--signer-workflow "$REPO/.github/workflows/docker-publish.yml"'), 2)

    def test_third_party_actions_are_pinned_to_a_commit(self):
        for name in self.PUBLISH_PATH:
            for action in re.findall(r"uses: ([^\s.][^\s]*)", read(".github", "workflows", name)):
                self.assertRegex(action, r"@[0-9a-f]{40}$", f"{name}: {action}")


class WorkflowLintTest(unittest.TestCase):
    PLATFORMS = ("linux_amd64.tar.gz", "linux_arm64.tar.gz", "darwin_amd64.tar.gz", "darwin_arm64.tar.gz",
                 "windows_amd64.zip")

    def test_selftest_lints_workflows_with_a_pinned_actionlint(self):
        selftest = read(".github", "workflows", "selftest.yml")
        self.assertIn("bash scripts/install-tools.sh --only actionlint", selftest)
        self.assertRegex(selftest, r"(?m)^\s+~/\.security-tools/bin/actionlint$")

    def test_actionlint_has_a_checksum_for_every_platform(self):
        rows = [line.split() for line in read("scripts", "tool-checksums.txt").splitlines()
                if line.startswith("actionlint ")]
        self.assertEqual(len({row[1] for row in rows}), 1)
        self.assertEqual(sorted(row[2].split("_", 2)[2] for row in rows), sorted(self.PLATFORMS))
        for row in rows:
            self.assertRegex(row[3], r"^[0-9a-f]{64}$")

    def test_default_install_includes_actionlint(self):
        # scan.sh workflow'ları actionlint ile de tarar; kurulmazsa tarama eksik sayılır
        default = re.search(r'(?m)^ONLY="([^"]+)"$', read("scripts", "install-tools.sh")).group(1)
        self.assertIn("actionlint", default.split(","))
        self.assertIn("actionlint -version", read("docker", "Dockerfile"))


def template_default_ref():
    return re.search(r"^toolkit_ref:.*?^\s+default: (\S+)$", read("copier.yml"), re.M | re.S).group(1)


if __name__ == "__main__":
    unittest.main()
