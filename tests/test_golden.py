"""summarize.py çıktılarının bayt düzeyinde değişmediğini sınar.

Beklenen çıktılar tests/golden/<senaryo>/ altındadır. Bilerek değişen bir çıktıyı yenilemek için:
    UPDATE_GOLDEN=1 python -m unittest discover tests -p test_golden.py
ve farkı commit'ten önce gözden geçirin.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests" / "fixtures"
GOLDEN = ROOT / "tests" / "golden"
OUTPUTS = ("findings.json", "findings.sarif", "summary.md")
FIXED_TIME = "2000-01-01T00:00:00+00:00"

ZAP = {"site": [{"@name": "https://s.test", "alerts": [
    {"pluginid": "40012", "riskcode": "3", "name": "XSS", "cweid": "79", "count": "2",
     "instances": [{"uri": "https://s.test/a"}]},
    {"pluginid": "10038", "riskcode": "1", "name": "CSP yok", "instances": []}]}]}
MOBSF = {"high": [{"title": "Stack canary", "description": "libapp.so", "section": "binary"},
                  {"title": "Yedeklenebilir", "section": "manifest"}],
         "warning": [{"title": "Açık ağ trafiği", "section": "network"}]}
JUNIT = ('<testsuites><testsuite><testcase name="GET /a"><failure message="ST402">x</failure>'
         '<failure message="ST101">y</failure></testcase></testsuite></testsuites>')
TRIVY_IMAGE = {"Results": [{"Target": "img (alpine)", "Vulnerabilities": [
    {"VulnerabilityID": "CVE-1", "PkgName": "openssl", "InstalledVersion": "1.0", "FixedVersion": "1.1",
     "Severity": "CRITICAL", "Title": "t"}]}]}
OSV_DENO = {"results": [{"source": {"path": "C:/gecici/package-lock.json"}, "packages": [
    {"package": {"name": "form-data", "version": "4.0.5"}, "vulnerabilities": [
        {"id": "GHSA-a", "aliases": ["CVE-2"], "database_specific": {"severity": "HIGH"},
         "affected": [{"package": {"name": "form-data"}, "ranges": [{"events": [
             {"introduced": "0"}, {"fixed": "2.5.6"}, {"introduced": "4.0.0"}, {"fixed": "4.0.6"}]}]}]}]}]}]}
OSV_UNRESOLVED = {"results": [{"source": {"path": "requirements.txt"}, "packages": [
    {"package": {"name": "python-multipart", "version": "0.0.9"},
     "vulnerabilities": [{"id": "GHSA-b", "aliases": ["CVE-3"], "database_specific": {"severity": "HIGH"}}]}]}]}
SEMGREP_ACTIONS = {"results": [
    {"check_id": "yaml.github-actions.security.run-shell-injection.run-shell-injection", "path": ".github/workflows/ci.yml",
     "start": {"line": 13}, "extra": {"severity": "ERROR", "message": "kabuk enjeksiyonu", "metadata": {}}},
    {"check_id": "yaml.github-actions.security.pull-request-target-code-checkout.pull-request-target-code-checkout",
     "path": ".github/workflows/ci.yml", "start": {"line": 9},
     "extra": {"severity": "WARNING", "message": "PR kodu checkout", "metadata": {}}},
    {"check_id": "yaml.github-actions.security.run-shell-injection.run-shell-injection", "path": ".github/workflows/ci.yml",
     "start": {"line": 15}, "extra": {"severity": "ERROR", "message": "kabuk enjeksiyonu", "metadata": {}}}],
    "errors": []}
# zizmor fixture'ıyla aynı satır düzeni: 3 tetikleyici, 9 checkout, 13 çok satırlı run içindeki enjeksiyon
ACTIONS_WORKFLOW = """name: ci
on:
  pull_request_target:
jobs:
  build:
    runs-on: ubuntu-latest
    needs: [lint]
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: |
          echo "${{ github.event.pull_request.title }}"
      - run: echo ${{ steps.missing.outputs.x }}
"""
# Bu workflow için gerçek actionlint 1.7.12 çıktısı; enjeksiyonu run: satırında (12) raporlar
ACTIONLINT_ACTIONS = [
    {"message": "job \"build\" needs job \"lint\" which does not exist in this workflow",
     "filepath": ".github/workflows/ci.yml", "line": 5, "column": 3, "kind": "job-needs",
     "snippet": "  build:\n  ^~~~~~", "end_column": 8},
    {"message": "\"github.event.pull_request.title\" is potentially untrusted. avoid using it directly in inline "
                "scripts. instead, pass it through an environment variable. see https://docs.github.com/en/actions/"
                "reference/security/secure-use#good-practices-for-mitigating-script-injection-attacks for more details",
     "filepath": ".github/workflows/ci.yml", "line": 12, "column": 24, "kind": "expression",
     "snippet": "      - run: |", "end_column": 24},
    {"message": "property \"missing\" is not defined in object type {}", "filepath": ".github/workflows/ci.yml",
     "line": 14, "column": 23, "kind": "expression",
     "snippet": "      - run: echo ${{ steps.missing.outputs.x }}\n                      ^~~~~~~~~~~~~~~~~~~~~~~",
     "end_column": 45},
]
ACTIONS_IGNORE = """- id: dependabot-cooldown
  tool: zizmor
  reason: bilinçli
  expires: 2999-01-01
- id: pull-request-target-code-checkout
  tool: semgrep
  reason: eski Semgrep kaydı
  expires: 2999-01-01
"""


def statuses(*rows):
    return "".join(f"{t}\t{s}\t{n}\n" for t, s, n in rows)


def inline_ignored_zizmor():
    """Gerçek zizmor çıktısına --no-ignores ile gelen yorumlu bir bulgu ekler."""
    data = json.loads((FIX / "zizmor.json").read_text(encoding="utf-8"))
    extra = json.loads(json.dumps(next(f for f in data if f["ident"] == "template-injection")))
    extra["ignored"] = True
    for loc in extra["locations"]:
        loc["concrete"]["location"]["start_point"]["row"] = 14
    return json.dumps(data + [extra])


SCENARIOS = {
    "fixtures": {"copy_fixtures": True, "fail_on": "high"},
    "fixtures-none": {"copy_fixtures": True, "fail_on": "none"},
    "deep": {"fail_on": "high", "files": {
        "zap.json": json.dumps(ZAP), "mobsf-scorecard.json": json.dumps(MOBSF),
        "schemathesis/junit.xml": JUNIT, "trivy-image.json": json.dumps(TRIVY_IMAGE),
        "_status.tsv": statuses(("zap", "ok", ""), ("mobsf", "ok", ""), ("trivy-image", "ok", "")),
        "_stacks.txt": "python\n"}},
    "deps-incomplete": {"fail_on": "medium", "files": {
        "osv.json": json.dumps(OSV_UNRESOLVED),
        "pip-audit-0.json": json.dumps({"dependencies": [{"name": "python-multipart", "version": "0.0.20", "vulns": []}]}),
        "pip-audit-0.source": "requirements.txt",
        # .source yok: dosya yolu raporun kendi kaynağından gelir; C:/ yolu Windows'ta mutlak, Linux'ta göreli
        # sayılır, ikisinde de aynı biçimde yazılmalı
        "osv-deno-0.json": json.dumps(OSV_DENO),
        "dotnet-0.json": (FIX / "dotnet-0.json").read_text(encoding="utf-8"),
        "sbom.cdx.json": "{}",
        "_status.tsv": statuses(("osv", "ok", ""), ("osv-deno", "ok", "1 npm paketi"), ("pip-audit", "ok", ""),
                                ("dotnet", "ok", ""), ("sbom", "ok", ""), ("trivy", "missing", "trivy kurulu değil"),
                                ("bandit", "partial", "")),
        "_stacks.txt": "python\nsupabase\ndotnet\n"}},
    "actions": {"fail_on": "high", "target_files": {".security-ignore.yml": ACTIONS_IGNORE,
                                                    ".github/workflows/ci.yml": ACTIONS_WORKFLOW}, "files": {
        "zizmor.json": inline_ignored_zizmor(), "semgrep.json": json.dumps(SEMGREP_ACTIONS),
        "actionlint.json": json.dumps(ACTIONLINT_ACTIONS),
        "_status.tsv": statuses(("semgrep", "ok", ""), ("zizmor", "ok", ""), ("actionlint", "ok", "")),
        "_stacks.txt": "cicd\n"}},
    "baseline": {"copy_fixtures": True, "fail_on": "medium", "baseline": True},
}


class GoldenOutputTest(unittest.TestCase):
    maxDiff = None

    def run_scenario(self, name, spec):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        reports, target = tmp / "reports", tmp / "target"
        target.mkdir()
        if spec.get("copy_fixtures"):
            shutil.copytree(FIX, reports)
            shutil.move(str(reports / "security-ignore.yml"), target / ".security-ignore.yml")
        else:
            reports.mkdir()
        for rel, text in spec.get("files", {}).items():
            (reports / rel).parent.mkdir(parents=True, exist_ok=True)
            (reports / rel).write_text(text, encoding="utf-8", newline="\n")
        for rel, text in spec.get("target_files", {}).items():
            (target / rel).parent.mkdir(parents=True, exist_ok=True)
            (target / rel).write_text(text, encoding="utf-8", newline="\n")
        args = ["--fail-on", spec["fail_on"]]
        if spec.get("baseline"):
            args += ["--baseline", str(GOLDEN / name / "baseline.json")]
        env = {k: v for k, v in os.environ.items() if k != "GITHUB_STEP_SUMMARY"}
        proc = subprocess.run([sys.executable, str(ROOT / "scripts" / "summarize.py"), "--reports", str(reports),
                               "--target", str(target), *args], capture_output=True, text=True, encoding="utf-8",
                              env={**env, "PYTHONUTF8": "1"})
        resolved = str(target.resolve())
        outputs = {"exit_code": f"{proc.returncode}\n"}
        for out in OUTPUTS:
            text = (reports / out).read_text(encoding="utf-8")
            if out == "findings.json":
                data = json.loads(text)
                data["generated_at"] = FIXED_TIME
                text = json.dumps(data, ensure_ascii=False, indent=2)
            for form in (json.dumps(resolved)[1:-1], resolved, resolved.replace("\\", "/")):
                text = text.replace(form, "<target>")
            outputs[out] = text
        return outputs

    def test_outputs_match_golden(self):
        update = os.environ.get("UPDATE_GOLDEN") == "1"
        for name, spec in SCENARIOS.items():
            with self.subTest(scenario=name):
                got = self.run_scenario(name, spec)
                folder = GOLDEN / name
                for out, text in got.items():
                    path = folder / out
                    if update:
                        folder.mkdir(parents=True, exist_ok=True)
                        path.write_text(text, encoding="utf-8", newline="\n")
                        continue
                    self.assertTrue(path.exists(), f"{path} yok; UPDATE_GOLDEN=1 ile üretin")
                    self.assertEqual(text, path.read_text(encoding="utf-8"), f"{name}/{out} değişti")


if __name__ == "__main__":
    unittest.main()
