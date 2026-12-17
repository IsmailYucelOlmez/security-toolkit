"""python3 -m unittest discover tests"""
import datetime as dt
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


def run(fail_on="high"):
    tmp = Path(tempfile.mkdtemp())
    reports, target = tmp / "reports", tmp / "target"
    shutil.copytree(FIX, reports)
    target.mkdir()
    shutil.move(str(reports / "security-ignore.yml"), target / ".security-ignore.yml")
    proc = subprocess.run([sys.executable, str(ROOT / "scripts" / "summarize.py"), "--reports", str(reports),
                           "--target", str(target), "--fail-on", fail_on], capture_output=True, text=True, encoding="utf-8")
    return proc, json.loads((reports / "findings.json").read_text()), reports


class SummarizeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proc, cls.data, cls.reports = run()

    def by(self, **kw):
        return [f for f in self.data["findings"] if all(f.get(k) == v for k, v in kw.items())]

    def test_exit_code_reflects_threshold(self):
        self.assertEqual(self.proc.returncode, 1, self.proc.stderr)
        self.assertEqual(run("none")[0].returncode, 0)

    def test_osv_and_pip_audit_deduplicated(self):
        osv_requests = self.by(tool="osv", package="requests")
        self.assertEqual(len(osv_requests), 1)
        self.assertIn("pip-audit", osv_requests[0]["also_found_by"])
        self.assertEqual(osv_requests[0]["severity"], "critical")  # 9.8 CVSS
        # osv'de olmayan açık pip-audit kaydı olarak kalır
        self.assertEqual(len(self.by(tool="pip-audit", package="requests")), 1)

    def test_grouped_fix_version(self):
        self.assertEqual(self.by(tool="osv", package="requests")[0]["fixed_version"], "2.31.0")

    def test_ignores(self):
        ignored_ids = {f["rule_id"] for f in self.data["ignored"]}
        self.assertIn("B403", ignored_ids)
        self.assertFalse(self.by(package="pyyaml"), "CVE-2020-14343 bastırılmalıydı")
        self.assertTrue(self.by(rule_id="rules.semgrep.fastapi-debug-enabled"), "süresi dolan bastırma uygulanmamalı")

    def test_low_confidence_downgrade(self):
        self.assertEqual(self.by(rule_id="B602")[0]["severity"], "medium")

    def test_all_tools_parsed(self):
        self.assertEqual({f["tool"] for f in self.data["findings"]},
                         {"gitleaks", "osv", "pip-audit", "bandit", "semgrep", "trivy", "dotnet", "zizmor"})

    def test_zizmor_findings(self):
        injection = self.by(tool="zizmor", rule_id="template-injection")
        self.assertEqual([(f["file"], f["line"], f["severity"]) for f in injection],
                         [(".github/workflows/ci.yml", 13, "high")])
        # Düşük güvenli bulgu bir derece düşer
        self.assertEqual(self.by(tool="zizmor", rule_id="artipacked")[0]["severity"], "low")

    def test_sarif_shape(self):
        sarif = json.loads((self.reports / "findings.sarif").read_text())
        self.assertEqual(sarif["version"], "2.1.0")
        for r in sarif["runs"]:
            for rule in r["tool"]["driver"]["rules"]:
                self.assertIn("security-severity", rule["properties"])


class ParserDetailsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, str(ROOT / "scripts"))
        import summarize
        cls.s = summarize

    def osv_report(self):
        vuln = {"id": "GHSA-a", "affected": [{"package": {"name": "form-data"}, "ranges": [{"events": [
            {"introduced": "0"}, {"fixed": "2.5.6"}, {"introduced": "3.0.0"}, {"fixed": "3.0.5"},
            {"introduced": "4.0.0"}, {"fixed": "4.0.6"}]}]}]}
        return {"results": [{"source": {"path": "C:/gecici/package-lock.json"}, "packages": [
            {"package": {"name": "form-data", "version": "4.0.5"}, "vulnerabilities": [vuln]}]}]}

    def zizmor_report(self, path):
        loc = lambda kind, row: {"symbolic": {"key": {"Local": {"verbatim_path": path}}, "annotation": "a", "kind": kind},
                                 "concrete": {"location": {"start_point": {"row": row}}}}
        return [{"ident": "template-injection", "desc": "d", "url": "u", "ignored": False,
                 "determinations": {"severity": "High", "confidence": "High"},
                 "locations": [loc("Hidden", 3), loc("Primary", 12)]},
                {"ident": "dangerous-triggers", "desc": "d", "url": "u", "ignored": True,
                 "determinations": {"severity": "High", "confidence": "Medium"}, "locations": [loc("Primary", 1)]}]

    def test_zizmor_uses_primary_location_and_marks_inline_ignores(self):
        found = list(self.s.parse_zizmor(self.zizmor_report("./.github/workflows/ci.yml"), Path(".")))
        self.assertEqual([(f["rule_id"], f["file"], f["line"], bool(f.get("inline_ignore"))) for f in found],
                         [("template-injection", ".github/workflows/ci.yml", 13, False),
                          ("dangerous-triggers", ".github/workflows/ci.yml", 2, True)])
        # Yorumla gizlenen bulgu düşmez, bastırılanlar listesine gider
        self.assertTrue(self.s.is_ignored(found[1], []))

    def test_zizmor_windows_path_and_missing_primary(self):
        report = self.zizmor_report(".\\.github\\workflows\\ci.yml")
        report[0]["locations"] = report[0]["locations"][:1]  # Primary yok: ilk konum kullanılır
        found = next(self.s.parse_zizmor(report, Path(".")))
        self.assertEqual((found["file"], found["line"]), (".github/workflows/ci.yml", 4))

    def test_inline_ignored_zizmor_does_not_absorb_semgrep(self):
        f = self.s.finding
        z = {**f("zizmor", "template-injection", "high", "z", file="w.yml", line=13), "inline_ignore": "yorum"}
        sg = f("semgrep", "x.run-shell-injection", "high", "s", file="w.yml", line=13)
        out = self.s.merge_semgrep_into_zizmor(self.s.dedupe([z, sg]))
        self.assertEqual(sorted(x["tool"] for x in out), ["semgrep", "zizmor"])

    def test_semgrep_suppression_still_applies_after_merge(self):
        f = self.s.finding
        z = f("zizmor", "template-injection", "high", "z", file="w.yml", line=13)
        sg = f("semgrep", "yaml.github-actions.security.run-shell-injection.run-shell-injection", "high", "s",
               file="w.yml", line=13)
        merged = self.s.merge_semgrep_into_zizmor(self.s.dedupe([z, sg]))[0]
        ignore = {"id": "run-shell-injection", "tool": "semgrep", "path": "w.yml", "reason": "r"}
        self.assertEqual(self.s.is_ignored(merged, [ignore]), "r")
        self.assertIsNone(self.s.is_ignored(merged, [{**ignore, "tool": "bandit"}]))

    def test_semgrep_github_actions_findings_merge_into_zizmor(self):
        f = self.s.finding
        z = [f("zizmor", "template-injection", "medium", "z", file="w.yml", line=13),
             f("zizmor", "dangerous-triggers", "high", "z", file="w.yml", line=3)]
        sg = [f("semgrep", "yaml.github-actions.security.run-shell-injection.run-shell-injection", "high", "s",
                file="w.yml", line=13),
              f("semgrep", "x.run-shell-injection", "high", "s", file="w.yml", line=20),
              f("semgrep", "x.pull-request-target-code-checkout", "medium", "s", file="w.yml", line=9)]
        out = self.s.merge_semgrep_into_zizmor(self.s.dedupe(z + sg))
        merged = {x["rule_id"]: x for x in out if x["tool"] == "zizmor"}
        self.assertEqual((merged["template-injection"]["severity"], merged["template-injection"]["also_found_by"]),
                         ("high", ["semgrep"]))
        self.assertEqual(merged["dangerous-triggers"]["also_found_by"], ["semgrep"])
        # Başka satırdaki enjeksiyon zizmor'da yoksa Semgrep kaydı kalır
        self.assertEqual([(x["tool"], x["line"]) for x in out if x["tool"] == "semgrep"], [("semgrep", 20)])

    UNTRUSTED = ('"github.event.pull_request.title" is potentially untrusted. avoid using it directly in inline '
                 "scripts.")

    def actionlint_report(self, line, kind="expression", message=UNTRUSTED, path=".github/workflows/ci.yml"):
        return [{"message": message, "filepath": path, "line": line, "column": 1, "kind": kind}]

    def workflow_target(self, text):
        target = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, target, ignore_errors=True)
        (target / ".github" / "workflows").mkdir(parents=True)
        (target / ".github" / "workflows" / "ci.yml").write_text(text, encoding="utf-8")
        return target

    def test_actionlint_rule_ids_and_severities(self):
        report = (self.actionlint_report(4)
                  + self.actionlint_report(5, message='property "x" is not defined in object type {}')
                  + self.actionlint_report(6, kind="credentials", message='"password" section ... directly')
                  + self.actionlint_report(7, kind="job-needs", message="job needs missing job",
                                           path=".\\.github\\workflows\\ci.yml"))
        found = list(self.s.parse_actionlint(report, Path(".")))
        self.assertEqual([(f["rule_id"], f["severity"], f["file"]) for f in found],
                         [("untrusted-input", "medium", ".github/workflows/ci.yml"),
                          ("expression", "low", ".github/workflows/ci.yml"),
                          ("credentials", "high", ".github/workflows/ci.yml"),
                          ("job-needs", "low", ".github/workflows/ci.yml")])

    def test_actionlint_untrusted_input_points_at_the_expression_line(self):
        # Çok satırlı run: bloğunda actionlint run: satırını raporlar; zizmor ise ifadenin satırını
        target = self.workflow_target(
            "on: pull_request_target\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - run: |\n          echo hi\n          echo \"${{ github.event.pull_request.title }}\"\n"
            "      - run: echo \"${{ github.event.pull_request.title }}\"\n")
        lines = [f["line"] for f in self.s.parse_actionlint(self.actionlint_report(6) + self.actionlint_report(9),
                                                            target)]
        self.assertEqual(lines, [8, 9])

    def test_actionlint_normalized_expression_and_odd_line_breaks(self):
        # actionlint commits[0]'ı commits.* diye yazar; blokta tek ifade varsa o satır seçilir.
        # Form feed satır sayılmaz: YAML yalnızca \n'e göre numaralar.
        target = self.workflow_target(
            "on: push\njobs:\n  b:\n    steps:\n      - run: |\n          echo \"a\x0cb\"\n"
            "          echo \"${{ github.event.commits[0].message }}\"\n")
        message = '"github.event.commits.*.message" is potentially untrusted.'
        found = next(self.s.parse_actionlint(self.actionlint_report(5, message=message), target))
        self.assertEqual(found["line"], 7)

    def test_actionlint_line_kept_when_expression_or_file_is_not_found(self):
        target = self.workflow_target("on: push\njobs:\n  b:\n    steps:\n      - run: |\n          echo hi\n"
                                      "      - run: echo \"${{ github.event.pull_request.title }}\"\n")
        # İfade başka adımda: bloğun dışına taşılmaz
        self.assertEqual(next(self.s.parse_actionlint(self.actionlint_report(5), target))["line"], 5)
        self.assertEqual(next(self.s.parse_actionlint(self.actionlint_report(5, path="yok.yml"), target))["line"], 5)
        # Hedef dışını gösteren yol okunmaz
        outside = self.actionlint_report(5, path="../" + target.name + "-disari.yml")
        self.assertEqual(next(self.s.parse_actionlint(outside, target))["line"], 5)

    def test_actionlint_findings_merge_into_zizmor(self):
        f = self.s.finding
        z = [f("zizmor", "template-injection", "high", "z", file="w.yml", line=13),
             f("zizmor", "hardcoded-container-credentials", "high", "z", file="w.yml", line=27)]
        al = [f("actionlint", "untrusted-input", "medium", "a", file="w.yml", line=13),
              f("actionlint", "untrusted-input", "medium", "a", file="w.yml", line=20),
              f("actionlint", "credentials", "high", "a", file="w.yml", line=29),
              f("actionlint", "job-needs", "low", "a", file="w.yml", line=5)]
        out = self.s.merge_actionlint_into_zizmor(self.s.dedupe(z + al))
        merged = {x["rule_id"]: x for x in out if x["tool"] == "zizmor"}
        self.assertEqual(merged["template-injection"]["also_found_by"], ["actionlint"])
        self.assertEqual(merged["template-injection"]["severity"], "high")
        self.assertEqual(merged["hardcoded-container-credentials"]["also_found_by"], ["actionlint"])
        self.assertNotIn("also_rule_ids", merged["template-injection"])
        # zizmor'un bulmadığı satırdaki enjeksiyon ve zizmor'da karşılığı olmayan denetim kalır
        self.assertEqual([(x["rule_id"], x["line"]) for x in out if x["tool"] == "actionlint"],
                         [("untrusted-input", 20), ("job-needs", 5)])

    def test_inline_ignored_zizmor_does_not_absorb_actionlint(self):
        f = self.s.finding
        z = {**f("zizmor", "template-injection", "high", "z", file="w.yml", line=13), "inline_ignore": "yorum"}
        al = f("actionlint", "untrusted-input", "medium", "a", file="w.yml", line=13)
        out = self.s.merge_actionlint_into_zizmor(self.s.dedupe([z, al]))
        self.assertEqual(sorted(x["tool"] for x in out), ["actionlint", "zizmor"])

    def test_fix_version_comes_from_the_installed_branch(self):
        found = list(self.s.parse_osv(self.osv_report(), Path("."), "supabase/functions/deno.lock"))
        grouped = self.s.group_by_package(self.s.dedupe(found))
        self.assertEqual(grouped[0]["fixed_version"], "4.0.6")
        self.assertEqual(grouped[0]["file"], "supabase/functions/deno.lock")

    def test_nested_semgrep_matches_on_one_line_collapse(self):
        make = lambda title, line: self.s.finding("semgrep", "r", "low", title, file="a.ts", line=line)
        out = self.s.dedupe([make("s", 3), make("s.replaceAll()", 3), make("s", 4)])
        self.assertEqual([f["line"] for f in out], [3, 4])

    def test_gitleaks_matches_on_one_line_stay_separate(self):
        make = lambda: self.s.finding("gitleaks", "r", "critical", "t", file="a.ts", line=3)
        self.assertEqual(len(self.s.dedupe([make(), make()])), 2)

    def test_partial_parse_note(self):
        target = Path(".").resolve()
        note = self.s.semgrep_partial_note({"errors": [{"path": str(target / "a.yml")}, {"path": str(target / "a.yml")},
                                                       {"message": "yolsuz"}]}, target)
        self.assertEqual(note, "1 dosya kısmen ayrıştırılamadı: a.yml")
        self.assertEqual(self.s.semgrep_partial_note({"errors": []}, target), "")


class UnresolvedOsvTest(unittest.TestCase):
    """OSV `>=0.0.9` için 0.0.9'u, pip-audit gerçekten kurulacak sürümü görür."""

    def summarize(self, osv_version="0.0.9", audit=None):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        (tmp / "osv.json").write_text(json.dumps({"results": [{
            "source": {"path": "requirements.txt"},
            "packages": [{"package": {"name": "python-multipart", "version": osv_version},
                          "vulnerabilities": [{"id": "GHSA-a", "aliases": ["CVE-1"], "database_specific": {"severity": "HIGH"}}]}],
        }]}))
        if audit is not None:
            (tmp / "pip-audit-0.json").write_text(json.dumps({"dependencies": audit}))
            (tmp / "pip-audit-0.source").write_text("requirements.txt")
        proc = subprocess.run([sys.executable, str(ROOT / "scripts" / "summarize.py"), "--reports", str(tmp),
                               "--target", str(tmp)], capture_output=True, text=True, encoding="utf-8",
                              env={**os.environ, "PYTHONUTF8": "1"})
        return proc, json.loads((tmp / "findings.json").read_text(encoding="utf-8"))

    def test_other_resolved_version_drops_finding(self):
        proc, data = self.summarize(audit=[{"name": "python_multipart", "version": "0.0.33", "vulns": []}])
        self.assertEqual(proc.returncode, 0, proc.stdout)
        self.assertEqual(data["findings"], [])
        self.assertEqual(len(data["unresolved_osv"]), 1)
        self.assertIn("1 OSV bulgusu atlandı", proc.stdout)

    def test_pinned_version_keeps_finding(self):
        proc, data = self.summarize(audit=[{"name": "python-multipart", "version": "0.0.9", "vulns": []}])
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(data["unresolved_osv"], [])
        self.assertEqual(data["findings"][0]["severity"], "high")

    def test_without_pip_audit_keeps_finding(self):
        proc, data = self.summarize()
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(len(data["findings"]), 1)

    def test_vulnerability_in_resolved_version_keeps_osv_severity(self):
        vuln = {"id": "PYSEC-1", "aliases": ["CVE-1"], "fix_versions": ["0.0.40"]}
        proc, data = self.summarize(audit=[{"name": "python-multipart", "version": "0.0.33", "vulns": [vuln]}])
        self.assertEqual(proc.returncode, 1)
        found = data["findings"][0]
        self.assertEqual((found["tool"], found["version"], found["severity"]), ("pip-audit", "0.0.33", "high"))


class IncompleteScanTest(unittest.TestCase):
    """Çalışmayan tarama hiçbir zaman temiz sonuç gibi görünmemeli."""

    def summarize(self, statuses=None, files=None, *args):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        if statuses is not None:
            (tmp / "_status.tsv").write_text("".join(f"{t}\t{s}\t\n" for t, s in statuses), encoding="utf-8")
        for name, text in (files or {}).items():
            (tmp / name).write_text(text, encoding="utf-8")
        proc = subprocess.run([sys.executable, str(ROOT / "scripts" / "summarize.py"), "--reports", str(tmp),
                               "--target", str(tmp), *args], capture_output=True, text=True, encoding="utf-8",
                              env={**os.environ, "PYTHONUTF8": "1"})
        data = json.loads((tmp / "findings.json").read_text(encoding="utf-8")) if (tmp / "findings.json").exists() else None
        return proc, data

    def assert_incomplete(self, proc, data):
        self.assertEqual(proc.returncode, 3, proc.stdout + proc.stderr)
        self.assertFalse(data["complete"])
        self.assertNotIn("Bulgu yok", proc.stdout)
        self.assertNotIn("Eşik aşılmadı", proc.stdout)

    def test_all_ok_is_clean(self):
        proc, data = self.summarize([("gitleaks", "ok")], {"gitleaks.json": "[]"})
        self.assertEqual(proc.returncode, 0, proc.stdout)
        self.assertTrue(data["complete"])
        self.assertIn("Bulgu yok", proc.stdout)

    def test_missing_error_and_partial_are_incomplete(self):
        for st in ("missing", "error", "partial"):
            with self.subTest(st):
                self.assert_incomplete(*self.summarize([("semgrep", st)], {"semgrep.json": '{"results": []}'}))

    def test_legit_skip_is_clean(self):
        proc, data = self.summarize([("gitleaks", "ok"), ("osv", "skipped")], {"gitleaks.json": "[]"})
        self.assertEqual(proc.returncode, 0, proc.stdout)
        self.assertTrue(data["complete"])

    def test_no_tool_ran_is_incomplete(self):
        self.assert_incomplete(*self.summarize([]))

    def test_truncated_report_is_incomplete(self):
        proc, data = self.summarize([("gitleaks", "ok")], {"gitleaks.json": '[{"RuleID": "a"'})
        self.assert_incomplete(proc, data)
        self.assertEqual(data["tools"][0]["status"], "error")

    def test_empty_or_changed_report_is_incomplete(self):
        for text in ("", '{"sonuclar": []}', '["beklenmeyen"]'):
            with self.subTest(text):
                self.assert_incomplete(*self.summarize([("semgrep", "ok")], {"semgrep.json": text}))

    def test_report_missing_for_ok_tool_is_incomplete(self):
        self.assert_incomplete(*self.summarize([("bandit", "ok")]))

    def test_unexpected_entry_does_not_crash(self):
        self.assert_incomplete(*self.summarize([("gitleaks", "ok")], {"gitleaks.json": '["beklenmeyen"]'}))

    def test_corrupt_report_without_status_file_is_incomplete(self):
        self.assert_incomplete(*self.summarize(None, {"osv.json": "{"}))

    def test_incomplete_outranks_threshold_but_keeps_findings(self):
        leak = '[{"RuleID": "a", "File": "x", "StartLine": 1}]'
        proc, data = self.summarize([("gitleaks", "ok"), ("semgrep", "missing")], {"gitleaks.json": leak})
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(len(data["findings"]), 1)
        self.assertIn("Eşik aşıldı", proc.stdout)

    def test_supabase_role_sets_severity(self):
        leaks = json.dumps([{"RuleID": "jwt", "File": "a.html", "StartLine": 1, "SupabaseRole": "anon"},
                            {"RuleID": "jwt", "File": "b.env", "StartLine": 1, "SupabaseRole": "service_role"},
                            {"RuleID": "jwt", "File": "c.ts", "StartLine": 1}])
        proc, data = self.summarize([("gitleaks", "ok")], {"gitleaks.json": leaks})
        by_file = {f["file"]: f for f in data["findings"]}
        self.assertEqual(by_file["a.html"]["severity"], "low")
        self.assertEqual(by_file["b.env"]["severity"], "critical")
        self.assertIn("service_role", by_file["b.env"]["title"])
        self.assertEqual(by_file["c.ts"]["severity"], "critical")
        self.assertEqual(proc.returncode, 1)

    def test_allow_incomplete_exits_by_threshold_but_still_warns(self):
        proc, data = self.summarize([("semgrep", "missing")], None, "--allow-incomplete")
        self.assertEqual(proc.returncode, 0)
        self.assertFalse(data["complete"])
        self.assertIn("Tarama eksik", proc.stdout)
        leak = '[{"RuleID": "a", "File": "x", "StartLine": 1}]'
        proc, _ = self.summarize([("gitleaks", "ok"), ("semgrep", "missing")], {"gitleaks.json": leak}, "--allow-incomplete")
        self.assertEqual(proc.returncode, 1)

    def test_fail_on_none_reports_without_failing(self):
        proc, data = self.summarize([("semgrep", "missing")], None, "--fail-on", "none")
        self.assertEqual(proc.returncode, 0)
        self.assertFalse(data["complete"])
        self.assertIn("Tarama eksik", proc.stdout)

    def test_crash_is_not_threshold_exit(self):
        proc, _ = self.summarize([("gitleaks", "ok")], {"gitleaks.json": "[]", ".security-ignore.yml": "- id: [kapanmamis\n"})
        self.assertNotEqual(proc.returncode, 1, proc.stderr)


class BaselineTest(unittest.TestCase):
    def rule(self, line, message="m"):
        return {"check_id": "r", "path": "a.py", "start": {"line": line}, "extra": {"severity": "ERROR", "message": message}}

    def summarize(self, results, baseline=None):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        (tmp / "semgrep.json").write_text(json.dumps({"results": results}), encoding="utf-8")
        args = ["--baseline", str(baseline)] if baseline else []
        proc = subprocess.run([sys.executable, str(ROOT / "scripts" / "summarize.py"), "--reports", str(tmp),
                               "--target", str(tmp), *args], capture_output=True, text=True, encoding="utf-8")
        keep = Path(tempfile.mkdtemp()) / "findings.json"
        self.addCleanup(shutil.rmtree, keep.parent, ignore_errors=True)
        keep.write_text((tmp / "findings.json").read_text(encoding="utf-8"), encoding="utf-8")
        sarif = json.loads((tmp / "findings.sarif").read_text(encoding="utf-8"))
        return proc, json.loads(keep.read_text(encoding="utf-8")), keep, sarif

    def test_existing_finding_does_not_fail_even_if_line_moved(self):
        _, _, base, _ = self.summarize([self.rule(1)])
        proc, data, _, _ = self.summarize([self.rule(50)], base)
        self.assertEqual(proc.returncode, 0, proc.stdout)
        self.assertTrue(data["baseline"])
        self.assertFalse(data["findings"][0]["new"])

    def test_new_finding_fails(self):
        _, _, base, _ = self.summarize([self.rule(1)])
        proc, data, _, _ = self.summarize([self.rule(1), self.rule(9, "baska")], base)
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(sum(f["new"] for f in data["findings"]), 1)
        self.assertIn("1 yeni", proc.stdout)
        self.assertIn("🆕", proc.stdout)

    def test_second_occurrence_of_same_rule_is_new(self):
        _, _, base, _ = self.summarize([self.rule(1)])
        proc, _, _, _ = self.summarize([self.rule(1), self.rule(2)], base)
        self.assertEqual(proc.returncode, 1)

    def test_unreadable_baseline_counts_everything_as_new(self):
        missing = Path(tempfile.gettempdir()) / "yok-security-toolkit.json"
        proc, data, _, _ = self.summarize([self.rule(1)], missing)
        self.assertEqual(proc.returncode, 1)
        self.assertFalse(data["baseline"])

    def test_sarif_has_partial_fingerprints(self):
        _, data, _, sarif = self.summarize([self.rule(1)])
        result = sarif["runs"][0]["results"][0]
        self.assertEqual(result["partialFingerprints"]["securityToolkit/v1"], data["findings"][0]["fingerprint"])


class DeepReportTest(unittest.TestCase):
    def summarize(self, files):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        for name, text in files.items():
            path = tmp / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        proc = subprocess.run([sys.executable, str(ROOT / "scripts" / "summarize.py"), "--reports", str(tmp),
                               "--target", str(tmp), "--fail-on", "high"], capture_output=True, text=True, encoding="utf-8")
        return proc, json.loads((tmp / "findings.json").read_text(encoding="utf-8"))

    def test_zap_schemathesis_and_mobsf_share_the_schema(self):
        proc, data = self.summarize({
            "zap.json": json.dumps({"site": [{"@name": "https://s.test", "alerts": [
                {"pluginid": "40012", "riskcode": "3", "name": "XSS", "cweid": "79", "count": "2",
                 "instances": [{"uri": "https://s.test/a"}]}]}]}),
            "mobsf-scorecard.json": json.dumps({"high": [
                {"title": "Stack canary", "description": "libapp.so", "section": "binary"},
                {"title": "Yedeklenebilir", "section": "manifest"}]}),
            "schemathesis/junit.xml": '<testsuites><testsuite><testcase name="GET /a">'
                                      '<failure message="ST402">x</failure><failure message="ST101">y</failure>'
                                      '</testcase></testsuite></testsuites>',
        })
        self.assertEqual(proc.returncode, 1, proc.stderr)
        got = {(f["tool"], f["severity"]) for f in data["findings"]}
        self.assertEqual(got, {("zap", "high"), ("mobsf", "high"), ("schemathesis", "high"), ("schemathesis", "low")})
        self.assertNotIn("Stack canary", proc.stdout)

    def test_corrupt_junit_is_incomplete(self):
        proc, data = self.summarize({"schemathesis/junit.xml": "<testsuites"})
        self.assertEqual(proc.returncode, 3, proc.stderr)
        self.assertFalse(data["complete"])

    def test_trivy_image_vulnerabilities(self):
        proc, data = self.summarize({"trivy-image.json": json.dumps({"Results": [{"Target": "img (alpine)", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-1", "PkgName": "openssl", "InstalledVersion": "1.0", "FixedVersion": "1.1",
             "Severity": "CRITICAL", "Title": "t"}]}]})})
        self.assertEqual(proc.returncode, 1)
        self.assertEqual((data["findings"][0]["severity"], data["findings"][0]["fixed_version"]), ("critical", "1.1"))

    def test_sbom_without_format_is_incomplete(self):
        proc, _ = self.summarize({"sbom.cdx.json": "{}"})
        self.assertEqual(proc.returncode, 3)


class SarifRunsTest(unittest.TestCase):
    """Code Scanning bir aracın uyarılarını ancak o araç için run yüklenirse kapatır."""

    def runs(self, statuses, files=None):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        (tmp / "_status.tsv").write_text("".join(f"{t}\t{s}\t\n" for t, s in statuses), encoding="utf-8")
        for name, text in (files or {}).items():
            (tmp / name).write_text(text, encoding="utf-8")
        subprocess.run([sys.executable, str(ROOT / "scripts" / "summarize.py"), "--reports", str(tmp),
                        "--target", str(tmp), "--fail-on", "none"], capture_output=True,
                       env={**os.environ, "PYTHONUTF8": "1"})
        sarif = json.loads((tmp / "findings.sarif").read_text(encoding="utf-8"))
        return {r["tool"]["driver"]["name"]: r["results"] for r in sarif["runs"]}

    def test_clean_tool_gets_an_empty_run(self):
        runs = self.runs([("gitleaks", "ok"), ("bandit", "ok")],
                         {"gitleaks.json": "[]", "bandit.json": '{"results": []}'})
        self.assertEqual(runs, {"gitleaks": [], "bandit": []})

    def test_tool_that_did_not_finish_gets_no_run(self):
        for st in ("missing", "error", "partial", "skipped"):
            self.assertNotIn("bandit", self.runs([("gitleaks", "ok"), ("bandit", st)], {"gitleaks.json": "[]"}), st)

    def test_unreadable_report_gets_no_run(self):
        self.assertNotIn("bandit", self.runs([("bandit", "ok")], {"bandit.json": "{bozuk"}))

    def test_deno_lock_reports_under_osv(self):
        empty = {"osv-deno-0.json": '{"results": []}'}
        self.assertEqual(self.runs([("osv", "skipped"), ("osv-deno", "ok")], empty), {"osv": []})
        # Ana OSV taraması başarısızsa boş run, onun uyarılarını yanlışlıkla kapatırdı
        self.assertEqual(self.runs([("osv", "error"), ("osv-deno", "ok")], empty), {})

    def test_sbom_is_not_an_alert_source(self):
        self.assertEqual(self.runs([("sbom", "ok")], {"sbom.cdx.json": '{"bomFormat": "CycloneDX"}'}), {})


class SuppressionTest(unittest.TestCase):
    RULE = {"check_id": "rules.semgrep.kural-a", "path": "a.py", "start": {"line": 1},
            "extra": {"severity": "ERROR", "message": "m", "metadata": {"cwe": ["CWE-489: debug"]}}}

    def summarize(self, ignore):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        (tmp / ".security-ignore.yml").write_text(ignore, encoding="utf-8")
        (tmp / "semgrep.json").write_text(json.dumps({"results": [self.RULE]}), encoding="utf-8")
        proc = subprocess.run([sys.executable, str(ROOT / "scripts" / "summarize.py"), "--reports", str(tmp),
                               "--target", str(tmp), "--fail-on", "none"], capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc, json.loads((tmp / "findings.json").read_text(encoding="utf-8"))

    def assert_not_applied(self, ignore, word):
        proc, data = self.summarize(ignore)
        self.assertEqual(len(data["findings"]), 1, "bulgu bastırılmamalı")
        self.assertEqual(data["suppression_issues"][0]["status"], "geçersiz")
        self.assertIn(word, proc.stdout)

    def test_invalid_date_does_not_suppress(self):
        self.assert_not_applied("- id: kural-a\n  reason: r\n  expires: 31-12-2099\n", "expires geçersiz")

    def test_reason_and_expires_required(self):
        self.assert_not_applied("- id: kural-a\n  expires: 2999-01-01\n", "reason zorunlu")
        self.assert_not_applied("- id: kural-a\n  reason: r\n", "expires zorunlu")

    def test_cwe_and_wildcard_rejected(self):
        self.assert_not_applied("- id: CWE-489\n  reason: r\n  expires: 2999-01-01\n", "CWE")
        self.assert_not_applied("- id: '*'\n  reason: r\n  expires: 2999-01-01\n", "joker")

    def test_bare_semgrep_rule_name_matches(self):
        _, data = self.summarize("- id: kural-a\n  reason: r\n  expires: 2999-01-01\n")
        self.assertEqual(data["findings"], [])
        self.assertEqual(data["suppression_issues"], [])

    def test_expired_is_reported(self):
        proc, data = self.summarize("- id: kural-a\n  reason: r\n  expires: 2000-01-01\n")
        self.assertEqual(len(data["findings"]), 1)
        self.assertEqual(data["suppression_issues"][0]["status"], "süresi doldu")
        self.assertIn("süresi doldu", proc.stdout)

    def test_expiring_soon_warns_but_applies(self):
        soon = (dt.date.today() + dt.timedelta(days=10)).isoformat()
        _, data = self.summarize(f"- id: kural-a\n  reason: r\n  expires: {soon}\n")
        self.assertEqual(data["findings"], [])
        self.assertEqual(data["suppression_issues"][0]["status"], "süresi doluyor")


class MultiManifestTest(unittest.TestCase):
    def summarize(self, ignore=None):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        vuln = {"id": "GHSA-a", "aliases": ["CVE-1"], "database_specific": {"severity": "HIGH"}}
        (tmp / "osv.json").write_text(json.dumps({"results": [
            {"source": {"path": f"{s}/poetry.lock"},
             "packages": [{"package": {"name": "requests", "version": "2.0"}, "vulnerabilities": [vuln]}]}
            for s in ("svc-a", "svc-b")]}), encoding="utf-8")
        if ignore:
            (tmp / ".security-ignore.yml").write_text(ignore, encoding="utf-8")
        proc = subprocess.run([sys.executable, str(ROOT / "scripts" / "summarize.py"), "--reports", str(tmp),
                               "--target", str(tmp), "--fail-on", "none"], capture_output=True, text=True, encoding="utf-8")
        return proc, json.loads((tmp / "findings.json").read_text(encoding="utf-8")), tmp

    def test_same_cve_keeps_every_location(self):
        proc, data, tmp = self.summarize()
        self.assertEqual(len(data["findings"]), 1)
        self.assertEqual(data["findings"][0]["locations"], ["svc-a/poetry.lock", "svc-b/poetry.lock"])
        self.assertIn("svc-b/poetry.lock", proc.stdout)
        sarif = json.loads((tmp / "findings.sarif").read_text(encoding="utf-8"))
        uris = {l["physicalLocation"]["artifactLocation"]["uri"] for l in sarif["runs"][0]["results"][0]["locations"]}
        self.assertEqual(uris, {"svc-a/poetry.lock", "svc-b/poetry.lock"})

    def test_path_suppression_does_not_hide_other_location(self):
        ignore = "- id: CVE-1\n  path: svc-a/*\n  reason: r\n  expires: 2999-01-01\n"
        _, data, _ = self.summarize(ignore)
        self.assertEqual(len(data["findings"]), 1)
        _, data, _ = self.summarize(ignore.replace("svc-a/*", "svc-*"))
        self.assertEqual(data["findings"], [])


if __name__ == "__main__":
    unittest.main()
