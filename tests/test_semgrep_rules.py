"""rules/semgrep kurallarının yapısal sözleşmesi. Kuralların davranışı `semgrep --test` ile sınanır."""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / "rules" / "semgrep"
SAMPLES = ROOT / "tests" / "semgrep"
JS_TS = {"javascript", "typescript"}
SEVERITY_FOR = {"ERROR": "high", "WARNING": "medium", "INFO": "info"}

sys.path.insert(0, str(ROOT / "scripts"))
from parsers.semgrep import parse_semgrep  # noqa: E402


def rules_in(path: Path) -> dict[str, dict]:
    """Kural kimliği → {languages, severity, metadata}. YAML okuyucu gerektirmez; dosyalar
    `- id:` / `languages: [...]` / `severity:` / tek satırlık `metadata: {...}` düzenindedir."""
    rules, current = {}, None
    for line in path.read_text(encoding="utf-8").splitlines():
        if m := re.match(r"^  - id: (\S+)$", line):
            current = rules.setdefault(m.group(1), {"languages": set(), "severity": "", "metadata": {}})
        elif current is None:
            continue
        elif m := re.match(r"^    languages: \[(.*)\]$", line):
            current["languages"] = {lang.strip() for lang in m.group(1).split(",")}
        elif m := re.match(r"^    severity: (\w+)$", line):
            current["severity"] = m.group(1)
        elif line.startswith("    metadata: {"):
            current["metadata"] = dict(re.findall(r"\b(confidence|impact): (\w+)", line))
    return rules


def local_rule_files() -> list[Path]:
    return sorted(RULES.glob("*.yml"))


class RuleFileTest(unittest.TestCase):
    def test_every_rule_file_is_parsed(self):
        # rules_in boş dönerse aşağıdaki testler hiçbir şey sınamadan geçer
        self.assertTrue(local_rule_files())
        for rule_file in local_rule_files():
            text = rule_file.read_text(encoding="utf-8")
            with self.subTest(file=rule_file.name):
                self.assertEqual(len(rules_in(rule_file)), len(re.findall(r"^\s*- id:", text, re.M)))


class NodeRulesTest(unittest.TestCase):
    def test_node_rules_only_touch_javascript_and_typescript(self):
        # Python/Flutter/.NET projelerinin taraması bu kurallarla değişmemeli
        rules = rules_in(RULES / "node-typescript.yml")
        self.assertTrue(rules)
        for rule, spec in rules.items():
            with self.subTest(rule=rule):
                self.assertTrue(spec["languages"] and spec["languages"] <= JS_TS, spec["languages"])


class RuleSeverityTest(unittest.TestCase):
    def test_reported_severity_follows_rule_severity(self):
        # parse_semgrep metadata.impact varsa dereceyi ondan alır; WARNING kuralında impact: HIGH
        # bulguyu high yapıp varsayılan --fail-on high eşiğini kırar
        for rule_file in local_rule_files():
            for rule, spec in rules_in(rule_file).items():
                with self.subTest(rule=rule):
                    result = {"check_id": rule, "path": "x", "start": {"line": 1},
                              "extra": {"severity": spec["severity"], "message": "", "metadata": spec["metadata"]}}
                    [found] = parse_semgrep({"results": [result]}, "")
                    self.assertEqual(found["severity"], SEVERITY_FOR[spec["severity"]])


class RuleSamplesTest(unittest.TestCase):
    def test_every_local_rule_has_positive_and_negative_sample(self):
        for rule_file in local_rule_files():
            samples = "\n".join(p.read_text(encoding="utf-8") for p in SAMPLES.glob(f"{rule_file.stem}.*"))
            for rule in rules_in(rule_file):
                # Tam ad: "node-ssrf" kuralı "node-ssrf-user-controlled-url" etiketiyle eşleşmesin
                name = rf"(?<![\w-]){re.escape(rule)}(?![\w-])"
                with self.subTest(rule=rule):
                    self.assertRegex(samples, rf"ruleid: [\w, -]*{name}", "pozitif örnek yok")
                    self.assertRegex(samples, rf"ok: [\w, -]*{name}", "negatif örnek yok")


if __name__ == "__main__":
    unittest.main()
