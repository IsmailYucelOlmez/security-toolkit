"""actionlint: GitHub Actions workflow'larının söz dizimi, expression, needs ve action input denetimi."""
from __future__ import annotations

import re
from pathlib import Path

from .common import ToolSpec, finding

DOCS_URL = "https://github.com/rhysd/actionlint/blob/main/docs/checks.md"
# actionlint "expression" türünde hem tip hatalarını hem güvenilmeyen girdiyi raporlar; ikincisi güvenlik sorunudur
UNTRUSTED_INPUT = "untrusted-input"
UNTRUSTED_MARKER = "is potentially untrusted"
# Yalnızca güvenlikle ilgili türler yükseltilir; geri kalanı workflow'u bozan hatalardır, açık değil
SEVERITY_BY_KIND = {
    "credentials": "high",
    UNTRUSTED_INPUT: "medium",
}
DEFAULT_SEVERITY = "low"
QUOTED_EXPRESSION = re.compile(r'^"([^"]+)"')
EXPRESSION_START = "${{"


def _indent(text: str) -> int:
    return len(text) - len(text.lstrip())


def _source_lines(target, path: str) -> list[str] | None:
    root = Path(target).resolve()
    source = (root / path).resolve()
    if not source.is_relative_to(root):  # rapordaki yol hedef dışını okutmasın
        return None
    try:
        text = source.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    # splitlines() form feed gibi karakterlerde de böler; YAML satır numarası yalnızca \n'e göre sayılır
    return [line.rstrip("\r") for line in text.split("\n")]


def _block_lines(lines: list[str], line: int) -> list[int]:
    """Raporlanan satır ve ona bağlı, daha içeride duran devam satırları (run: | bloğu)."""
    key_indent = _indent(lines[line - 1])
    block = [line]
    for number in range(line + 1, len(lines) + 1):
        text = lines[number - 1]
        if text.strip() and _indent(text) <= key_indent:
            break
        block.append(number)
    return block


def expression_line(lines: list[str] | None, line: int | None, message: str) -> int | None:
    """Çok satırlı run: bloğunda actionlint run: satırını gösterir; zizmor ifadenin kendi satırını. Aynı sorunun
    tek kayda inmesi için ifadenin geçtiği satır blok içinde aranır.

    actionlint aynı ifadeyi blokta bir kez raporlar: ilk geçtiği satır seçilir, sonrakiler yalnız zizmor'da kalır.
    İfade metni kaynakta aynen bulunamazsa (actionlint ifadeyi normalize eder, ör. commits[0] → commits.*) blokta tek
    ifade satırı varsa o seçilir; yoksa actionlint'in satırı kalır.
    """
    if not lines or not line or line > len(lines):
        return line
    block = [n for n in _block_lines(lines, line) if EXPRESSION_START in lines[n - 1]]
    quoted = QUOTED_EXPRESSION.match(message)
    matches = [n for n in block if quoted and quoted.group(1) in lines[n - 1]]
    if matches:
        return matches[0]
    return block[0] if len(block) == 1 else line


def actionlint_rule_id(item) -> str:
    kind = item.get("kind") or "actionlint"
    if kind == "expression" and UNTRUSTED_MARKER in item["message"]:
        return UNTRUSTED_INPUT
    return kind


def parse_actionlint(data, target):
    sources: dict[str, list[str] | None] = {}
    for item in data:
        rule_id = actionlint_rule_id(item)
        path = item["filepath"].replace("\\", "/")
        path = path[2:] if path.startswith("./") else path
        line = item.get("line")
        if rule_id == UNTRUSTED_INPUT:
            if path not in sources:
                sources[path] = _source_lines(target, path)
            line = expression_line(sources[path], line, item["message"])
        yield finding("actionlint", rule_id, SEVERITY_BY_KIND.get(rule_id, DEFAULT_SEVERITY), item["message"],
                      file=path, line=line, url=DOCS_URL)


SPEC = ToolSpec("actionlint", "actionlint.json", parse_actionlint, label="actionlint (GitHub Actions)", root=list)
