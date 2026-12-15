"""Schemathesis: API sözleşme ve yetki testlerinin JUnit raporu."""
from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from .common import ToolSpec, finding


def parse_schemathesis(path: Path):
    """JUnit raporundaki başarısız kontroller; yetki kodları yüksek, diğerleri düşük derecelidir."""
    from schemathesis_report import AUTHZ_CODES
    root = ET.parse(path).getroot()
    for case in root.iter("testcase"):
        for failure in case.findall("failure"):
            for code in (failure.get("message") or "").split(", "):
                yield finding("schemathesis", code or "schemathesis", "high" if code in AUTHZ_CODES else "low",
                              f"{case.get('name')}: {AUTHZ_CODES.get(code, code)}", file=case.get("name") or "")


SPEC = ToolSpec("schemathesis", "schemathesis/*.xml", parse_schemathesis, multi=True, xml=True,
                read_errors=(ET.ParseError,))
