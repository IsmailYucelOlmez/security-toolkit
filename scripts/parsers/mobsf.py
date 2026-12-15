"""MobSF: mobil uygulama skor kartı."""
from __future__ import annotations

from .common import ToolSpec, finding


def parse_mobsf(data, target):
    from mobsf_summary import flutter_false_positive
    for key, sev in (("high", "high"), ("warning", "medium")):
        for item in (data or {}).get(key, []):
            if not flutter_false_positive(item):
                title = str(item.get("title", ""))
                yield finding("mobsf", f"mobsf-{item.get('section', 'genel')}", sev, title, file=str(item.get("section", "")))


SPEC = ToolSpec("mobsf", "mobsf-scorecard.json", parse_mobsf)
