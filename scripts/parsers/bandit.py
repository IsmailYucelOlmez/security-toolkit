"""Bandit: Python SAST."""
from __future__ import annotations

from .common import RANK, SEVERITIES, ToolSpec, finding, rel, word_to_sev


def parse_bandit(data, target):
    for r in (data or {}).get("results", []):
        sev = word_to_sev(r.get("issue_severity")) or "medium"
        if str(r.get("issue_confidence", "")).upper() == "LOW" and sev != "low":
            sev = SEVERITIES[min(RANK[sev] + 1, RANK["low"])]  # düşük güvende bir kademe indir
        cwe = (r.get("issue_cwe") or {}).get("id")
        yield finding(
            "bandit", r.get("test_id", ""), sev,
            f"{r.get('test_name', '')}: {r.get('issue_text', '')}",
            file=rel(r.get("filename"), target), line=r.get("line_number"),
            ids=[f"CWE-{cwe}"] if cwe else [], url=r.get("more_info", ""),
        )


SPEC = ToolSpec("bandit", "bandit.json", parse_bandit, label="Bandit (Python SAST)", key="results")
