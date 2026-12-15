"""Semgrep: SAST (kayıt defteri ve rules/semgrep kuralları)."""
from __future__ import annotations

from .common import ToolSpec, finding, rel, word_to_sev


def parse_semgrep(data, target):
    for r in (data or {}).get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {}) or {}
        sev = word_to_sev(extra.get("severity")) or "medium"
        if meta.get("impact") and meta.get("confidence"):
            # Kayıt defteri kuralları için etki/güven bilgisi varsa daha isabetli derece
            sev = word_to_sev(meta["impact"]) or sev
        cwes = meta.get("cwe") or []
        cwes = [cwes] if isinstance(cwes, str) else cwes
        yield finding(
            "semgrep", r.get("check_id", ""), sev, extra.get("message", ""),
            file=rel(r.get("path"), target), line=r.get("start", {}).get("line"),
            ids=[c.split(":")[0] for c in cwes],
            url=(meta.get("references") or [""])[0] if isinstance(meta.get("references"), list) else "",
        )


def semgrep_partial_note(data, target) -> str:
    """Kısmen okunan dosya taramayı eksik saydırmaz ama "ok" satırında görünmeli."""
    paths = sorted({rel(e["path"], target) for e in (data or {}).get("errors", []) if e.get("path")})
    if not paths:
        return ""
    return f"{len(paths)} dosya kısmen ayrıştırılamadı: " + ", ".join(paths[:3]) + ("…" if len(paths) > 3 else "")


SPEC = ToolSpec("semgrep", "semgrep.json", parse_semgrep, label="Semgrep (SAST)", key="results",
                note=semgrep_partial_note)
