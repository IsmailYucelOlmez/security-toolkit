"""Araç raporlarının kayıt tablosu ve ortak okuma adımı.

Yeni araç eklemek: parsers/<arac>.py modülü (parse_<arac> ve SPEC), tests/fixtures altında bir rapor ve REGISTRY'ye
bir satır. Sıra, bulguların findings.json'daki sırasını belirler; değiştirmek golden çıktıları değiştirir.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from . import (actionlint, bandit, dotnet, gitleaks, mobsf, osv, pip_audit, sbom, schemathesis, semgrep, supabase,
               trivy, zap, zizmor)
from .common import ToolSpec

REGISTRY: tuple[ToolSpec, ...] = (
    gitleaks.SPEC,
    osv.SPEC,
    bandit.SPEC,
    semgrep.SPEC,
    trivy.SPEC,
    trivy.IMAGE_SPEC,
    zap.SPEC,
    mobsf.SPEC,
    supabase.SPEC,
    zizmor.SPEC,
    actionlint.SPEC,
    sbom.SPEC,
    osv.DENO_SPEC,
    pip_audit.SPEC,
    dotnet.SPEC,
    schemathesis.SPEC,
)

TOOL_LABELS = {s.name: s.label for s in REGISTRY if s.label}
# "ok" diyen aracın raporu yoksa sonucu bilinmiyordur; XML raporlar bu denetimin dışındadır
REPORT_FILES = {s.name: s.report for s in REGISTRY if not s.xml}
SARIF_NAMES = {s.name: s.sarif_name for s in REGISTRY if s.sarif_name}
# Uyarı üretmeyen adımlar; SARIF'te run'ları olmaz
NO_ALERTS = {s.name for s in REGISTRY if not s.alerts}


def load_json(path: Path):
    try:
        text = path.read_text(encoding="utf-8").strip()
        return json.loads(text) if text else None
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[summarize] {path.name} okunamadı: {exc}", file=sys.stderr)
        return None


def report_problem(data, spec: ToolSpec) -> str | None:
    if data is None:
        return "rapor boş veya okunamadı"
    if not isinstance(data, spec.root) or (spec.key and spec.key not in data):
        return "rapor biçimi tanınmadı"
    return None


def read_report(path: Path, spec: ToolSpec, target: Path, problems: dict, *extra):
    """Raporu ayrıştırır; sorun varsa bulgu dönmez, araç için problems'e not düşer."""
    data = load_json(path)
    problem = report_problem(data, spec)
    if not problem:
        try:
            return data, list(spec.parse(data, target, *extra))
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            problem = f"rapor ayrıştırılamadı: {type(exc).__name__}"
    problems[spec.name] = f"{path.name}: {problem}"
    return None, []
