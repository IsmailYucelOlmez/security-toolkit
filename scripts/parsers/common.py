"""Ayrıştırıcıların ortak bulgu yapısı ve yardımcıları. Yalnızca standart kütüphane."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypedDict


SEVERITIES = ["critical", "high", "medium", "low", "info"]
RANK = {s: i for i, s in enumerate(SEVERITIES)}


class Finding(TypedDict, total=False):
    """Çalışma zamanında düz dict'tir; JSON çıktısı alan adlarını olduğu gibi taşır."""
    tool: str
    rule_id: str
    severity: str
    title: str
    file: str
    line: int | None
    package: str
    version: str
    fixed_version: str
    ids: list[str]
    url: str
    detail: str
    # Sonraki aşamaların eklediği alanlar
    also_found_by: list[str]
    also_rule_ids: list[str]
    locations: list[str]
    inline_ignore: str
    vulnerabilities: list[str]
    fingerprint: str
    new: bool
    ignored_reason: str


@dataclass(frozen=True)
class ToolSpec:
    """Bir aracın raporu: nerede durur, nasıl doğrulanır, nasıl ayrıştırılır."""
    name: str
    report: str  # rapor dizinine göreli dosya adı veya glob deseni
    parse: Callable[..., Any]
    label: str | None = None  # özet tablosundaki ad; yoksa araç adı
    root: type = dict  # rapor kökünün beklenen tipi
    key: str | None = None  # araç "ok" dese de bu anahtar yoksa biçim değişmiş sayılır
    multi: bool = False  # desene uyan her dosya ayrı rapordur
    with_source: bool = False  # rapor yanındaki .source dosyası taranan manifesti söyler
    xml: bool = False  # JUnit gibi XML rapor; parse dosya yolunu alır
    read_errors: tuple[type[Exception], ...] = ()  # XML raporda "okunamadı" sayılan hatalar
    alerts: bool = True  # False: uyarı üretmez, SARIF'te run'ı olmaz
    sarif_name: str | None = None  # SARIF'te başka aracın run'ı altında raporlanır
    note: Callable[[Any, Path], str] | None = None  # "ok" durum satırına not


def rel(path: str | None, target: Path) -> str:
    if not path:
        return ""
    p = Path(path)
    try:
        return (p.resolve().relative_to(target) if p.is_absolute() else p).as_posix()
    except ValueError:
        return p.as_posix()


def cvss_to_sev(score) -> str | None:
    try:
        s = float(score)
    except (TypeError, ValueError):
        return None
    if s >= 9.0:
        return "critical"
    if s >= 7.0:
        return "high"
    if s >= 4.0:
        return "medium"
    if s > 0:
        return "low"
    return None


def word_to_sev(word) -> str | None:
    w = str(word or "").strip().lower()
    return {
        "critical": "critical", "high": "high", "error": "high",
        "medium": "medium", "moderate": "medium", "warning": "medium",
        "low": "low", "info": "info", "informational": "info", "note": "info",
    }.get(w)


def finding(tool, rule_id, severity, title, *, file="", line=None, package="",
            version="", fixed="", ids=None, url="", detail="") -> Finding:
    return {
        "tool": tool, "rule_id": rule_id, "severity": severity or "medium",
        "title": title.strip() if title else rule_id, "file": file, "line": line,
        "package": package, "version": version, "fixed_version": fixed,
        "ids": sorted({i for i in (ids or []) if i}), "url": url, "detail": detail,
    }
