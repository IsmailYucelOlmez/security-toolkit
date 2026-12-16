#!/usr/bin/env python3
"""Araç çıktılarını ortak bir bulgu formatına çevirir, tekrarları ayıklar,
.security-ignore.yml ile bastırılanları düşer ve şunları yazar:

  findings.json   normalize bulgular (skill / diğer araçlar için)
  findings.sarif  GitHub Code Scanning'e yüklenebilir SARIF 2.1.0
  summary.md      insan okuyabilir özet (PR yorumu ve iş özeti)

Araç ayrıştırıcıları parsers/, bastırma ignores.py, SARIF ve Markdown reporting.py içindedir.
Yalnızca standart kütüphane kullanır.
"""
from __future__ import annotations

import argparse
import datetime as dt
import glob
import hashlib
import json
import os
import re
import sys
from pathlib import Path

# Dosya yoluyla yüklendiğinde de (importlib, başka dizinden python3 .../summarize.py) yan modüller bulunsun
_SCRIPTS = str(Path(__file__).resolve().parent)
if _SCRIPTS not in sys.path:
    sys.path.insert(0, _SCRIPTS)

from ignores import is_ignored, load_ignores  # noqa: E402
from parsers import REGISTRY, REPORT_FILES, load_json, read_report  # noqa: E402
from parsers.actionlint import parse_actionlint  # noqa: E402
from parsers.common import RANK, SEVERITIES, finding, rel  # noqa: E402
from parsers.osv import parse_osv  # noqa: E402
from parsers.semgrep import semgrep_partial_note  # noqa: E402
from parsers.zizmor import parse_zizmor  # noqa: E402
from reporting import INCOMPLETE_STATUSES, finished_tools, to_markdown, to_sarif  # noqa: E402

# Önceki sürümde bu modülde tanımlıydılar; testler ve betikler buradan içe aktarmaya devam edebilir
__all__ = ["dedupe", "finding", "group_by_package", "is_ignored", "merge_actionlint_into_zizmor",
           "merge_semgrep_into_zizmor", "parse_actionlint", "parse_osv", "parse_zizmor", "rel", "semgrep_partial_note"]

EXIT_THRESHOLD = 1
EXIT_INCOMPLETE = 3  # 2 scan.sh'in kullanım hatasıdır
# Semgrep'in GitHub Actions kuralı → aynı sorunu bulan zizmor denetimi. True: aynı satır şartı yok, aynı dosya
# yeter (zizmor tetikleyiciyi, Semgrep checkout adımını işaretler).
SEMGREP_TO_ZIZMOR = {
    "run-shell-injection": ("template-injection", False),
    "github-actions-mutable-action-tag": ("unpinned-uses", False),
    "dependabot-missing-cooldown": ("dependabot-cooldown", False),
    "pull-request-target-code-checkout": ("dangerous-triggers", True),
}
# actionlint denetimi → aynı sorunu bulan zizmor denetimi. Kimlik bilgisinde zizmor container'ı, actionlint parola
# satırını işaretler; bu yüzden aynı dosya yeter.
ACTIONLINT_TO_ZIZMOR = {
    "untrusted-input": ("template-injection", False),
    "credentials": ("hardcoded-container-credentials", True),
}


def _merge_into_zizmor(findings, tool, mapping, rule_key, keep_rule_ids):
    """Aynı GitHub Actions sorununu iki araç ayrı ayrı raporlamasın; zizmor kaydı esas alınır.

    Yorumla gizlenmiş zizmor kaydı diğer aracın bulgusunu yutmaz. Asıl kayıt zizmor'unki olduğu için fingerprint'i
    değişmez.
    """
    zizmor = [f for f in findings if f["tool"] == "zizmor" and not f.get("inline_ignore")]
    absorbed, merged = set(), {}
    for i, f in enumerate(findings):
        if f["tool"] != tool:
            continue
        pair = mapping.get(rule_key(f["rule_id"]))
        if not pair:
            continue
        ident, file_level = pair
        hit = next((z for z in zizmor if z["rule_id"] == ident and z["file"] == f["file"]
                    and (file_level or z["line"] == f["line"])), None)
        if hit is None:
            continue
        absorbed.add(i)
        key = id(hit)
        cur = merged.get(key, hit)
        merged[key] = {**cur, "severity": min(cur["severity"], f["severity"], key=lambda s: RANK[s]),
                       "also_found_by": sorted({*cur.get("also_found_by", []), tool})}
        if keep_rule_ids:
            merged[key]["also_rule_ids"] = sorted({*cur.get("also_rule_ids", []), f["rule_id"]})
    return [merged.get(id(f), f) for i, f in enumerate(findings) if i not in absorbed]


def merge_semgrep_into_zizmor(findings):
    """Semgrep kural kimliği also_rule_ids'te kalır: o kurala yazılmış .security-ignore.yml kaydı birleşik kayıtta da
    eşleşir."""
    return _merge_into_zizmor(findings, "semgrep", SEMGREP_TO_ZIZMOR, lambda rid: rid.rsplit(".", 1)[-1], True)


def merge_actionlint_into_zizmor(findings):
    """actionlint yeni araç olduğu için ona yazılmış eski bastırma kaydı yoktur; kural kimliği taşınmaz."""
    return _merge_into_zizmor(findings, "actionlint", ACTIONLINT_TO_ZIZMOR, lambda rid: rid, False)


# ------------------------------------------------------------------ tekrar ayıklama
def norm_pkg(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.lower())


def drop_unresolved_osv(findings, resolved):
    """OSV, requirements dosyasındaki `>=` aralığını alt sınır sürüm gibi okur; kurulacak sürümü pip-audit çözer.

    Aynı dosyada sürümler farklıysa OSV bulgusu kurulmayacak bir sürüme aittir ve düşürülür. Sürüm
    sabitlenmişse ikisi aynı sürümü görür, bulgu korunur. pip-audit raporu yoksa da korunur.
    """
    kept, dropped = [], []
    for f in findings:
        got = resolved.get(f["file"], {}).get(norm_pkg(f["package"]))
        (dropped if f["tool"] == "osv" and got and got != f["version"] else kept).append(f)
    for d in dropped:
        # pip-audit derece vermez; açık kurulacak sürümde de varsa OSV'nin derecesi korunmalı
        for f in kept:
            if (f["tool"] == "pip-audit" and f["file"] == d["file"] and norm_pkg(f["package"]) == norm_pkg(d["package"])
                    and set(f["ids"]) & set(d["ids"])):
                f["severity"] = d["severity"]
    return kept, dropped


def dedupe(findings):
    """Aynı paket sürümü+açık birden çok araçtan gelirse tek kayda indirger, en yüksek dereceyi tutar."""
    out, index, sites = [], {}, set()
    for f in findings:
        # Semgrep iç içe .replaceAll() zincirinde aynı satırı her çağrı için ayrı raporlar
        if f["tool"] == "semgrep":
            site = (f["rule_id"], f["file"], f["line"])
            if site in sites:
                continue
            sites.add(site)
        f = {**f, "also_found_by": [], "locations": [f["file"]] if f["file"] else []}
        if not (f["package"] and f["ids"]):
            out.append(f)
            continue
        pkg = (norm_pkg(f["package"]), f["version"])  # farklı sürümlerin düzeltmesi de ayrıdır
        hit = next((index[(pkg, i)] for i in f["ids"] if (pkg, i) in index), None)
        if hit is None:
            out.append(f)
            hit = len(out) - 1
        else:
            cur = out[hit]
            # pip-audit derece vermediği için diğer araçların kaydı esas alınır
            base, other = (f, cur) if cur["tool"] == "pip-audit" and f["tool"] != "pip-audit" else (cur, f)
            rated = [x["severity"] for x in (cur, f) if x["tool"] != "pip-audit"] or [base["severity"]]
            merged = {**base,
                      "severity": min(rated, key=lambda s: RANK[s]),
                      "ids": sorted(set(cur["ids"]) | set(f["ids"])),
                      "fixed_version": base["fixed_version"] or other["fixed_version"]}
            merged["also_found_by"] = sorted({cur["tool"], f["tool"], *cur["also_found_by"]} - {merged["tool"]})
            # Aynı açık başka manifestte de olabilir; tek kayda insek de hiçbir konum kaybolmamalı
            merged["locations"] = sorted(set(cur["locations"]) | set(f["locations"]))
            out[hit] = merged
        for i in out[hit]["ids"]:
            index[(pkg, i)] = hit
    return out


def vkey(v: str):
    return [int(x) if x.isdigit() else -1 for x in re.split(r"[^0-9A-Za-z]+", v or "") if x != ""]


def best_fix(current: str, fixes: list[str]) -> str:
    """Her açık için mevcut sürümden büyük en küçük düzeltmeyi seçer, sonra bunların en büyüğünü döner."""
    picks = []
    for entry in fixes:
        cands = sorted((c.strip() for c in entry.split(",") if c.strip()), key=vkey)
        if not cands:
            continue
        newer = [c for c in cands if vkey(c) > vkey(current)]
        picks.append(newer[0] if newer else cands[-1])
    return max(picks, key=vkey) if picks else ""


def group_by_package(findings):
    """Aynı paketin birden çok açığını tek bulguya indirger: 'requests 2.19.0: 5 açık → 2.33.0'."""
    out, pos = [], {}
    for f in findings:
        if not f["package"]:
            out.append(f)
            continue
        key = (f["tool"], norm_pkg(f["package"]), f["version"], f["file"])
        if key not in pos:
            pos[key] = len(out)
            out.append({**f, "vulnerabilities": [f["rule_id"]], "_fixes": [f["fixed_version"]]})
            continue
        g = out[pos[key]]
        g["vulnerabilities"].append(f["rule_id"])
        g["ids"] = sorted(set(g["ids"]) | set(f["ids"]))
        g["_fixes"].append(f["fixed_version"])
        g["also_found_by"] = sorted(set(g["also_found_by"]) | set(f["also_found_by"]))
        g["locations"] = sorted(set(g["locations"]) | set(f["locations"]))
        if RANK[f["severity"]] < RANK[g["severity"]]:
            g["severity"] = f["severity"]
    for g in out:
        fixes = g.pop("_fixes", None)
        if fixes is None:
            continue
        g["fixed_version"] = best_fix(g["version"], fixes)
        n = len(g["vulnerabilities"])
        if n > 1:
            shown = ", ".join(g["vulnerabilities"][:3]) + ("…" if n > 3 else "")
            g["title"] = f"{g['package']} {g['version']}: {n} bilinen açık ({shown})"
        g["rule_id"] = f"vulnerable-dependency/{norm_pkg(g['package'])}"
    return out


def add_fingerprints(findings):
    """Satır kaymasından etkilenmeyen kimlik üretir; aynı dosyadaki aynı kural sıra numarasıyla ayrılır."""
    seen = {}
    for f in sorted(findings, key=lambda x: x["line"] or 0):
        if f["package"]:
            parts = [f["tool"], f["rule_id"], f["package"], f["version"], *f.get("locations", [f["file"]])]
        else:
            parts = [f["tool"], f["rule_id"], f["file"], f["title"]]
        key = "\0".join(str(p) for p in parts)
        seen[key] = seen.get(key, 0) + 1
        f["fingerprint"] = hashlib.sha256(f"{key}\0{seen[key]}".encode()).hexdigest()[:32]


def load_baseline(path: Path):
    """Taban taramasındaki parmak izleri. Okunamazsa None: bütün bulgular yeni sayılır."""
    data = load_json(path)
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        print(f"[summarize] Taban çizgisi okunamadı, tüm bulgular yeni sayılıyor: {path}", file=sys.stderr)
        return None
    return {f.get("fingerprint") for f in data["findings"]}


def source_of(report: Path) -> str:
    src = report.with_suffix(".source")
    return src.read_text(encoding="utf-8").strip() if src.exists() else ""


def collect(path: Path, spec, target: Path, problems: dict, notes: dict):
    """Tek raporun bulguları ve ham verisi; okunamayan rapor araç için problems'e yazılır."""
    if spec.xml:
        try:
            return list(spec.parse(path)), None
        except spec.read_errors:
            problems[spec.name] = f"{path.name}: rapor okunamadı"
            return [], None
    extra = (source_of(path),) if spec.with_source else ()
    data, items = read_report(path, spec, target, problems, *extra)
    if spec.note:
        notes[spec.name] = spec.note(data, target)
    return items, data


def parse_args():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reports", required=True)
    ap.add_argument("--target", default=".")
    ap.add_argument("--fail-on", default="high", choices=SEVERITIES[:-1] + ["none"])
    ap.add_argument("--allow-incomplete", action="store_true")
    ap.add_argument("--baseline", type=Path, help="Taban dalın findings.json dosyası; eşik yalnızca yeni bulgulara uygulanır")
    return ap.parse_args()


def load_findings(out: Path, target: Path):
    """Kayıt tablosundaki her aracın raporunu okur. Döner: bulgular, rapor sorunları, durum notları, pip-audit sürümleri."""
    findings, problems, resolved = [], {}, {}
    notes = {s.name: "" for s in REGISTRY if s.note}
    for spec in REGISTRY:
        paths = ([Path(p) for p in sorted(glob.glob(str(out / spec.report)))] if spec.multi
                 else [out / spec.report] if (out / spec.report).exists() else [])
        for path in paths:
            items, data = collect(path, spec, target, problems, notes)
            findings += items
            if spec.name == "pip-audit":  # OSV bulgusunun gerçekten kurulacak sürüme uyup uymadığı buradan bilinir
                resolved[source_of(path)] = {norm_pkg(d["name"]): d["version"]
                                             for d in (data or {}).get("dependencies", []) if d.get("version")}
    return findings, problems, notes, resolved


def triage(findings, resolved, target: Path, baseline: Path | None):
    """Tekrarları ayıklar, bastırmaları uygular, gruplar ve taban çizgisine göre yeni bulguları işaretler."""
    findings, unresolved = drop_unresolved_osv(findings, resolved)
    findings = merge_actionlint_into_zizmor(merge_semgrep_into_zizmor(dedupe(findings)))
    ignores, ignore_issues = load_ignores(target)
    active, ignored = [], []
    for f in findings:
        reason = is_ignored(f, ignores)
        (ignored if reason else active).append({**f, "ignored_reason": reason} if reason else f)
    active = group_by_package(active)
    add_fingerprints(active)
    known = load_baseline(baseline) if baseline else None
    for f in active:
        f["new"] = known is None or f["fingerprint"] not in known
    return active, ignored, unresolved, ignore_issues, known


def build_statuses(out: Path, problems: dict, notes: dict):
    statuses = []
    if (out / "_status.tsv").exists():
        for row in (out / "_status.tsv").read_text(encoding="utf-8").splitlines():
            parts = row.split("\t") + ["", "", ""]
            statuses.append(tuple(parts[:3]))
        if not statuses:
            statuses.append(("tarama", "error", "Seçilen araçların hiçbiri bu projede çalışmadı"))
    for tool, st, _ in statuses:
        # "ok" diyen aracın raporu yoksa da sonucu bilinmiyordur
        if st in ("ok", "partial") and tool in REPORT_FILES and not glob.glob(str(out / REPORT_FILES[tool])):
            problems.setdefault(tool, "rapor dosyası oluşmadı")
    seen = {t for t, _, _ in statuses}
    statuses = [(t, "error", problems[t]) if t in problems
                else (t, st, notes[t]) if t in notes and st == "ok" else (t, st, n) for t, st, n in statuses]
    statuses += [(t, "error", note) for t, note in problems.items() if t not in seen]
    return statuses


def main():
    a = parse_args()
    out, target = Path(a.reports), Path(a.target).resolve()
    findings, problems, notes, resolved = load_findings(out, target)
    active, ignored, unresolved, ignore_issues, known = triage(findings, resolved, target, a.baseline)
    statuses = build_statuses(out, problems, notes)
    incomplete = [row for row in statuses if row[1] in INCOMPLETE_STATUSES]
    stacks = (out / "_stacks.txt").read_text().split() if (out / "_stacks.txt").exists() else []

    failed = a.fail_on != "none" and any(f["new"] and RANK[f["severity"]] <= RANK[a.fail_on] for f in active)
    counts = {s: sum(1 for f in active if f["severity"] == s) for s in SEVERITIES}

    (out / "findings.json").write_text(json.dumps({
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "target": str(target), "stacks": stacks, "fail_on": a.fail_on, "failed": failed,
        "complete": not incomplete, "baseline": known is not None, "counts": counts, "tools": [{"tool": t, "status": s, "note": n} for t, s, n in statuses],
        "findings": active, "ignored": ignored, "unresolved_osv": unresolved,
        "suppression_issues": ignore_issues,
    }, ensure_ascii=False, indent=2), encoding="utf-8")
    (out / "findings.sarif").write_text(json.dumps(to_sarif(active, finished_tools(statuses)), indent=2), encoding="utf-8")
    md = to_markdown(active, ignored, statuses, stacks, a.fail_on, failed, unresolved, incomplete, ignore_issues, known is not None)
    (out / "summary.md").write_text(md, encoding="utf-8")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(md)

    print(md)
    print(f"[summarize] Raporlar: {out}")
    # --fail-on none yalnızca raporlama modudur; eksiklik raporda görünür ama işi kırmaz
    if incomplete and a.fail_on != "none" and not a.allow_incomplete:
        sys.exit(EXIT_INCOMPLETE)
    sys.exit(EXIT_THRESHOLD if failed else 0)


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):  # Windows konsolunda emojiler ve yerel hata metinleri kilitlenmesin
        stream.reconfigure(encoding="utf-8", errors="replace")
    try:
        main()
    except Exception as exc:  # kilitlenme "eşik aşıldı" (1) ile karışmamalı
        print(f"[summarize] Özet oluşturulamadı: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(EXIT_INCOMPLETE)
