"""OSV-Scanner: kilit dosyalarındaki bilinen açıklar (deno.lock dahil)."""
from __future__ import annotations

from .common import ToolSpec, cvss_to_sev, finding, rel, word_to_sev


def _osv_fixed(vulns, pkg_name):
    """Her sürüm dalının düzeltmesi; mevcut sürüme uyanı best_fix seçer."""
    fixes = []
    for v in vulns:
        for aff in v.get("affected", []):
            if aff.get("package", {}).get("name", "").lower() != pkg_name.lower():
                continue
            for rng in aff.get("ranges", []):
                for ev in rng.get("events", []):
                    if ev.get("fixed") and ev["fixed"] not in fixes:
                        fixes.append(ev["fixed"])
    return ", ".join(fixes)


def parse_osv(data, target, source=""):
    for res in (data or {}).get("results", []):
        src = source or rel(res.get("source", {}).get("path"), target)
        for pkg in res.get("packages", []):
            info = pkg.get("package", {})
            vulns = {v["id"]: v for v in pkg.get("vulnerabilities", [])}
            groups = pkg.get("groups") or [{"ids": [i]} for i in vulns]
            for g in groups:
                gv = [vulns[i] for i in g.get("ids", []) if i in vulns]
                sev = cvss_to_sev(g.get("max_severity"))
                if not sev:
                    sev = next((word_to_sev(v.get("database_specific", {}).get("severity"))
                                for v in gv if v.get("database_specific", {}).get("severity")), None)
                ids = set(g.get("ids", [])) | set(g.get("aliases", []))
                for v in gv:
                    ids |= set(v.get("aliases", []))
                main = sorted(ids, key=lambda x: (not x.startswith("CVE-"), not x.startswith("GHSA-"), x))[0]
                summary = next((v.get("summary") for v in gv if v.get("summary")), "")
                yield finding(
                    "osv", main, sev or "medium",
                    f"{info.get('name')} {info.get('version')}: {summary or main}",
                    file=src, package=info.get("name", ""), version=info.get("version", ""),
                    fixed=_osv_fixed(gv, info.get("name", "")), ids=list(ids),
                    url=f"https://osv.dev/vulnerability/{g.get('ids', [main])[0]}",
                )


SPEC = ToolSpec("osv", "osv.json", parse_osv, label="OSV-Scanner (bağımlılıklar)", key="results")
DENO_SPEC = ToolSpec("osv-deno", "osv-deno-*.json", parse_osv, label="OSV-Scanner (deno.lock)", key="results",
                     multi=True, with_source=True, sarif_name="osv")
