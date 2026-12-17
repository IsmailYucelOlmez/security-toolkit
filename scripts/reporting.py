"""findings.sarif ve summary.md çıktıları."""
from __future__ import annotations

from parsers import NO_ALERTS, SARIF_NAMES, TOOL_LABELS
from parsers.common import RANK, SEVERITIES


EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}

# Ayrıştırıcısı olmayan durum satırları
TOOL_NAMES = {**TOOL_LABELS, "dependencies": "Bağımlılık kapsamı", "tarama": "Tarama"}
INCOMPLETE_STATUSES = {"missing", "error", "partial"}

# SARIF'te hangi aracın adı altında raporlandıkları; deno.lock ve kilit dosyası kapsamı OSV'nin parçasıdır
SARIF_TOOL = {**SARIF_NAMES, "dependencies": "osv"}


def finished_tools(statuses):
    """Sorunsuz biten araçlar: bulgusu olmasa da SARIF'te boş run alırlar.

    Code Scanning bir aracın açık uyarılarını yalnızca o araç için yeni bir run gelince kapatır;
    run hiç yazılmazsa düzeltilen bulgular açık kalır. Tamamlanmayan aracın boş run'ı ise
    uyarılarını düzeltilmiş gibi kapatırdı, bu yüzden onlar dışarıda kalır.
    """
    incomplete = {SARIF_TOOL.get(t, t) for t, st, _ in statuses if st in INCOMPLETE_STATUSES}
    done = {SARIF_TOOL.get(t, t) for t, st, _ in statuses if st == "ok"}
    return done - incomplete - NO_ALERTS


def to_sarif(findings, finished=()):
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    score = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "2.0", "info": "0.0"}
    runs = []
    for tool in sorted({f["tool"] for f in findings} | set(finished)):
        rules, results = {}, []
        for f in (x for x in findings if x["tool"] == tool):
            rid = f["rule_id"] or "unknown"
            rules.setdefault(rid, {
                "id": rid, "shortDescription": {"text": f["title"][:120]},
                "helpUri": f["url"] or None,
                "properties": {"security-severity": score[f["severity"]], "tags": ["security"]},
            })
            loc = {"physicalLocation": {"artifactLocation": {"uri": f["file"] or "."}}}
            if f["line"]:
                loc["physicalLocation"]["region"] = {"startLine": int(f["line"])}
            others = [{"physicalLocation": {"artifactLocation": {"uri": p}}} for p in f.get("locations", []) if p != f["file"]]
            msg = f["title"] + (f" → düzeltilmiş sürüm: {f['fixed_version']}" if f["fixed_version"] else "")
            result = {"ruleId": rid, "level": level[f["severity"]], "message": {"text": msg}, "locations": [loc, *others]}
            if f.get("fingerprint"):
                result["partialFingerprints"] = {"securityToolkit/v1": f["fingerprint"]}
            results.append(result)
        for r in rules.values():
            if not r["helpUri"]:
                del r["helpUri"]
        runs.append({"tool": {"driver": {"name": tool, "rules": list(rules.values())}}, "results": results})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": runs}


def md_escape(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def to_markdown(active, ignored, statuses, stacks, fail_on, failed, unresolved=(), incomplete=(), ignore_issues=(), baseline=False):
    counts = {s: sum(1 for f in active if f["severity"] == s) for s in SEVERITIES}
    lines = ["## 🔐 Güvenlik taraması", ""]
    verdict = "❌ **Eşik aşıldı**" if failed else "⚠️ **Tarama eksik**" if incomplete else "✅ **Eşik aşılmadı**"
    lines.append(f"{verdict} — başarısızlık eşiği: `{fail_on}` · yığınlar: {', '.join(stacks) or '—'}")
    lines.append("")
    lines.append(" · ".join(f"{EMOJI[s]} {s}: **{counts[s]}**" for s in SEVERITIES if s != "info"))
    if baseline:
        fresh = sum(1 for f in active if f["new"])
        lines.append(f"\nTaban dala göre **{fresh} yeni**, {len(active) - fresh} mevcut bulgu. Eşik yalnızca yeni bulgulara uygulanır.")
    if incomplete:
        names = ", ".join(f"{TOOL_NAMES.get(t, t)} ({st})" for t, st, _ in incomplete)
        lines.append(f"\n**Şu araçlar tam çalışmadı:** {names}. Bu sonuç temiz tarama sayılmaz.")
    if ignored:
        lines.append(f"\n_{len(ignored)} bulgu `.security-ignore.yml` ile bastırıldı._")
    if unresolved:
        lines.append(f"\n_{len(unresolved)} OSV bulgusu atlandı: pip-audit bu paketleri başka sürüme çözdü."
                     " Sürümleri kilit dosyasıyla sabitlemek kurulumu tekrarlanabilir kılar._")
    if ignore_issues:
        lines.append("\n**Bastırma dosyasında dikkat gerektiren kayıtlar:**\n")
        lines += [f"- `{md_escape(i['id'])}`: {i['status']} ({md_escape(i['detail'])})" for i in ignore_issues]
    lines += ["", "<details><summary>Araç durumu</summary>", "", "| Araç | Durum | Not |", "|---|---|---|"]
    icon = {"ok": "✅", "partial": "⚠️", "skipped": "⏭️", "missing": "➖", "error": "❌"}
    for tool, st, note in statuses:
        lines.append(f"| {TOOL_NAMES.get(tool, tool)} | {icon.get(st, st)} {st} | {md_escape(note)} |")
    lines += ["", "</details>", ""]
    if active:
        lines += ["| Derece | Araç | Bulgu | Konum | Düzeltme |", "|---|---|---|---|---|"]
        for f in sorted(active, key=lambda x: (RANK[x["severity"]], x["tool"], x["file"]))[:100]:
            others = [p for p in f.get("locations", []) if p != f["file"]]
            where = f["file"] + (f":{f['line']}" if f["line"] else "") + "".join(f", {p}" for p in others[:3])
            where += f" +{len(others) - 3} konum" if len(others) > 3 else ""
            fix = f"`{f['fixed_version']}`" if f["fixed_version"] else ""
            title = f"[{md_escape(f['title'][:110])}]({f['url']})" if f["url"] else md_escape(f["title"][:110])
            mark = "🆕 " if baseline and f["new"] else ""
            lines.append(f"| {mark}{EMOJI[f['severity']]} {f['severity']} | {f['tool']} | {title} | `{md_escape(where)}` | {fix} |")
        if len(active) > 100:
            lines.append(f"\n_…ve {len(active) - 100} bulgu daha; tamamı `findings.json` içinde._")
    elif incomplete:
        lines.append("Çalışan araçlarda bulgu yok, ama tarama eksik.")
    else:
        lines.append("Bulgu yok. 🎉")
    return "\n".join(lines) + "\n"
