"""pip-audit: requirements dosyalarındaki bilinen açıklar."""
from __future__ import annotations

from .common import ToolSpec, finding


def parse_pip_audit(data, target, source=""):
    for dep in (data or {}).get("dependencies", []):
        for v in dep.get("vulns", []):
            yield finding(
                "pip-audit", v["id"], "medium",  # pip-audit önem derecesi vermez; OSV ile eşleşirse oradan alınır
                f"{dep['name']} {dep.get('version', '')}: {v['id']}",
                file=source, package=dep["name"], version=dep.get("version", ""),
                fixed=", ".join(v.get("fix_versions", [])), ids=[v["id"], *v.get("aliases", [])],
                url=f"https://osv.dev/vulnerability/{v['id']}",
                detail=(v.get("description") or "")[:300],
            )


SPEC = ToolSpec("pip-audit", "pip-audit-*.json", parse_pip_audit, label="pip-audit (Python bağımlılıkları)",
                key="dependencies", multi=True, with_source=True)
