"""OWASP ZAP: çalışan uygulamaya DAST."""
from __future__ import annotations

from .common import ToolSpec, finding


ZAP_RISK = {"3": "high", "2": "medium", "1": "low", "0": "info"}


def parse_zap(data, target):
    for site in (data or {}).get("site", []):
        for a in site.get("alerts", []):
            instances = a.get("instances") or [{}]
            yield finding(
                "zap", f"zap-{a.get('pluginid', '')}", ZAP_RISK.get(str(a.get("riskcode")), "medium"), a.get("name", ""),
                file=instances[0].get("uri", site.get("@name", "")), ids=[f"CWE-{a['cweid']}"] if a.get("cweid") else [],
                detail=f"{a.get('count', len(instances))} örnek",
            )


SPEC = ToolSpec("zap", "zap.json", parse_zap, key="site")
