"""dotnet list package --vulnerable: NuGet bağımlılıkları."""
from __future__ import annotations

import re

from .common import ToolSpec, finding, rel, word_to_sev


def parse_dotnet(data, target):
    for proj in (data or {}).get("projects", []):
        for fw in proj.get("frameworks", []):
            for kind in ("topLevelPackages", "transitivePackages"):
                for p in fw.get(kind, []):
                    for v in p.get("vulnerabilities", []):
                        url = v.get("advisoryurl", "")
                        ghsa = re.search(r"GHSA-[\w-]+", url)
                        yield finding(
                            "dotnet", ghsa.group(0) if ghsa else url, word_to_sev(v.get("severity")),
                            f"{p['id']} {p.get('resolvedVersion', '')}: bilinen açık"
                            + (" (dolaylı bağımlılık)" if kind == "transitivePackages" else ""),
                            file=rel(proj.get("path"), target), package=p["id"],
                            version=p.get("resolvedVersion", ""), ids=[ghsa.group(0)] if ghsa else [], url=url,
                        )


SPEC = ToolSpec("dotnet", "dotnet-*.json", parse_dotnet, label="dotnet (NuGet bağımlılıkları)", key="projects",
                multi=True)
