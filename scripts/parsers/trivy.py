"""Trivy: altyapı yapılandırması ve konteyner imajı."""
from __future__ import annotations

from .common import ToolSpec, finding, rel, word_to_sev


def parse_trivy(data, target):
    for res in (data or {}).get("Results", []) or []:
        for m in res.get("Misconfigurations", []) or []:
            if m.get("Status", "FAIL") != "FAIL":
                continue
            yield finding(
                "trivy", m.get("AVDID") or m.get("ID", ""), word_to_sev(m.get("Severity")),
                f"{m.get('Title', '')}: {m.get('Message', '')}",
                file=rel(res.get("Target"), target),
                line=(m.get("CauseMetadata") or {}).get("StartLine"),
                ids=[m.get("ID"), m.get("AVDID")], url=m.get("PrimaryURL", ""),
            )


def parse_trivy_image(data, target):
    for res in (data or {}).get("Results", []) or []:
        for v in res.get("Vulnerabilities", []) or []:
            yield finding(
                "trivy-image", v.get("VulnerabilityID", ""), word_to_sev(v.get("Severity")),
                f"{v.get('PkgName')} {v.get('InstalledVersion', '')}: {v.get('Title') or v.get('VulnerabilityID')}",
                file=res.get("Target", ""), package=v.get("PkgName", ""), version=v.get("InstalledVersion", ""),
                fixed=v.get("FixedVersion", ""), ids=[v.get("VulnerabilityID")], url=v.get("PrimaryURL", ""),
            )


SPEC = ToolSpec("trivy", "trivy.json", parse_trivy, label="Trivy (altyapı yapılandırması)")
IMAGE_SPEC = ToolSpec("trivy-image", "trivy-image.json", parse_trivy_image, label="Trivy (konteyner imajı)")
