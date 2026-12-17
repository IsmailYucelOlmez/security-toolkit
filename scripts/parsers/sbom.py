"""CycloneDX SBOM: açık taraması yapmaz, yalnızca raporun biçimi doğrulanır."""
from __future__ import annotations

from .common import ToolSpec


def parse_sbom(data, target):
    return []


SPEC = ToolSpec("sbom", "sbom.cdx.json", parse_sbom, label="SBOM (CycloneDX)", key="bomFormat", alerts=False)
