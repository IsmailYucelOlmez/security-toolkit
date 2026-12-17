"""zizmor: GitHub Actions workflow, bileşik action ve Dependabot denetimi."""
from __future__ import annotations

from .common import RANK, SEVERITIES, ToolSpec, finding, word_to_sev


def _zizmor_primary(locations):
    return next((x for x in locations if x["symbolic"].get("kind") == "Primary"), locations[0])


def _zizmor_path(location) -> str:
    raw = location["symbolic"]["key"]["Local"]["verbatim_path"].replace("\\", "/")
    return raw[2:] if raw.startswith("./") else raw


ZIZMOR_INLINE_IGNORE = "satır içi `# zizmor: ignore` yorumu"


def parse_zizmor(data, target):
    for f in data:
        det = f["determinations"]
        sev = word_to_sev(det.get("severity")) or "medium"
        # Düşük güvenli bulgu (ör. artipacked) bir derece aşağı; Bandit ile aynı yaklaşım
        if str(det.get("confidence", "")).lower() == "low":
            sev = SEVERITIES[min(RANK[sev] + 1, RANK["info"])]
        loc = _zizmor_primary(f["locations"])
        note = loc["symbolic"].get("annotation", "")
        item = finding(
            "zizmor", f["ident"], sev, f"{f.get('desc', f['ident'])}" + (f" ({note})" if note else ""),
            file=_zizmor_path(loc), line=loc["concrete"]["location"]["start_point"]["row"] + 1, url=f.get("url", ""),
        )
        # Yorumla gizlenen bulgu düşürülmez; özetin bastırılanlar listesinde görünür
        yield {**item, "inline_ignore": ZIZMOR_INLINE_IGNORE} if f.get("ignored") else item


SPEC = ToolSpec("zizmor", "zizmor.json", parse_zizmor, label="zizmor (GitHub Actions)", root=list)
