""".security-ignore.yml kayıtlarını okur, doğrular ve bulgulara uygular."""
from __future__ import annotations

import datetime as dt
import fnmatch
import re
from pathlib import Path


EXPIRY_WARNING_DAYS = 30


def ignore_problem(it) -> str | None:
    """Uygulanamayacak kaydın nedenini döner. Bu kayıtlar bulguyu bastırmaz, raporda listelenir."""
    ident = str(it["id"])
    if ident.upper().startswith("CWE-"):
        return "CWE ile toplu bastırma yapılamaz; kural veya açık kimliği verin"
    if not ident.strip("*?[]"):
        return "id yalnızca joker karakter olamaz"
    if not it.get("reason"):
        return "reason zorunlu"
    if not it.get("expires"):
        return "expires zorunlu"
    try:
        dt.date.fromisoformat(str(it["expires"]))
    except ValueError:
        return f"expires geçersiz: {it['expires']} (YYYY-MM-DD olmalı)"
    return None


def load_ignores(target: Path):
    path = next((p for p in (target / ".security-ignore.yml", target / ".security-ignore.yaml") if p.exists()), None)
    if not path:
        return [], []
    try:
        import yaml  # type: ignore
        items = yaml.safe_load(path.read_text(encoding="utf-8")) or []
    except ImportError:
        items, cur = [], None
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.split(" #")[0].rstrip()
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            m = re.match(r"^\s*(-\s+)?([\w-]+):\s*(.*)$", line)
            if not m:
                continue
            if m.group(1):
                cur = {}
                items.append(cur)
            if cur is not None:
                cur[m.group(2)] = m.group(3).strip().strip("'\"")
    today = dt.date.today()
    active, issues = [], []
    for it in items:
        if not isinstance(it, dict) or not it.get("id"):
            issues.append({"id": "?", "status": "geçersiz", "detail": "id zorunlu"})
            continue
        ident = str(it["id"])
        problem = ignore_problem(it)
        if problem:
            issues.append({"id": ident, "status": "geçersiz", "detail": problem})
            continue
        expires = dt.date.fromisoformat(str(it["expires"]))
        if expires < today:
            issues.append({"id": ident, "status": "süresi doldu", "detail": str(expires)})
            continue
        if (expires - today).days <= EXPIRY_WARNING_DAYS:
            issues.append({"id": ident, "status": "süresi doluyor", "detail": str(expires)})
        active.append(it)
    return active, issues


def _rule_matches(ident: str, rule_id: str) -> bool:
    # Semgrep kural kimliği dizinle başlar (rules.semgrep.ad); yalnızca kural adı da eşleşir
    return ident == rule_id or fnmatch.fnmatch(rule_id, ident) or rule_id.endswith("." + ident)


def is_ignored(f, ignores):
    if f.get("inline_ignore"):
        return f["inline_ignore"]
    # zizmor'a katılan Semgrep bulgusunun eski bastırma kaydı da geçerli kalır
    rules = [(f["rule_id"], f["tool"])] + [(r, "semgrep") for r in f.get("also_rule_ids", [])]
    for it in ignores:
        ident = str(it["id"])
        if not any((_rule_matches(ident, rid) or ident in f["ids"]) and (not it.get("tool") or it["tool"] == tool)
                   for rid, tool in rules):
            continue
        # Birleşmiş kayıtta başka konum kapsam dışındaysa bastırma açığı orada da gizlerdi
        if it.get("path") and not all(fnmatch.fnmatch(loc, str(it["path"])) for loc in f.get("locations") or [f["file"]]):
            continue
        return it.get("reason", "gerekçe yok")
    return None
