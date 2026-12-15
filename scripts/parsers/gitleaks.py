"""Gitleaks: sızdırılmış sırlar."""
from __future__ import annotations

from .common import ToolSpec, finding, rel


SUPABASE_KEYS = {
    "anon": ("low", "Supabase anon anahtarı: istemciye verilmek için üretilir, korumayı RLS politikaları sağlar"),
    "service_role": ("critical", "Supabase service_role anahtarı sızmış: RLS'i atlar, anahtarı hemen yenileyin"),
}


def parse_gitleaks(data, target):
    for r in data or []:
        severity, title = SUPABASE_KEYS.get(
            r.get("SupabaseRole"), ("critical", f"Sızdırılmış sır: {r.get('Description') or r.get('RuleID')}"))
        yield finding(
            "gitleaks", r.get("RuleID", "secret"), severity, title,
            file=rel(r.get("File"), target), line=r.get("StartLine"),
            ids=[r.get("Fingerprint")],
            detail=f"commit {r['Commit'][:10]}" if r.get("Commit") else "",
        )


SPEC = ToolSpec("gitleaks", "gitleaks.json", parse_gitleaks, label="Gitleaks (sırlar)", root=list)
