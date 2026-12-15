"""supabase_check.py: RLS politikaları ve Edge Functions kimlik doğrulaması."""
from __future__ import annotations

from .common import ToolSpec, finding


def parse_supabase(data, target):
    for r in (data or {}).get("results", []):
        yield finding("supabase", r.get("rule_id", ""), r.get("severity"), r.get("title", ""),
                      file=r.get("file", ""), line=r.get("line"))


SPEC = ToolSpec("supabase", "supabase.json", parse_supabase, label="Supabase (RLS, Edge Functions)", key="results")
