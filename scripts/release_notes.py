#!/usr/bin/env python3
"""CHANGELOG.md'deki sürüm bölümünden GitHub Release notu üretir.

  release_notes.py v2.7.0 --repo Owner/security-toolkit --digest sha256:... --dotnet-digest sha256:...

Çıkış kodu: 0 = not stdout'a yazıldı, 1 = sürümün bölümü yok veya boş, 2 = kullanım hatası
"""
import argparse
import re
import sys
from pathlib import Path

DEFAULT_CHANGELOG = Path(__file__).resolve().parents[1] / "CHANGELOG.md"

IMAGE_NOTES = """## Docker imajları

| Varyant | Digest |
|---|---|
| varsayılan | `{image}@{digest}` |
| dotnet | `{image}@{dotnet_digest}` |

İmzayı doğrulama (cosign v3):

```bash
cosign verify "{image}@{digest}" \\
  --certificate-identity "https://github.com/{repo}/.github/workflows/docker-publish.yml@refs/tags/{tag}" \\
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```"""


def digest(value: str) -> str:
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", value):
        raise argparse.ArgumentTypeError(f"geçersiz digest: {value!r}")
    return value


def changelog_section(text: str, tag: str) -> str:
    """Sürüm başlığı ile sonraki başlık arasındaki metin; bölüm yoksa boş."""
    match = re.search(rf"^## \[{re.escape(tag)}\][^\n]*\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    return match.group(1).strip() if match else ""


def main() -> int:
    parser = argparse.ArgumentParser(description="CHANGELOG bölümünden GitHub Release notu üretir")
    parser.add_argument("tag")
    parser.add_argument("--repo", required=True, help="Owner/repo, GitHub'daki yazımıyla")
    parser.add_argument("--digest", required=True, type=digest)
    parser.add_argument("--dotnet-digest", required=True, type=digest)
    parser.add_argument("--changelog", type=Path, default=DEFAULT_CHANGELOG)
    args = parser.parse_args()

    section = changelog_section(args.changelog.read_text(encoding="utf-8"), args.tag)
    if not section:
        print(f"{args.changelog.name} içinde {args.tag} bölümü yok veya boş", file=sys.stderr)
        return 1
    # GHCR yolu küçük harf; sertifika kimliği GitHub'daki yazımı kullanır
    image = f"ghcr.io/{args.repo.lower()}"
    print(section, IMAGE_NOTES.format(image=image, repo=args.repo, tag=args.tag, digest=args.digest,
                                      dotnet_digest=args.dotnet_digest), sep="\n\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
