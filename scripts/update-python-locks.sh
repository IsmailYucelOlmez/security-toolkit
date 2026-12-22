#!/usr/bin/env bash
# scripts/requirements-*.in dosyalarından hash'li kilit dosyalarını (requirements-*.txt) üretir.
# install-tools.sh ve workflow'lar yalnızca kilit dosyasını --require-hashes ile kurar: geçişli
# bağımlılıklar da sabitlenir ve PyPI'da sonradan değişen bir dosya kurulmaz.
#
#   scripts/update-python-locks.sh            # .in dosyasındaki sürümlerle yeniden üret
#   scripts/update-python-locks.sh --upgrade  # geçişli bağımlılıkları da en yeni uyumlu sürüme çek
#
# uv gerekir (yalnızca bu betik için; kurulumda kullanılmaz). Sürümü .in dosyasında değiştirip çalıştırın.
set -euo pipefail

extra=()
case "${1:-}" in
  "") ;;
  --upgrade) extra+=(--upgrade) ;;
  *) sed -n '2,8p' "$0"; exit 2 ;;
esac
command -v uv >/dev/null || { echo "uv bulunamadı: https://docs.astral.sh/uv/" >&2; exit 1; }

dir="$(cd "$(dirname "$0")" && pwd)"
for name in requirements-tools requirements-deep requirements-strix requirements-dev; do
  # Linux (CI, Docker), macOS ve Windows (Git Bash) için tek kilit; en düşük desteklenen Python 3.12
  uv pip compile --quiet --universal --python-version 3.12 --generate-hashes \
    --custom-compile-command "scripts/update-python-locks.sh" ${extra[@]+"${extra[@]}"} \
    --output-file "$dir/$name.txt" "$dir/$name.in"
  echo "Yazıldı: $dir/$name.txt"
done
