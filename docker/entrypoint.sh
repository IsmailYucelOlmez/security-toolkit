#!/usr/bin/env bash
# /src'ye bağlanan projeyi tarar; raporları /src/security-reports'a yazar.
set -uo pipefail

if [[ ! -d /src ]] || [[ -z "$(ls -A /src 2>/dev/null)" ]]; then
  echo "Proje bağlanmamış. Kullanım: docker run --rm -v \"\$PWD:/src\" security-toolkit [seçenekler]" >&2
  exit 2
fi

# İmaj root olmayan kullanıcıyla çalışır; Linux'ta bağlanan klasör yalnızca sahibine yazılabilir
reports=/src/security-reports
if [[ ! -w /src ]] || { [[ -e $reports ]] && [[ ! -w $reports ]]; }; then
  echo "Rapor klasörüne yazılamıyor (kullanıcı $(id -u):$(id -g), /src sahibi $(stat -c '%u:%g' /src))." >&2
  echo "Kendi kullanıcınızla çalıştırın: docker run --rm -v \"\$PWD:/src\" --user \"\$(id -u):\$(id -g)\" ..." >&2
  echo "Eski root sürümünden kalan $reports klasörünü silmeniz gerekebilir." >&2
  exit 2
fi

/opt/security-toolkit/scripts/scan.sh --path /src --out "$reports" "$@"
rc=$?

# Yalnızca açıkça root ile çalıştırıldıysa: raporları klasör sahibine geri ver
if [[ $(id -u) -eq 0 ]]; then
  owner="$(stat -c '%u:%g' /src)"
  [[ "$owner" != "0:0" ]] && chown -R "$owner" "$reports" 2>/dev/null
fi
exit $rc
