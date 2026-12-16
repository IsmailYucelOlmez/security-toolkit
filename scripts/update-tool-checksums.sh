#!/usr/bin/env bash
# scripts/tool-checksums.txt dosyasını üretir: install-tools.sh yalnızca buradaki sürüm ve özetleri kabul eder.
#
#   scripts/update-tool-checksums.sh <gitleaks-sürümü> <osv-scanner-sürümü> <trivy-sürümü> <dotnet-sdk-sürümü> <actionlint-sürümü>
#
# Özetler yayımcının kendi checksum dosyasından alınır. Yeni sürümü sürüm notlarını okuduktan sonra verin:
# bu betik sürümün güvenilir olduğunu değil, yalnızca sonradan değişmediğini garanti eder.
set -euo pipefail

[[ $# -eq 5 ]] || { sed -n '2,7p' "$0"; exit 2; }
gitleaks="${1#v}"; osv="${2#v}"; trivy="${3#v}"; dotnet="${4#v}"; actionlint="${5#v}"
if python3 -c '' >/dev/null 2>&1; then PYTHON=python3; else PYTHON=python; fi
out="$(dirname "$0")/tool-checksums.txt"
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT

add() {  # add <araç> <sürüm> <checksum-url> <dosya>...
  local tool="$1" version="$2" url="$3" sums asset sha; shift 3
  sums="$(curl -fsSL --retry 3 "$url" | tr -d '\r')"
  for asset in "$@"; do
    sha="$(awk -v a="$asset" '{ f=$2; sub(/^[*.\/]+/, "", f); if (f == a) print $1 }' <<<"$sums")"
    [[ "$sha" =~ ^[0-9a-f]{64}$ ]] || { echo "$tool: $asset için özet bulunamadı" >&2; exit 1; }
    echo "$tool $version $asset $sha" >> "$tmp"
  done
}

{
  echo "# Üretildi: scripts/update-tool-checksums.sh. Elle değiştirmeyin."
  echo "# araç sürüm dosya sha256"
} > "$tmp"
add gitleaks "$gitleaks" "https://github.com/gitleaks/gitleaks/releases/download/v$gitleaks/gitleaks_${gitleaks}_checksums.txt" \
  "gitleaks_${gitleaks}_linux_x64.tar.gz" "gitleaks_${gitleaks}_linux_arm64.tar.gz" \
  "gitleaks_${gitleaks}_darwin_x64.tar.gz" "gitleaks_${gitleaks}_darwin_arm64.tar.gz" \
  "gitleaks_${gitleaks}_windows_x64.zip"
add osv-scanner "$osv" "https://github.com/google/osv-scanner/releases/download/v$osv/osv-scanner_SHA256SUMS" \
  osv-scanner_linux_amd64 osv-scanner_linux_arm64 osv-scanner_darwin_amd64 osv-scanner_darwin_arm64 \
  osv-scanner_windows_amd64.exe
add trivy "$trivy" "https://github.com/aquasecurity/trivy/releases/download/v$trivy/trivy_${trivy}_checksums.txt" \
  "trivy_${trivy}_Linux-64bit.tar.gz" "trivy_${trivy}_Linux-ARM64.tar.gz" \
  "trivy_${trivy}_macOS-64bit.tar.gz" "trivy_${trivy}_macOS-ARM64.tar.gz" \
  "trivy_${trivy}_windows-64bit.zip"
# actionlint yalnızca toolkit'in kendi workflow'larını denetler (selftest); varsayılan kurulumda yok
add actionlint "$actionlint" "https://github.com/rhysd/actionlint/releases/download/v$actionlint/actionlint_${actionlint}_checksums.txt" \
  "actionlint_${actionlint}_linux_amd64.tar.gz" "actionlint_${actionlint}_linux_arm64.tar.gz" \
  "actionlint_${actionlint}_darwin_amd64.tar.gz" "actionlint_${actionlint}_darwin_arm64.tar.gz" \
  "actionlint_${actionlint}_windows_amd64.zip"
# .NET SDK: checksum dosyası yok; Microsoft'un sürüm meta verisindeki SHA-512 kullanılır (yalnızca Linux/macOS)
curl -fsSL --retry 3 "https://builds.dotnet.microsoft.com/dotnet/release-metadata/${dotnet%%.*}.0/releases.json" |
  "$PYTHON" -c '
import json, sys
version, wanted = sys.argv[1], {"linux-x64", "linux-arm64", "osx-x64", "osx-arm64"}
sdks = [s for r in json.load(sys.stdin)["releases"] for s in r.get("sdks", []) if s["version"] == version]
if not sdks:
    sys.exit(f"dotnet-sdk {version} sürüm meta verisinde yok")
files = {f["rid"]: f for f in sdks[0]["files"] if f["rid"] in wanted and f["name"].endswith(".tar.gz")}
if set(files) != wanted:
    sys.exit(f"dotnet-sdk {version}: eksik platform {sorted(wanted - set(files))}")
for rid in sorted(files):
    f = files[rid]
    print("dotnet-sdk", version, f["url"].rsplit("/", 1)[-1], f["hash"].lower())
' "$dotnet" >> "$tmp"
cp "$tmp" "$out"
echo "Yazıldı: $out"
