#!/usr/bin/env bash
# Projenin yığınını algılar, ilgili güvenlik araçlarını çalıştırır ve sonuçları
# tek bir rapora (summary.md, findings.json, findings.sarif) toplar.
#
#   scripts/scan.sh [--path DIR] [--out DIR] [--fail-on high] [--diff-base REF]
#                   [--skip semgrep,trivy] [--only gitleaks,bandit] [--allow-incomplete]
#                   [--baseline FILE] [--image REF]
#
#   --fail-on    critical | high | medium | low | none  (varsayılan: high)
#   --diff-base  Sadece REF..HEAD arasındaki commit'lerde sır ara (PR'lar için)
#   --allow-incomplete  Eksik taramayı başarısız sayma (ağsız ortamlar; raporda yine görünür)
#   --baseline   Taban dalın findings.json dosyası; eşik yalnızca yeni bulgulara uygulanır
#   --image      Bu konteyner imajını da tara (trivy image)
#
# Ortam değişkenleri:
#   SEMGREP_CONFIG   Semgrep kural seti (varsayılan: p/default). Ağ yoksa yalnızca yerel kurallar.
#   SECURITY_TOOLS_DIR  install-tools.sh kurulum dizini (PATH'e otomatik eklenir)
#
# Çıkış kodu: 0 = eşik üstü bulgu yok, 1 = eşik üstü bulgu var, 2 = kullanım hatası,
#             3 = tarama eksik (araç yok/hatalı, rapor okunamadı, kilit dosyası yok)
set -uo pipefail

TOOLKIT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="."
OUT=""
FAIL_ON="high"
DIFF_BASE=""
SKIP=""
ONLY=""
SUMMARY_ARGS=()
IMAGE=""

# set -u'nun "unbound variable" çıkışı 1'dir ve "eşik üstü bulgu var" ile karışır; kullanım hatası 2 olmalı
require_value() {
  [[ $# -ge 2 ]] && return 0
  echo "$1 bir değer bekliyor" >&2
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --path|--out|--fail-on|--diff-base|--skip|--only|--baseline|--image) require_value "$@" ;;
  esac
  case "$1" in
    --path) TARGET="$2"; shift ;;
    --out) OUT="$2"; shift ;;
    --fail-on) FAIL_ON="$2"; shift ;;
    --diff-base) DIFF_BASE="$2"; shift ;;
    --skip) SKIP="$2"; shift ;;
    --only) ONLY="$2"; shift ;;
    --allow-incomplete) SUMMARY_ARGS+=(--allow-incomplete) ;;
    --baseline) SUMMARY_ARGS+=(--baseline "$2"); shift ;;
    --image) IMAGE="$2"; shift ;;
    -h|--help) sed -n '2,22p' "$0"; exit 0 ;;
    *) echo "Bilinmeyen seçenek: $1" >&2; exit 2 ;;
  esac
  shift
done

# summarize.py da doğrular, ama ancak tüm araçlar çalıştıktan sonra
case "$FAIL_ON" in
  critical|high|medium|low|none) ;;
  *) echo "Geçersiz --fail-on değeri: $FAIL_ON (critical, high, medium, low, none)" >&2; exit 2 ;;
esac

TARGET="$(cd "$TARGET" && pwd)" || { echo "Hedef dizin yok: $TARGET" >&2; exit 2; }
OUT="${OUT:-$TARGET/security-reports}"
mkdir -p "$OUT" && OUT="$(cd "$OUT" && pwd)" || { echo "Rapor dizini oluşturulamadı: $OUT" >&2; exit 2; }
# Raporlar bulgu içerir; proje .gitignore'una bakılmaksızın commit'lenmemeli
[[ -e "$OUT/.gitignore" ]] || printf '*\n' > "$OUT/.gitignore"
TOOLS_HOME="${SECURITY_TOOLS_DIR:-$HOME/.security-tools}"
# Windows yolundaki iki nokta PATH'i böler (C:/...)
command -v cygpath >/dev/null 2>&1 && TOOLS_HOME="$(cygpath -u "$TOOLS_HOME")"
export PATH="$TOOLS_HOME/bin:$TOOLS_HOME/venv/Scripts:$PATH"
# Windows'ta python3 çoğunlukla yoktur veya Microsoft Store yönlendirmesidir; UTF-8 raporun emojileri için
if python3 -c '' >/dev/null 2>&1; then PYTHON=python3; else PYTHON=python; fi
export PYTHONUTF8=1

STATUS_FILE="$OUT/_status.tsv"
: > "$STATUS_FILE"

log()     { echo -e "\033[1;34m[scan]\033[0m $*"; }
status()  { printf '%s\t%s\t%s\n' "$1" "$2" "${3:-}" >> "$STATUS_FILE"; }
enabled() {
  [[ -n "$ONLY" && ",$ONLY," != *",$1,"* ]] && return 1
  [[ ",$SKIP," == *",$1,"* ]] && return 1
  return 0
}
have()    { command -v "$1" >/dev/null 2>&1; }
semgrep_error() {
  "$PYTHON" -c 'import json,sys
try: print(json.load(open(sys.argv[1]))["errors"][0]["message"].splitlines()[0][:200])
except Exception: print("ayrıntı için semgrep.log")' "$OUT/semgrep.json"
}

# Bağımlılık klasörleri ve üretilmiş kod taranmaz
PRUNE_DIRS=(.git .security-toolkit .security-tools .venv venv env node_modules build dist .dart_tool .pub-cache bin obj security-reports __pycache__ .tox .mypy_cache Pods)
find_files() {  # find_files <isim-deseni>...
  local prune=() first=1
  for d in "${PRUNE_DIRS[@]}"; do
    (( first )) || prune+=(-o); prune+=(-name "$d"); first=0
  done
  local names=() f=1
  for n in "$@"; do (( f )) || names+=(-o); names+=(-name "$n"); f=0; done
  find "$TARGET" \( -type d \( "${prune[@]}" \) -prune \) -o \( -type f \( "${names[@]}" \) -print \)
}

# ---------------------------------------------------------------- algılama
STACKS=()
# Flutter'ın ürettiği ephemeral/flutter_lldb_helper.py projeyi Python sanmamalı
[[ -n "$(find_files '*.py' | grep -Eiv '/flutter/ephemeral/' | head -1)" ]] && STACKS+=(python)
[[ -n "$(find_files pubspec.yaml | head -1)" ]]                    && STACKS+=(flutter)
[[ -n "$(find_files '*.csproj' '*.sln' '*.slnx' | head -1)" ]]     && STACKS+=(dotnet)
[[ -n "$(find_files 'package.json' | head -1)" ]]                  && STACKS+=(node)
# Supabase dizini: config.toml'u veya migration'ları olan her supabase/ klasörü
mapfile -t SUPABASE_DIRS < <(find_files config.toml '*.sql' | grep -E '/supabase/(config\.toml$|migrations/|schemas/)' \
  | sed -E 's#/supabase/.*#/supabase#' | sort -u)
[[ ${#SUPABASE_DIRS[@]} -gt 0 ]]                                   && STACKS+=(supabase)
# Yalnızca Kubernetes bildirimi veya Helm grafiği içeren depolarda da Trivy çalışmalı
has_k8s_manifest() {
  local f
  while IFS= read -r f; do
    grep -q '^apiVersion:' "$f" && grep -q '^kind:' "$f" && return 0
  done < <(find_files '*.yaml' '*.yml')
  return 1
}
if [[ -n "$(find_files 'Dockerfile' 'Dockerfile.*' '*.Dockerfile' '*.tf' 'Chart.yaml' | head -1)" ]] || has_k8s_manifest; then
  STACKS+=(infra)
fi
# GitHub Actions workflow'ları, bileşik action tanımları ve Dependabot yapılandırması. Dosyalar find_files'tan
# gelir; zizmor'a dizin verilseydi node_modules gibi budanan klasörlerdeki action.yml'leri de tarardı.
mapfile -t CICD_FILES < <(find_files '*.yml' '*.yaml' \
  | grep -E '/\.github/workflows/[^/]+\.ya?ml$|/action\.ya?ml$|/\.github/dependabot\.ya?ml$')
[[ ${#CICD_FILES[@]} -gt 0 ]] && STACKS+=(cicd)
log "Hedef: $TARGET"
log "Algılanan yığınlar: ${STACKS[*]:-(yok)}"
printf '%s\n' "${STACKS[@]}" > "$OUT/_stacks.txt"
has_stack() { [[ " ${STACKS[*]} " == *" $1 "* ]]; }
mapfile -t DENO_LOCKS < <(find_files deno.lock)

# ---------------------------------------------------------------- gitleaks
if enabled gitleaks; then
  if have gitleaks; then
    log "gitleaks: sızdırılmış sırlar aranıyor"
    # Ham rapor sırrı içerir: rapor dizini dışında tutulur, Supabase rolü okunduktan sonra maskelenip silinir
    raw_dir="$(mktemp -d)"
    args=(--report-format json --report-path "$raw_dir/gitleaks.json" --exit-code 0 --no-banner)
    # --config projenin kendi dosyasını ezerdi
    [[ -e "$TARGET/.gitleaks.toml" ]] || args+=(--config "$TOOLKIT_DIR/rules/gitleaks.toml")
    if git -C "$TARGET" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
      [[ -n "$DIFF_BASE" ]] && args+=(--log-opts="$DIFF_BASE..HEAD")
      gitleaks git "$TARGET" "${args[@]}" >/dev/null 2>"$OUT/gitleaks.log"
    else
      gitleaks dir "$TARGET" "${args[@]}" >/dev/null 2>"$OUT/gitleaks.log"
    fi
    rc=$?
    if [[ $rc -eq 0 ]]; then
      "$PYTHON" "$TOOLKIT_DIR/scripts/gitleaks_redact.py" "$raw_dir/gitleaks.json" "$OUT/gitleaks.json" 2>>"$OUT/gitleaks.log"
      rc=$?
    fi
    rm -rf "$raw_dir"
    [[ $rc -eq 0 ]] && status gitleaks ok || status gitleaks error "$(tail -1 "$OUT/gitleaks.log")"
  else status gitleaks missing "gitleaks kurulu değil"; fi
fi

# ---------------------------------------------------------------- osv-scanner (Python, Dart, NuGet, npm kilit dosyaları)
if enabled osv; then
  if have osv-scanner; then
    log "osv-scanner: bağımlılık açıkları"
    osv-scanner scan source -r --format json "$TARGET" > "$OUT/osv.json" 2>"$OUT/osv.log"
    rc=$?
    case $rc in
      0|1) status osv ok ;;
      128) status osv skipped "kilit dosyası bulunamadı"; rm -f "$OUT/osv.json" ;;
      *) status osv error "çıkış kodu $rc: $(tail -1 "$OUT/osv.log")" ;;
    esac
  else status osv missing "osv-scanner kurulu değil"; fi
fi

# ---------------------------------------------------------------- deno.lock (OSV-Scanner okumaz; npm paketleri aktarılarak taranır)
rm -f "$OUT"/osv-deno-*
if enabled osv && have osv-scanner && [[ ${#DENO_LOCKS[@]} -gt 0 ]]; then
  log "osv-scanner: deno.lock"
  i=0; ran=0; bad=(); notes=()
  for l in "${DENO_LOCKS[@]}"; do
    lock_rel="${l#"$TARGET"/}"; work="$OUT/_deno-$i"; mkdir -p "$work"
    if counts="$("$PYTHON" "$TOOLKIT_DIR/scripts/deno_lock.py" npm "$l" "$work/package-lock.json" 2>"$OUT/osv-deno-$i.log")"; then
      read -r npm_n jsr_n remote_n <<<"$counts"
      notes+=("$lock_rel: $npm_n npm paketi; $jsr_n jsr ve $remote_n uzak modül OSV kapsamında değil")
      if [[ $npm_n -gt 0 ]]; then
        echo "$lock_rel" > "$OUT/osv-deno-$i.source"
        (cd "$work" && osv-scanner scan source --format json -L package-lock.json) > "$OUT/osv-deno-$i.json" 2>>"$OUT/osv-deno-$i.log"
        [[ $? -le 1 ]] && ran=1 || bad+=("$lock_rel")
      fi
    else bad+=("$lock_rel"); fi
    rm -rf "$work"  # raporlar projenin içindeyse SBOM bu dosyayı projenin parçası sanmasın
    i=$((i+1))
  done
  if [[ ${#bad[@]} -gt 0 ]]; then status osv-deno error "taranamadı: ${bad[*]}, osv-deno-*.log'a bakın"
  elif (( ran )); then status osv-deno ok "${notes[*]}"
  else status osv-deno skipped "${notes[*]}"; fi
fi

# ---------------------------------------------------------------- bağımlılık kapsamı
# Kilit dosyası olmayan manifest OSV'ye görünmez; "kilit dosyası yok" temiz sonuç sanılmamalı
has_nearby() {  # has_nearby <dizin> <desen>...  (dizinde veya TARGET'a kadar üst dizinlerde; workspace kilitleri kökte olur)
  local dir="$1" p f; shift
  while :; do
    for p in "$@"; do
      for f in "$dir"/$p; do [[ -e "$f" ]] && return 0; done
    done
    [[ "$dir" == "$TARGET" || "$dir" == "/" ]] && return 1
    dir="$(dirname "$dir")"
  done
}
if enabled osv; then
  PY_LOCKS=('requirements*.txt' poetry.lock uv.lock pdm.lock Pipfile.lock pylock.toml)
  uncovered=()
  while IFS= read -r m; do
    locks=()
    case "$(basename "$m")" in
      pyproject.toml) grep -Eq '^dependencies[[:space:]]*=|^\[tool\.poetry\.dependencies\]' "$m" && locks=("${PY_LOCKS[@]}") ;;
      setup.py) grep -q 'install_requires' "$m" && locks=("${PY_LOCKS[@]}") ;;
      Pipfile) locks=("${PY_LOCKS[@]}") ;;
      pubspec.yaml) locks=(pubspec.lock) ;;
      package.json) grep -q 'ependencies"' "$m" && locks=(package-lock.json yarn.lock pnpm-lock.yaml bun.lock) ;;
      deno.json|deno.jsonc) grep -q '"imports"' "$m" && locks=(deno.lock) ;;
    esac
    [[ ${#locks[@]} -gt 0 ]] && ! has_nearby "$(dirname "$m")" "${locks[@]}" && uncovered+=("${m#"$TARGET"/}")
  done < <(find_files pyproject.toml setup.py Pipfile pubspec.yaml package.json deno.json deno.jsonc)
  if [[ ${#uncovered[@]} -gt 0 ]]; then
    status dependencies error "kilit dosyası olmadığı için taranmadı: ${uncovered[*]:0:5}"
  fi
fi

# ---------------------------------------------------------------- pip-audit (requirements*.txt)
if enabled pip-audit && has_stack python; then
  if have pip-audit; then
    mapfile -t reqs < <(find_files 'requirements*.txt' | grep -v requirements-tools.txt)
    if [[ ${#reqs[@]} -eq 0 ]]; then status pip-audit skipped "requirements dosyası yok (kilit dosyaları osv ile tarandı)"
    else
      i=0; ok=1
      for r in "${reqs[@]}"; do
        log "pip-audit: ${r#$TARGET/}"
        echo "${r#$TARGET/}" > "$OUT/pip-audit-$i.source"
        pip-audit -r "$r" --format json --output "$OUT/pip-audit-$i.json" --progress-spinner off >/dev/null 2>"$OUT/pip-audit-$i.log"
        [[ $? -le 1 ]] || ok=0
        i=$((i+1))
      done
      (( ok )) && status pip-audit ok || status pip-audit error "bazı dosyalar çözümlenemedi, pip-audit-*.log'a bakın"
    fi
  else status pip-audit missing "pip-audit kurulu değil"; fi
fi

# ---------------------------------------------------------------- bandit
if enabled bandit && has_stack python; then
  if have bandit; then
    log "bandit: Python statik analiz"
    excl=""; for d in "${PRUNE_DIRS[@]}" tests test; do excl+="*/$d/*,"; done
    bandit -r "$TARGET" -q -f json -o "$OUT/bandit.json" -x "${excl%,}" 2>"$OUT/bandit.log"
    [[ $? -le 1 ]] && status bandit ok || status bandit error "$(tail -1 "$OUT/bandit.log")"
  else status bandit missing "bandit kurulu değil"; fi
fi

# ---------------------------------------------------------------- semgrep
if enabled semgrep; then
  if have semgrep; then
    log "semgrep: çok dilli statik analiz"
    sg_args=(scan --json --output "$OUT/semgrep.json" --metrics=off --quiet --disable-version-check)
    for d in "${PRUNE_DIRS[@]}"; do sg_args+=(--exclude "$d"); done
    local_rules=(--config "$TOOLKIT_DIR/rules/semgrep")
    [[ -d "$TARGET/.semgrep" ]] && local_rules+=(--config "$TARGET/.semgrep")
    semgrep "${sg_args[@]}" --config "${SEMGREP_CONFIG:-p/default}" "${local_rules[@]}" "$TARGET" 2>"$OUT/semgrep.log"
    rc=$?
    if [[ $rc -gt 1 ]]; then
      log "semgrep: kural kayıt defterine ulaşılamadı, yalnızca yerel kurallarla tekrar deneniyor"
      semgrep "${sg_args[@]}" "${local_rules[@]}" "$TARGET" 2>>"$OUT/semgrep.log"
      rc=$?
      [[ $rc -le 1 ]] && status semgrep partial "kayıt defteri kuralları atlandı, yalnızca yerel kurallar çalıştı" || status semgrep error "$(semgrep_error)"
    else status semgrep ok; fi
  else status semgrep missing "semgrep kurulu değil"; fi
fi

# ---------------------------------------------------------------- supabase (RLS politikaları, Edge Functions kimlik doğrulaması)
if enabled supabase && has_stack supabase; then
  log "supabase: RLS ve Edge Functions denetimi"
  if counts="$("$PYTHON" "$TOOLKIT_DIR/scripts/supabase_check.py" "$TARGET" "$OUT/supabase.json" "${SUPABASE_DIRS[@]}" 2>"$OUT/supabase.log")"; then
    read -r mig_n fn_n <<<"$counts"
    status supabase ok "$mig_n migration, $fn_n fonksiyon"
  else status supabase error "$(tail -1 "$OUT/supabase.log")"; fi
fi

# ---------------------------------------------------------------- trivy (Dockerfile, Terraform, Kubernetes yapılandırması)
if enabled trivy && has_stack infra; then
  if have trivy; then
    log "trivy: altyapı yapılandırması"
    trivy config --quiet --format json --output "$OUT/trivy.json" \
      --skip-dirs "**/node_modules" --skip-dirs "**/.venv" "$TARGET" 2>"$OUT/trivy.log"
    [[ $? -eq 0 ]] && status trivy ok || status trivy error "$(tail -1 "$OUT/trivy.log")"
  else status trivy missing "trivy kurulu değil"; fi
fi

# ---------------------------------------------------------------- zizmor (GitHub Actions güvenliği)
if enabled zizmor && has_stack cicd; then
  if have zizmor; then
    log "zizmor: GitHub Actions workflow'ları"
    # --offline: GitHub API'ye bağlı denetimler kapalı, sonuç ağdan bağımsız; token da verilmez.
    # --no-config: taranan depodaki zizmor.yml denetimleri kapatamasın. --no-ignores: satır içi ignore yorumlu
    # bulgular da gelir, özet bunları "bastırılan" listesinde gösterir. --no-exit-codes: sıfır dışı kod yalnızca
    # araç hatasıdır. Yollar hedefe göreli olsun diye hedef dizinden çalışır.
    rel_files=("${CICD_FILES[@]#"$TARGET"/}")
    (cd "$TARGET" && env -u GH_TOKEN -u GITHUB_TOKEN -u ZIZMOR_GITHUB_TOKEN -u ZIZMOR_CONFIG \
      zizmor --offline --no-config --no-ignores --no-exit-codes --no-progress --format json -- "${rel_files[@]}") \
      > "$OUT/zizmor.json" 2>"$OUT/zizmor.log"
    [[ $? -eq 0 ]] && status zizmor ok || status zizmor error "$(tail -1 "$OUT/zizmor.log")"
  else status zizmor missing "zizmor kurulu değil"; fi
fi

# ---------------------------------------------------------------- actionlint (workflow doğruluğu)
# zizmor güvenliğe bakar; actionlint workflow'un çalışıp çalışmayacağına (söz dizimi, expression, needs, cron)
mapfile -t WORKFLOW_FILES < <(printf '%s\n' "${CICD_FILES[@]}" | grep -E '/\.github/workflows/[^/]+\.ya?ml$')
# Rapor dizini temizlenmez: atlanan ya da workflow'u kalmayan taramada önceki çalıştırmanın bulguları okunmasın
rm -f "$OUT/actionlint.json"
if enabled actionlint && [[ ${#WORKFLOW_FILES[@]} -gt 0 ]]; then
  if have actionlint; then
    log "actionlint: GitHub Actions workflow'ları"
    # Boş yapılandırma: taranan deponun .github/actionlint.yaml dosyası denetimleri kapatamasın.
    # actionlint'in shellcheck/pyflakes entegrasyonu kapalı: toolkit onları kurmaz; açık olsa sonuç makinede kurulu olup olmamalarına bağlı olurdu.
    # Çıkış kodu 0 = temiz, 1 = bulgu var; diğerleri araç hatası.
    : > "$OUT/_actionlint-config.yaml"
    rel_files=("${WORKFLOW_FILES[@]#"$TARGET"/}")
    (cd "$TARGET" && actionlint -config-file "$OUT/_actionlint-config.yaml" -no-color -shellcheck= -pyflakes= \
      -format '{{json .}}' -- "${rel_files[@]}") > "$OUT/actionlint.json" 2>"$OUT/actionlint.log"
    rc=$?
    [[ $rc -le 1 ]] && status actionlint ok || status actionlint error "$(tail -1 "$OUT/actionlint.log")"
  else status actionlint missing "actionlint kurulu değil"; fi
fi

# ---------------------------------------------------------------- trivy image (konteyner imajı)
if [[ -n "$IMAGE" ]] && enabled trivy; then
  if have trivy; then
    log "trivy: $IMAGE imajı"
    trivy image --quiet --format json --output "$OUT/trivy-image.json" "$IMAGE" 2>"$OUT/trivy-image.log"
    [[ $? -eq 0 ]] && status trivy-image ok || status trivy-image error "$(tail -1 "$OUT/trivy-image.log")"
  else status trivy-image missing "trivy kurulu değil"; fi
fi

# ---------------------------------------------------------------- SBOM (CycloneDX; açık taraması yapmaz)
if enabled sbom; then
  if have trivy; then
    log "sbom: bileşen listesi"
    trivy fs --quiet --format cyclonedx --output "$OUT/sbom.cdx.json" \
      --skip-dirs "**/node_modules" --skip-dirs "**/.venv" "$TARGET" 2>"$OUT/sbom.log"
    rc=$?
    # Trivy deno.lock okumaz
    if [[ $rc -eq 0 && ${#DENO_LOCKS[@]} -gt 0 ]]; then
      "$PYTHON" "$TOOLKIT_DIR/scripts/deno_lock.py" sbom "$OUT/sbom.cdx.json" "${DENO_LOCKS[@]}" 2>>"$OUT/sbom.log"
      rc=$?
    fi
    [[ $rc -eq 0 ]] && status sbom ok || status sbom error "$(tail -1 "$OUT/sbom.log")"
  else status sbom missing "trivy kurulu değil"; fi
fi

# ---------------------------------------------------------------- dotnet (NuGet açıkları)
if enabled dotnet && has_stack dotnet; then
  if have dotnet; then
    mapfile -t sols < <(find_files '*.sln' '*.slnx')
    [[ ${#sols[@]} -eq 0 ]] && mapfile -t sols < <(find_files '*.csproj')
    i=0; ok=1
    for s in "${sols[@]}"; do
      log "dotnet: ${s#$TARGET/}"
      # Linux'ta WinForms/WPF projelerinin restore edilebilmesi için EnableWindowsTargeting
      if dotnet restore "$s" -p:EnableWindowsTargeting=true >"$OUT/dotnet-$i.log" 2>&1; then
        dotnet list "$s" package --vulnerable --include-transitive --format json > "$OUT/dotnet-$i.json" 2>>"$OUT/dotnet-$i.log" || ok=0
      else ok=0; fi
      i=$((i+1))
    done
    (( ok )) && status dotnet ok || status dotnet error "restore başarısız (packages.config kullanan eski projeler desteklenmez), dotnet-*.log'a bakın"
  else status dotnet missing "dotnet SDK kurulu değil"; fi
fi

# ---------------------------------------------------------------- özet
"$PYTHON" "$TOOLKIT_DIR/scripts/summarize.py" --reports "$OUT" --target "$TARGET" --fail-on "$FAIL_ON" "${SUMMARY_ARGS[@]}"
