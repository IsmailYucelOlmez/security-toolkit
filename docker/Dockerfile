# Tüm tarama araçlarını içeren imaj — GitHub Actions'ın olmadığı ortamlar (fabrika ağı,
# yerel makine, GitLab/Jenkins) için. CI ile aynı scan.sh'i çalıştırır.
#
#   docker build -f docker/Dockerfile -t security-toolkit .
#   docker build -f docker/Dockerfile --build-arg WITH_DOTNET=true -t security-toolkit:dotnet .
#   docker run --rm -v "$PWD:/src" --user "$(id -u):$(id -g)" security-toolkit [--fail-on high] [--skip trivy]
#
# Tarama, projenin kodunu çalıştırabilir (pip-audit paket derler); bu yüzden imaj root olarak çalışmaz.
# Linux'ta --user, raporların bağlanan klasöre yazılabilmesi için gerekir.
FROM python:3.12-slim-bookworm@sha256:e697c81897302a4c4333bade000d98038fbb21eb064f8ee1fd42d02ebcd9d337

ARG WITH_DOTNET=false

ENV SECURITY_TOOLS_DIR=/opt/security-tools \
    PATH=/opt/security-tools/bin:$PATH \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    DOTNET_NOLOGO=1 \
    # --user ile verilen UID'nin passwd kaydı yoktur; araçların önbellek ve ayarları yazılabilir bir yerde olmalı
    HOME=/tmp \
    TRIVY_CACHE_DIR=/opt/security-tools/trivy-cache

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

# Değeri her yayında değişir: aşağıdaki katman önbellekten gelirse apt-get upgrade çalışmaz, yeni düzeltmeler imaja girmez
ARG APT_REFRESH=

# hadolint ignore=DL3008
RUN apt-get update \
 # Taban imaj digest'le sabit; sonradan çıkan Debian güvenlik düzeltmeleri yayın taramasını geçmek için alınır
 && apt-get upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends git curl ca-certificates \
 && if [ "$WITH_DOTNET" = "true" ]; then apt-get install -y --no-install-recommends libicu72; fi \
 && rm -rf /var/lib/apt/lists/* \
 # Bağlanan repo farklı kullanıcıya ait olabilir
 && git config --system --add safe.directory '*'

COPY scripts/ /opt/security-toolkit/scripts/
COPY rules/ /opt/security-toolkit/rules/
COPY docker/entrypoint.sh /opt/security-toolkit/docker/entrypoint.sh

RUN extra=(); [ "$WITH_DOTNET" = "true" ] && extra+=(--with-dotnet); \
    bash /opt/security-toolkit/scripts/install-tools.sh "${extra[@]}" \
 && gitleaks version && osv-scanner --version && trivy --version && bandit --version && semgrep --version && zizmor --version && actionlint -version \
 && chmod +x /opt/security-toolkit/scripts/*.sh /opt/security-toolkit/docker/entrypoint.sh

# Trivy kural paketini imaja göm: çevrimdışı ortamlarda da yapılandırma taraması çalışsın (başarısızlık kritik değil)
RUN trivy config --quiet --format json /opt/security-toolkit/rules >/dev/null || echo "trivy kural paketi önceden indirilemedi"; \
    # Her UID önbelleği güncelleyebilsin (kapsayıcı içinde, geçici)
    mkdir -p "$TRIVY_CACHE_DIR" && chmod -R a+rwX "$TRIVY_CACHE_DIR" \
 && useradd --uid 10001 --no-create-home --home-dir /tmp --shell /usr/sbin/nologin scanner \
    # Araçlar yukarıda root olarak çalışıp HOME'a (/tmp) yalnızca root'un yazabildiği ayar dosyaları bıraktı
    # (ör. /tmp/.semgrep/settings.yml); kalırsa root olmayan her kullanıcıda Semgrep açılışta çöker
 && find /tmp -mindepth 1 -delete

USER 10001

WORKDIR /src
ENTRYPOINT ["/opt/security-toolkit/docker/entrypoint.sh"]
