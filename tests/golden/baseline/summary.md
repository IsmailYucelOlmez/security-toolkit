## 🔐 Güvenlik taraması

❌ **Eşik aşıldı** — başarısızlık eşiği: `medium` · yığınlar: —

🔴 critical: **3** · 🟠 high: **6** · 🟡 medium: **5** · 🔵 low: **2**

Taban dala göre **8 yeni**, 8 mevcut bulgu. Eşik yalnızca yeni bulgulara uygulanır.

_2 bulgu `.security-ignore.yml` ile bastırıldı._

**Bastırma dosyasında dikkat gerektiren kayıtlar:**

- `fastapi-debug-enabled`: süresi doldu (2000-01-01)

<details><summary>Araç durumu</summary>

| Araç | Durum | Not |
|---|---|---|

</details>

| Derece | Araç | Bulgu | Konum | Düzeltme |
|---|---|---|---|---|
| 🆕 🔴 critical | dotnet | [System.Text.Json 8.0.0: bilinen açık (dolaylı bağımlılık)](https://github.com/advisories/GHSA-hh2w-p6rv-4g7w) | `/src/desktop/Desktop.csproj` |  |
| 🔴 critical | gitleaks | Sızdırılmış sır: Google API Key | `mobile/lib/api.dart:3` |  |
| 🆕 🔴 critical | osv | [requests 2.19.0: 2 bilinen açık (CVE-2018-18074, CVE-2023-32681)](https://osv.dev/vulnerability/GHSA-x84v-xcm2-53pg) | `backend/requirements.txt` | `2.31.0` |
| 🟠 high | dotnet | [System.Data.SqlClient 4.8.5: bilinen açık](https://github.com/advisories/GHSA-98g6-xh36-x2p7) | `/src/desktop/Desktop.csproj` |  |
| 🟠 high | semgrep | JWT imza doğrulaması kapatılmış | `backend/app/auth.py:12` |  |
| 🟠 high | trivy | [Image user should not be 'root': Specify at least 1 USER command in Dockerfile with non-root user as argument](https://avd.aquasec.com/misconfig/ds002) | `backend/Dockerfile:1` |  |
| 🟠 high | zizmor | [use of fundamentally insecure workflow trigger (pull_request_target is almost always used insecurely)](https://docs.zizmor.sh/audits/#dangerous-triggers) | `.github/workflows/ci.yml:3` |  |
| 🆕 🟠 high | zizmor | [code injection via template expansion (may expand into attacker-controllable code)](https://docs.zizmor.sh/audits/#template-injection) | `.github/workflows/ci.yml:13` |  |
| 🟠 high | zizmor | [unpinned action reference (action is not pinned to a hash (required by blanket policy))](https://docs.zizmor.sh/audits/#unpinned-uses) | `.github/workflows/ci.yml:9` |  |
| 🆕 🟡 medium | bandit | subprocess: t | `backend/app/main.py:5` |  |
| 🟡 medium | osv | [http 0.12.0: http before 0.13.3 vulnerable to header injection](https://osv.dev/vulnerability/GHSA-4rgh-jx4f-qfcq) | `mobile/pubspec.lock` | `0.13.3` |
| 🆕 🟡 medium | pip-audit | [requests 2.19.0: PYSEC-2099-1](https://osv.dev/vulnerability/PYSEC-2099-1) | `backend/requirements.txt` | `2.40.0` |
| 🆕 🟡 medium | semgrep | debug | `backend/app/main.py:3` |  |
| 🟡 medium | zizmor | [insufficient cooldown in Dependabot updates (insufficient implicit default-days (less than 7))](https://docs.zizmor.sh/audits/#dependabot-cooldown) | `.github/dependabot.yml:3` |  |
| 🆕 🔵 low | trivy | No HEALTHCHECK defined: Add HEALTHCHECK | `backend/Dockerfile` |  |
| 🆕 🔵 low | zizmor | [credential persistence through GitHub Actions artifacts (does not set persist-credentials: false)](https://docs.zizmor.sh/audits/#artipacked) | `.github/workflows/ci.yml:9` |  |
