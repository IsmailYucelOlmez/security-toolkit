## 🔐 Güvenlik taraması

❌ **Eşik aşıldı** — başarısızlık eşiği: `high` · yığınlar: cicd

🔴 critical: **0** · 🟠 high: **3** · 🟡 medium: **0** · 🔵 low: **3**

_3 bulgu `.security-ignore.yml` ile bastırıldı._

<details><summary>Araç durumu</summary>

| Araç | Durum | Not |
|---|---|---|
| Semgrep (SAST) | ✅ ok |  |
| zizmor (GitHub Actions) | ✅ ok |  |
| actionlint (GitHub Actions) | ✅ ok |  |

</details>

| Derece | Araç | Bulgu | Konum | Düzeltme |
|---|---|---|---|---|
| 🟠 high | semgrep | kabuk enjeksiyonu | `.github/workflows/ci.yml:15` |  |
| 🟠 high | zizmor | [code injection via template expansion (may expand into attacker-controllable code)](https://docs.zizmor.sh/audits/#template-injection) | `.github/workflows/ci.yml:13` |  |
| 🟠 high | zizmor | [unpinned action reference (action is not pinned to a hash (required by blanket policy))](https://docs.zizmor.sh/audits/#unpinned-uses) | `.github/workflows/ci.yml:9` |  |
| 🔵 low | actionlint | [job "build" needs job "lint" which does not exist in this workflow](https://github.com/rhysd/actionlint/blob/main/docs/checks.md) | `.github/workflows/ci.yml:5` |  |
| 🔵 low | actionlint | [property "missing" is not defined in object type {}](https://github.com/rhysd/actionlint/blob/main/docs/checks.md) | `.github/workflows/ci.yml:14` |  |
| 🔵 low | zizmor | [credential persistence through GitHub Actions artifacts (does not set persist-credentials: false)](https://docs.zizmor.sh/audits/#artipacked) | `.github/workflows/ci.yml:9` |  |
