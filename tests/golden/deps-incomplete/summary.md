## 🔐 Güvenlik taraması

❌ **Eşik aşıldı** — başarısızlık eşiği: `medium` · yığınlar: python, supabase, dotnet

🔴 critical: **1** · 🟠 high: **2** · 🟡 medium: **0** · 🔵 low: **0**

**Şu araçlar tam çalışmadı:** SBOM (CycloneDX) (error), Trivy (altyapı yapılandırması) (missing), Bandit (Python SAST) (error). Bu sonuç temiz tarama sayılmaz.

_1 OSV bulgusu atlandı: pip-audit bu paketleri başka sürüme çözdü. Sürümleri kilit dosyasıyla sabitlemek kurulumu tekrarlanabilir kılar._

<details><summary>Araç durumu</summary>

| Araç | Durum | Not |
|---|---|---|
| OSV-Scanner (bağımlılıklar) | ✅ ok |  |
| OSV-Scanner (deno.lock) | ✅ ok | 1 npm paketi |
| pip-audit (Python bağımlılıkları) | ✅ ok |  |
| dotnet (NuGet bağımlılıkları) | ✅ ok |  |
| SBOM (CycloneDX) | ❌ error | sbom.cdx.json: rapor biçimi tanınmadı |
| Trivy (altyapı yapılandırması) | ➖ missing | trivy kurulu değil |
| Bandit (Python SAST) | ❌ error | rapor dosyası oluşmadı |

</details>

| Derece | Araç | Bulgu | Konum | Düzeltme |
|---|---|---|---|---|
| 🔴 critical | dotnet | [System.Text.Json 8.0.0: bilinen açık (dolaylı bağımlılık)](https://github.com/advisories/GHSA-hh2w-p6rv-4g7w) | `/src/desktop/Desktop.csproj` |  |
| 🟠 high | dotnet | [System.Data.SqlClient 4.8.5: bilinen açık](https://github.com/advisories/GHSA-98g6-xh36-x2p7) | `/src/desktop/Desktop.csproj` |  |
| 🟠 high | osv | [form-data 4.0.5: CVE-2](https://osv.dev/vulnerability/GHSA-a) | `C:/gecici/package-lock.json` | `4.0.6` |
