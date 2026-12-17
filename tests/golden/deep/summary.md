## 🔐 Güvenlik taraması

❌ **Eşik aşıldı** — başarısızlık eşiği: `high` · yığınlar: python

🔴 critical: **1** · 🟠 high: **3** · 🟡 medium: **1** · 🔵 low: **2**

<details><summary>Araç durumu</summary>

| Araç | Durum | Not |
|---|---|---|
| zap | ✅ ok |  |
| mobsf | ✅ ok |  |
| Trivy (konteyner imajı) | ✅ ok |  |

</details>

| Derece | Araç | Bulgu | Konum | Düzeltme |
|---|---|---|---|---|
| 🔴 critical | trivy-image | openssl 1.0: t | `img (alpine)` | `1.1` |
| 🟠 high | mobsf | Yedeklenebilir | `manifest` |  |
| 🟠 high | schemathesis | GET /a: başka kullanıcının nesnesi okunabiliyor (IDOR) | `GET /a` |  |
| 🟠 high | zap | XSS | `https://s.test/a` |  |
| 🟡 medium | mobsf | Açık ağ trafiği | `network` |  |
| 🔵 low | schemathesis | GET /a: ST101 | `GET /a` |  |
| 🔵 low | zap | CSP yok | `https://s.test` |  |
