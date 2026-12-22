# Değişiklik günlüğü

Biçim [Keep a Changelog](https://keepachangelog.com/tr/1.1.0/) düzenini izler. **Davranış değişiklikleri** başlığı,
güncelleyen projelerde tarama sonucunu veya kurulumu değiştirebilecek maddeleri içerir.

## [v2.6.2] - 2026-12-22

### Davranış değişiklikleri

- `scan.sh`'e değeri verilmeyen seçenek (`--path` gibi) veya geçersiz `--fail-on` artık tarama başlamadan `2` (kullanım
  hatası) döner. Önceki sürümler değersiz seçenekte `1` dönüyordu ve bu "eşik üstü bulgu var" ile karışıyordu.
- Şablondaki derin tarama aynı anda tek çalışır; yeni tetikleme sıraya girer, çalışan tarama kesilmez.

### Değişti

- Semgrep 1.187.0, Schemathesis 4.35.3, strix-agent 1.8.0.
- GitHub Actions sabitlemeleri güncel ana sürümlere çekildi.
- README, Docker imajının ağsız ortamda hangi taramaları yapamadığını belirtir.

### Düzeltildi

- Docker imajındaki Debian paketleri her yayında güncellenir; önceden önbellekteki eski katman kullanılabiliyordu.

### Eklendi

- `CHANGELOG.md`. Sürüm etiketlerinde imaj yayınından sonra GitHub Release otomatik açılır.
- CI, birim testlerinin kapsamını (testlerin başlattığı Python süreçleri dahil) iş özetinde raporlar.

## [v2.6.1] - 2026-12-17

### Düzeltildi

- Docker imajı root olmayan kullanıcıyla çalışırken Semgrep'in ayar dizinine yazamaması.
- İmaj yayın kapısı yalnızca toolkit'in sürümünü belirlediği katmanlardaki (Debian ve Python paketleri) açıklarda durur;
  araç ikilileri ve .NET SDK'daki açıklar iş özetinde raporlanır.

## [v2.6.0] - 2026-12-17

v2.1–v2.5 ayrı sürüm olarak yayımlanmadı, etiketleri yoktur; içerikleri bu sürümdedir.

### Davranış değişiklikleri

- `toolkit-ref` verilmeyen çağrılarda betikler artık `main`'den değil, workflow'un ait olduğu sürüm etiketinden alınır.
  Dal adı verilirse iş özetinde uyarı çıkar, tarama sürer.
- Docker imajı root olmayan kullanıcıyla çalışır: Linux'ta `docker run`'a `--user "$(id -u):$(id -g)"` ekleyin.
- Python araçları geçişli bağımlılıklarıyla birlikte hash'li kilit dosyasından (`--require-hashes`) kurulur; özeti
  tutmayan paket kurulmaz.
- `--with-dotnet` ve `:dotnet` imajı .NET SDK'yı LTS kanalından değil sabit sürümden (10.0.405, SHA-512 doğrulamalı)
  kurar. deep-scan'in Flutter derlemesi sabit sürümle yapılır.
- pre-commit'teki gitleaks CI'daki sürüme (`v8.30.1`) çekildi.
- GitHub Actions dosyası olan depolar artık zizmor ve actionlint ile, Node.js/TypeScript kodu yeni Semgrep kurallarıyla
  da taranır; yeni bulgular eşiği aşabilir.

### Eklendi

- GitHub Actions taraması: zizmor (güvenlik) ve actionlint (doğruluk).
- Node.js ve TypeScript için Semgrep kuralları.
- Docker imajlarında Cosign imzası, SLSA build provenance ve CycloneDX SBOM attestation'ı.

### Değişti

- `summarize.py` araç başına ayrıştırıcı modüllere bölündü; çıktılar golden testlerle karşılaştırılır.

## [v2.0.3] - 2026-11-23

### Davranış değişiklikleri

- Tarama, projeyi job token'ını diske yazmadan alır.
- Temiz biten araç SARIF'te boş run alır, böylece düzeltilen bulguların Security sekmesindeki uyarıları kapanır.
- pre-commit artık büyük/küçük harften bağımsız olarak `*.env`, `.envrc`, `*.key`, SSH özel anahtarları ve
  `service-account*.json` dosyalarını da engeller; bu dosyaları bilerek commit'leyen projelerde commit'ler durur.
- Dependabot toolkit sürümünü tek başına yükseltmez, toolkit `copier recopy` ile güncellenir.

## [v2.0.2] - 2026-11-06

### Davranış değişiklikleri

- `supabase/` klasörü olan projelerde yeni Supabase denetimi çalışır ve RLS bulguları eşiği aşabilir.
- Eski biçim Supabase `anon` JWT'si artık `critical` değil `low` raporlanır.
- `deno.lock` taranır.

## [v2.0.1] - 2026-11-03

### Davranış değişiklikleri

- Eksik tarama artık `3` ile başarısız olur (bkz. README, Çıkış kodları).
- `.security-ignore.yml` kayıtlarında `reason` ve `expires` zorunludur; eksik kayıtlar bulguyu bastırmaz.
- PR'da eşik yalnızca yeni bulgulara uygulanır.
- Strix'in doğrulanmış bulgusu işi başarısız yapar.
- `GITLEAKS_VERSION` gibi sürüm değişkenleri kaldırıldı.
- Şablondaki Dependabot'a 7 günlük bekleme süresi eklendi.

### Eklendi

- CycloneDX SBOM, `--image` ile konteyner imajı taraması ve derin taramada tek birleşik rapor.

## [v2] - 2026-11-02

### Davranış değişiklikleri

- DefectDojo entegrasyonu ve girdileri kaldırıldı; bulgu takibi için SARIF ve `.security-ignore.yml` kullanılır.

### Eklendi

- Schemathesis'te iki kullanıcılı IDOR kontrolü ve FastAPI için yetki matrisi şablonu.

## [v1] - 2026-11-01

- İlk sürüm.
