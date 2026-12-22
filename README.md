# security-toolkit

Tüm projeler için tek yerden yönetilen güvenlik otomasyonu: Python/FastAPI, Flutter ve C#/.NET
projelerini algılar, uygun araçları çalıştırır, sonuçları tek rapora toplar.

| Katman | Ne zaman | Ne yapar |
|---|---|---|
| **pre-commit** | Her commit | Sır sızıntısı, `.env`/anahtar dosyaları, Python SAST (hızlı) |
| **security-scan** workflow | Her PR / push / haftalık | Sırlar, bağımlılık açıkları, SAST, altyapı yapılandırması |
| **deep-scan** workflow | Haftalık / sürüm öncesi | Staging'e karşı Schemathesis, ZAP, Strix, MobSF |
| **Docker imajı** | CI olmayan ortamlar | Aynı taramayı tek komutla (fabrika ağı, Windows makineler; ağsızsa bkz. [Docker](#docker)) |
| **security-review** skill | İstendiğinde | Bulguları doğrular, araçların kaçırdıklarını arar, düzeltir |

## Hangi araç neyi tarar

| Araç | Python | Flutter | C# / .NET | Node / TS | Docker / IaC | GitHub Actions |
|---|:-:|:-:|:-:|:-:|:-:|:-:|
| Gitleaks — sızdırılmış sırlar | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| OSV-Scanner — bağımlılık açıkları (kilit dosyaları, `deno.lock` dahil) | ✅ | ✅ `pubspec.lock` | ✅ `packages.lock.json` | ✅ npm/yarn/pnpm/bun | | |
| pip-audit — `requirements*.txt` | ✅ | | | | | |
| Bandit — Python SAST | ✅ | | | | | |
| Semgrep — `p/default` + `rules/semgrep` özel kuralları | ✅ | ✅ | ✅ | ✅ | | |
| `dotnet list package --vulnerable` | | | ✅ | | | |
| Trivy — Dockerfile, Terraform, Kubernetes | | | | | ✅ | |
| zizmor — workflow, bileşik action ve `dependabot.yml` | | | | | | ✅ |
| actionlint — workflow söz dizimi ve expression hataları | | | | | | ✅ |

zizmor, `.github/workflows/*.yml`, `action.yml` veya `.github/dependabot.yml` bulunan depolarda çevrimdışı çalışır
(`--offline`): şablon enjeksiyonu, `pull_request_target` gibi tehlikeli tetikleyiciler, SHA'ya sabitlenmemiş aksiyonlar,
aşırı `permissions`, checkout kimlik bilgisinin kalması gibi sorunları bulur. GitHub API'si gerektiren denetimler
(bilinen açıklı aksiyon, sahte commit) kapalıdır, sonuç ağa bağlı değildir. `node_modules` gibi budanan klasörler
taranmaz. Taranan deponun `zizmor.yml` dosyası okunmaz (`--no-config`), yani PR bir denetimi kapatamaz. Düşük güvenli
bulgular bir derece düşürülür. Semgrep aynı sorunu bulduysa tek kayıt kalır (`also_found_by: semgrep`): eşleşme aynı
satırda aranır, `pull_request_target` checkout'u ise aynı dosyadaki tetikleyici bulgusuyla birleşir. Semgrep kural adıyla
yazılmış bastırma kayıtları (`id: run-shell-injection`) birleşik kayıtta da geçerlidir.
Satır içi `# zizmor: ignore[template-injection]` bulguyu bastırır ama gizlemez: bulgu özetin bastırılanlar listesinde
görünür. Süreli bastırma için `.security-ignore.yml` içinde `tool: zizmor` ve denetim adı (`id: artipacked`).

actionlint yalnızca `.github/workflows/*.yml` dosyalarına bakar ve workflow'un çalışıp çalışmayacağını denetler:
YAML/söz dizimi, tanımsız `steps.*.outputs` gibi expression hataları, olmayan `needs`, geçersiz cron, bilinmeyen
runner etiketi veya action input'u. Bu bulgular `low` derecededir; kimlik bilgisini düz yazan `container` `high`,
`run:` içine gömülen güvenilmeyen girdi `medium` sayılır. Bu ikisini zizmor da bulursa tek kayıt kalır
(`also_found_by: actionlint`); çok satırlı `run: |` bloğunda eşleşme ifadenin geçtiği satırda aranır. Taranan deponun
`.github/actionlint.yaml` dosyası okunmaz, yani PR denetimi kapatamaz; self-hosted runner etiketleri bu yüzden `low`
bulgu olarak görünebilir. actionlint'in shellcheck/pyflakes entegrasyonu taramada kapalıdır: toolkit bu araçları kurmaz
ve sonuç makinede kurulu olup olmamalarına bağlı olmamalıdır. Bastırmak için `tool: actionlint` ve denetim adı
(`id: job-needs`, `id: runner-label`). zizmor'a katılan güvenilmeyen girdi ve kimlik bilgisi bulguları zizmor kaydı
olarak kalır; onları zizmor'un denetim adıyla bastırın (`tool: zizmor`, `id: template-injection`). Satır içi
`# zizmor: ignore[...]` yorumu actionlint bulgusunu gizlemez, Semgrep'te olduğu gibi o bulgu ayrı kayıt olarak kalır.
actionlint v2.6.0'da eklendi: Docker imajı ve `security-scan.yml` onu kurar; yerel araç dizinini güncellemek için
`bash scripts/install-tools.sh` komutunu yeniden çalıştırın, yoksa workflow içeren depolarda tarama eksik (`3`) döner.

Özel Semgrep kuralları (`rules/semgrep/`) genel kural setlerinin kaçırdığı kalıpları yakalar:
FastAPI'de `*` CORS + kimlik bilgisi, debug modu, imzasız JWT, `text(f"...")` SQL; Flutter'da
gömülü API anahtarı, `SharedPreferences`'ta token, `badCertificateCallback`, şifresiz HTTP, Android manifestinde
`usesCleartextTraffic="true"`; C#'ta birleştirmeyle kurulan `SqlCommand` ve bağlantı cümlesinde parola.
Node/TypeScript'te: `origin: true` veya `"*"` + `credentials: true` CORS (Express `cors()`, NestJS `enableCors`),
istek girdisinden (`req`/`request`/`ctx` nesnesi, `searchParams`) gelen adrese `fetch`/`axios`/`got`/`http`
isteği (SSRF), istek girdisiyle `new Function`, satır içi `{__html: ...}` nesnesiyle verilen temizlenmemiş
`dangerouslySetInnerHTML`, hiç middleware'i olmayan Express `delete/put/patch/post` route'ları, `@UseGuards` (veya
`@Auth`/`@Roles`) olmayan NestJS yazma metotları ve `"use server"` dosyasında oturum kontrolü yapmayan
`export async function` server action'ları. Son üçü global korumayı (NestJS `APP_GUARD`, Next.js `middleware.ts`,
başka dosyadaki `app.use`) göremez; bu yüzden `medium` derecesindedir ve global koruma kullanıyorsanız
`.security-ignore.yml` ile gerekçesiyle bastırılır. Kapsam dışı kalanlar: route'a verilen yetki dışı middleware
(ör. `app.post(yol, rateLimit, h)`) korumalı sayılır; `app.route()`, parametreyle gelen `app`, ok fonksiyonu veya
satır içi server action'lar ve değişkende tutulan CORS/`__html` nesneleri sınanmaz.
`child_process`, `eval`, `vm`, açık yönlendirme ve doğrulanmadan çözülen JWT için `p/default` kuralları kullanılır;
aynı satır iki kez raporlanmasın diye bunlar yerel kurallarda tekrarlanmaz. Kurallar yalnızca `.js/.jsx/.ts/.tsx`
dosyalarına uygulanır, `package.json` olmayan (ör. Deno, `wwwroot`) kodda da çalışır. Supabase anahtarları Gitleaks'te,
Edge Function JWT doğrulaması Supabase denetiminde kalır; Node kuralları bunlarla çakışmaz.

Node projelerinde kilit dosyaları OSV-Scanner ile taranır.
`deno.lock` içindeki npm paketleri de taranır ve SBOM'a eklenir; bulgular `deno.lock` konumuyla raporlanır.
Gitleaks `rules/gitleaks.toml` ile çalışır: Supabase `sb_publishable_` anahtarı sır sayılmaz, `sb_secret_` sayılır.
Eski biçim Supabase JWT'lerinde rol okunur: `anon` anahtarı `low`, `service_role` anahtarı `critical` olarak raporlanır.
Rol okunduktan sonra sır maskelenir, raporlara hiç yazılmaz. Projede `.gitleaks.toml` varsa o kullanılır.

**Supabase:** `supabase/` klasörü olan projelerde migration'lar dosya adı sırasıyla okunur ve son durum denetlenir.
Sonradan düzeltilen sorun bulgu sayılmaz.

| Kural | Derece | Ne zaman |
|---|---|---|
| `supabase-table-without-rls` | high | `public` tablosunda RLS hiç açılmamış veya sonradan kapatılmış |
| `supabase-policy-always-true-write` | high | INSERT/UPDATE/DELETE/ALL politikası `using (true)` veya `with check (true)` |
| `supabase-policy-always-true-select` | low | SELECT politikası `using (true)`; herkese açık veri amaçlandıysa bastırın |
| `supabase-security-definer-search-path` | medium | `security definer` fonksiyonu `search_path` sabitlemiyor |
| `supabase-view-security-definer` | medium | `public` görünümü `security_invoker` olmadan tabloların RLS'ini atlıyor |
| `supabase-materialized-view-public` | medium | `public` şemasında materialized view (RLS uygulanmaz) |
| `supabase-function-unauthenticated-service-role` | high | `verify_jwt = false`, service_role/secret anahtar kullanılıyor ve kodda çağıranı doğrulayan bir iz yok |

`verify_jwt = false` tek başına bulgu değildir: `sb_publishable_` anahtarları JWT olmadığı için bu ayar gerekir.
Wildcard CORS da bulgu sayılmaz, çünkü Bearer token kullanan API'lerde tek başına açık değildir. Her taramada `sbom.cdx.json` (CycloneDX) üretilir; `--skip sbom` kapatır. Konteyner imajı için `--image REF` (workflow'da
`image:`) verin. Trivy, Dockerfile ve Terraform dışında Kubernetes bildirimi ve Helm grafiği içeren depolarda da çalışır.

## Kurulum (bir kez)

1. Bu klasörü GitHub'da **`security-toolkit`** adlı bir repo olarak yayınlayın. İçinde sır yok;
   **public** olması en kolayı. Private olacaksa projelerde `TOOLKIT_TOKEN` secret'ı gerekir.
2. `.github/workflows/selftest.yml` ilk push'ta testleri, `docker-publish.yml` imajı GHCR'ye yayınlar. Yayın önce
   testleri ve self-scan'i çalıştırır, sonra imajı tarar, imzalar ve attestation ekler (bkz. [İmajı doğrulama](#imajı-doğrulama)).
3. Kararlı bir sürüm etiketi koyun: `git tag v2.6.2 && git push --tags` (projelerde `@v2.6.2` kullanın).
   Şablon varsayılan olarak `v2.6.2` kullanır; bu etiket yoksa projelerde tarama başlamaz.
   Yeni sürüm hazırlarken `copier.yml`, `examples/security.yml` ve `security-scan.yml` ile `deep-scan.yml` içindeki
   `toolkit-ref` varsayılanı birlikte yeni etikete çekilir; ayrışırlarsa birim testleri kırılır. Etiketi bu commit'ten
   atın: aradaki sürede `@main` ile toolkit-ref vermeden çağrılan deep-scan eski etiketin hash'siz kilidini kuramaz.

## Bir projeye eklemek

**Önerilen — Copier şablonu** (workflow, pre-commit, Dependabot ve bastırma dosyası birlikte gelir):

```bash
pipx install copier
cd ~/projeler/rubricator
copier copy gh:OWNER/security-toolkit .
pre-commit install
```

Şablon güncellendiğinde tüm projelere uygulamak için her projede:

```bash
copier recopy -a .security-toolkit-answers.yml --defaults --overwrite
```

`.security-ignore.yml` korunur; diğer şablon dosyalarındaki elle yapılmış değişiklikler ezilir.
`copier update` kullanmayın: taşınan sürüm etiketinde eski ve yeni sürümü ayırt edemez, hata vermeden
hiçbir şey değiştirmez.

**v2.6.2'de davranış değişiklikleri:** `scan.sh`'e değeri verilmeyen seçenek (`--path` gibi) veya geçersiz `--fail-on`
artık tarama başlamadan `2` (kullanım hatası) döner; önceki sürümler değersiz seçenekte `1` dönüyordu ve bu "eşik üstü
bulgu var" ile karışıyordu. Şablondaki derin tarama aynı anda tek çalışır, yeni tetikleme sıraya girer.

**v2.1.0'da davranış değişiklikleri:** `toolkit-ref` verilmeyen çağrılarda betikler artık `main`'den değil, workflow'un
ait olduğu sürüm etiketinden alınır. Dal adı verilirse iş özetinde uyarı çıkar, tarama sürer. pre-commit'teki gitleaks
CI'daki sürüme (`v8.30.1`) çekildi. Python araçları geçişli bağımlılıklarıyla birlikte hash'li kilit dosyasından
(`--require-hashes`) kurulur; özeti tutmayan paket kurulmaz. Docker imajı root olmayan kullanıcıyla çalışır: Linux'ta
`docker run`'a `--user "$(id -u):$(id -g)"` ekleyin. `--with-dotnet` ve `:dotnet` imajı .NET SDK'yı LTS kanalından değil
sabit sürümden (10.0.405, SHA-512 doğrulamalı) kurar. deep-scan'in Flutter derlemesi sabit sürümle yapılır.

**v2.0.3'te davranış değişiklikleri:** Tarama, projeyi job token'ını diske yazmadan alır. Temiz biten araç SARIF'te boş
run alır, böylece düzeltilen bulguların Security sekmesindeki uyarıları kapanır. pre-commit artık büyük/küçük harften
bağımsız olarak `*.env`, `.envrc`, `*.key`, SSH özel anahtarları ve `service-account*.json` dosyalarını da engeller; bu
dosyaları bilerek commit'leyen projelerde commit'ler durur. Dependabot toolkit sürümünü tek başına yükseltmez, toolkit
`copier recopy` ile güncellenir.

**v2.0.2'de davranış değişiklikleri:** `supabase/` klasörü olan projelerde yeni Supabase denetimi çalışır ve RLS bulguları eşiği aşabilir. Eski biçim Supabase `anon` JWT'si artık `critical` değil `low` raporlanır. `deno.lock` taranır.

**v2.0.1'de davranış değişiklikleri:** Eksik tarama artık `3` ile başarısız olur (bkz. Çıkış kodları). `.security-ignore.yml`
kayıtlarında `reason` ve `expires` zorunludur; eksik kayıtlar bulguyu bastırmaz. PR'da eşik yalnızca yeni bulgulara uygulanır.
Strix'in doğrulanmış bulgusu işi başarısız yapar. `GITLEAKS_VERSION` gibi sürüm değişkenleri kaldırıldı.

**Eski sürümlerden geçiş:** v2'de DefectDojo girdileri kaldırıldı, deep-scan'e ikinci kullanıcı eklendi.
Cevap dosyası eski etiketi korur, bu yüzden geçişte etiketi açıkça verin. Yeni şablonu `v1`
workflow'uyla birlikte kullanmak çalışmaz. v2.0.1'de Dependabot'a 7 günlük bekleme süresi eklendi;
`v2` şablonuyla üretilen projelerin PR'ı bu bulgu yüzünden başarısız olur, güncelleyin.

```bash
copier recopy -a .security-toolkit-answers.yml --defaults --overwrite -d toolkit_ref=v2.6.2
```

**Elle:** `examples/security.yml` dosyasını projenin `.github/workflows/` klasörüne kopyalayın,
`OWNER` kısmını değiştirin; `pre-commit/.pre-commit-config.yaml` dosyasını proje köküne kopyalayın.

## Güvenli kullanım

Her proje taramada toolkit'teki kodu çalıştırır; bu yüzden şablon şunları uygular:

- **Sürüm sabitleme:** `toolkit_ref` dal adı kabul etmez. `v2.6.2` gibi bir etiket veya daha sıkı
  sabitleme için tam commit SHA'sı girin. Elle kurulumda `uses: ...@` ve `toolkit-ref` aynı olmalı;
  `toolkit-ref` verilmezse workflow'un ait olduğu sürümdeki varsayılan etiket kullanılır; dal adı verilirse uyarı çıkar.
- **Yalnızca gereken secret'lar:** `secrets: inherit` kullanılmaz, her secret açıkça aktarılır.
- **Sır tarayıcı:** Betterleaks kararlı v2 yayımlanana kadar (şu an `v2.0.0-rc.6`) Gitleaks'te kalınır; RC sürüm kurulmaz.
- **Araç bütünlüğü:** Gitleaks, OSV-Scanner, Trivy ve actionlint `scripts/tool-checksums.txt` içindeki sürümle kurulur, SHA-256
  özeti tutmayan dosya kurulmaz. Yükseltmek için sürüm notlarını okuyup
  `bash scripts/update-tool-checksums.sh <gitleaks> <osv-scanner> <trivy> <dotnet-sdk> <actionlint>` çalıştırın. Aksiyonlar commit SHA'sıyla,
  taban imaj, ZAP ve MobSF digest ile sabittir. Dependabot aksiyonları ve Dockerfile'ı günceller; ZAP digest'ini ve
  checksum dosyasını güncellemez. Python araçları (Bandit, pip-audit, Semgrep, zizmor) hash'li
  `scripts/requirements-tools.txt` kilidinden kurulur.

### Public projelerde raporlar

Workflow repo görünürlüğünü her çalışmada GitHub API'sinden okur. Repo public ise veya görünürlük
doğrulanamazsa tarama sonucu şöyle ele alınır:

| Çıktı | Public repoda |
|---|---|
| PR yorumu, iş özeti, tarama logu, rapor artifact'i | Bulgu yazılmaz |
| Security sekmesi (SARIF) | Push, zamanlanmış ve elle başlatılan taramalarda otomatik yüklenir; görünürlük doğrulanamazsa yüklenmez |
| PR'daki Code Scanning notları | Yüklenmez; okuma yetkisi olan herkes görebilirdi |
| Derin tarama | Çalışmaz, hata verir; çıktıları yalnızca log ve artifact'te tutulur |

PR hâlâ eşik aşılırsa başarısız olur; bu da bulgu olduğunu, ama ayrıntısını değil, herkese gösterir.
Ayrıntı için taramayı yerelde çalıştırın veya birleştirme sonrası Security sekmesine bakın.

## Yerel kullanım

```bash
bash scripts/install-tools.sh            # ~/.security-tools altına kurar (C# için --with-dotnet)
bash scripts/scan.sh --path ~/projeler/rubricator --fail-on high
```

Çıktılar `security-reports/` altında:
- `summary.md` — okunabilir özet (private repoda PR yorumunda da bu görünür)
- `findings.json` — normalize bulgular (skill bunu kullanır)
- `findings.sarif` — GitHub Security sekmesi için
- araçların ham çıktıları

Aynı açık birden çok araçtan gelirse tek kayda indirilir; bir paketin tüm açıkları tek satırda,
gereken en düşük güvenli sürümle gösterilir. Açık birden çok manifestteyse tüm konumlar raporda ve `locations` alanında listelenir.

### Yeni ve mevcut bulgular

PR'da taban dal da taranır ve eşik yalnızca yeni bulgulara uygulanır: yeni yayımlanan bir CVE ilgisiz PR'ı kırmaz, mevcut
bulgular push ve zamanlanmış taramalarda raporlanır. Taban taranamazsa tüm bulgular yeni sayılır. Bunu kapatmak için
workflow'a `new-findings-only: false` verin. Yerelde: `scan.sh --baseline eski/findings.json`. Her bulgunun satır
kaymasından etkilenmeyen `fingerprint` değeri vardır; SARIF'te `partialFingerprints` olarak yazılır.

### Çıkış kodları

| Kod | Anlamı |
|---|---|
| `0` | Tarama tamam, eşik üstü bulgu yok |
| `1` | Eşik üstü bulgu var |
| `2` | Kullanım hatası |
| `3` | Tarama eksik: araç yok veya hata verdi, Semgrep yalnızca yerel kurallarla çalıştı, rapor okunamadı, manifestin kilit dosyası yok ya da hiçbir araç çalışmadı |

Eksik tarama eşik aşımından önce gelir ve temiz sonuç olarak gösterilmez. Eldeki bulgular yine rapora yazılır,
`findings.json` içinde `complete: false` olur. Çalışmayan aracın Security sekmesindeki uyarıları kapanmasın diye
eksik taramanın SARIF'i yüklenmez. Public repoda iş özetinde yalnızca araç adı ve durumu görünür.

Bir aracı bilerek çalıştırmıyorsanız `--skip` kullanın; atlanan araç eksiklik sayılmaz. `--skip osv` kilit dosyası
kontrolünü de kapatır. Ağsız ortamlarda `--allow-incomplete` eksikliği başarısızlık saymaz, raporda uyarı kalır.
`--fail-on none` yalnızca raporlama modudur ve eksik taramada da `0` döner.

## Docker

```bash
docker run --rm -v "$PWD:/src" --user "$(id -u):$(id -g)" ghcr.io/OWNER/security-toolkit:latest --fail-on high
docker run --rm -v "$PWD:/src" --user "$(id -u):$(id -g)" ghcr.io/OWNER/security-toolkit:dotnet   # C# projeleri
```

İmaj root olarak çalışmaz (tarama projenin kodunu çalıştırabilir). Linux'ta raporların bağlanan klasöre yazılabilmesi
için `--user` verin; Docker Desktop'ta (Windows/macOS) gerekmez. Eski sürümün root olarak oluşturduğu
`security-reports` klasörü yazılamıyorsa silin.

**Ağsız ortamlar:** İmaj yalnızca Trivy'nin yapılandırma kurallarını içerir; açık veritabanlarını içermez. Ağ yoksa
Gitleaks, Bandit, Trivy yapılandırma taraması, zizmor, actionlint ve Supabase denetimi çalışır; OSV-Scanner, pip-audit,
`dotnet list package --vulnerable`, `--image` ile imaj taraması ve Semgrep `p/default` çalışamaz (Semgrep yalnızca
yerel kurallarla kalır). Bu durumda tarama `3` döner: bağımlılık açıkları taranmamıştır. Bunu bilerek kabul ediyorsanız
`--allow-incomplete` verin; eksik araçlar raporda yine listelenir. Bağımlılık taraması için taramayı ağa erişen bir
makinede veya CI'da çalıştırın.

Windows'ta: `docker\scan.ps1 -Path C:\Projeler\DurusMerkezi`

### İmajı doğrulama

`docker-publish.yml` yalnızca `main` ve `v*` etiketlerinden yayın yapar ve şu sırayı izler: birim/sözleşme testleri ve
self-scan (`selftest.yml`), duman testi, imajın etiketsiz (digest olarak) yüklenmesi, yüklenen digest'in Trivy
taraması (Debian ve Python paketlerinde düzeltmesi yayınlanmış high/critical açık varsa durur; araç ikilileri ve
.NET SDK'daki açıklar ancak üreticileri yeni sürüm çıkarınca kapanabildiği için iş özetinde raporlanır, yayını
durdurmaz; sürümünü başka bir paketin sabitlediği Python bağımlılıkları `docker/trivyignore.yaml`'da süreli
istisnadır), Cosign ile anahtarsız imza (Sigstore, GitHub OIDC),
SLSA build provenance ve CycloneDX SBOM attestation'ı, bunların doğrulanması. `latest`, sürüm ve `sha-*` etiketleri
ancak bunların hepsi geçerse bu digest'e taşınır; bir adım kırılırsa etiketler önceki imajda kalır.

```bash
IMAGE=ghcr.io/owner/security-toolkit:latest   # GHCR yolu küçük harf
REPO=Owner/security-toolkit                   # GitHub'daki yazımıyla (büyük/küçük harf önemli)
cosign verify "$IMAGE" \
  --certificate-identity-regexp "^https://github\.com/$REPO/\.github/workflows/docker-publish\.yml@refs/(heads/main|tags/v.+)\$" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify "oci://$IMAGE" --repo "$REPO" --signer-workflow "$REPO/.github/workflows/docker-publish.yml"
gh attestation verify "oci://$IMAGE" --repo "$REPO" --signer-workflow "$REPO/.github/workflows/docker-publish.yml" \
  --predicate-type https://cyclonedx.org/bom
```

Yayın job'u bunların eşdeğerini, kimliği tam ref ile ve digest üzerinden, etiketlemeden önce çalıştırır. Doğrulamayı
imzanın ait olduğu digest'e sabitlemek için imajı `ghcr.io/owner/security-toolkit@sha256:...` ile çekin. İmzalar
cosign v3'ün yeni bundle biçimindedir; eski cosign sürümleri doğrulayamayabilir. Regex her `v*` etiketini kabul
ettiği için toolkit reposunda `v*` etiketlerini bir ruleset ile koruyun.

Anahtarsız imza, repo ve workflow adını herkese açık Sigstore şeffaflık kaydına (Rekor) yazar. GitHub attestation'ları
private repolarda yalnızca GitHub Enterprise Cloud'da çalışır; toolkit'i private ve Enterprise'sız yayınlıyorsanız
yayın attestation adımında durur ve etiketler taşınmaz.

## Windows'ta Docker'sız kullanım

`install-tools.sh` ve `scan.sh` Git Bash'te çalışır (Windows x64); Python kurulu olmalıdır:

```bash
bash scripts/install-tools.sh
bash scripts/scan.sh --path /c/projeler/rubricator --fail-on high
```

Git Bash, komut satırında `/` ile başlayan değerleri Windows yoluna çevirir. `copier` ile
`-d python_dir=/` gibi değerler vermeyin; varsayılan zaten `/`, soruları etkileşimli yanıtlamak da güvenlidir.
Vermeniz gerekirse komutun başına `MSYS_NO_PATHCONV=1` ekleyin.

## Yanlış pozitifleri bastırmak

Projenin kökünde `.security-ignore.yml`:

```yaml
- id: B105                 # kural kimliği veya CVE/GHSA/PYSEC
  path: backend/tests/*    # isteğe bağlı
  reason: Test verisi
  expires: 2026-12-31      # bu tarihten sonra bulgu yeniden çıkar
```

`reason` ve `expires` zorunludur. Eksik veya geçersiz kayıtlar, yalnızca joker karakterden oluşan `id` ve CWE kimliği
bulguyu bastırmaz; bunlar, süresi dolan kayıtlar ve 30 gün içinde dolacaklar `summary.md` içinde listelenir. Semgrep'te
yalnızca kural adı (`fastapi-debug-enabled`) yeterlidir. `path` verilirse açığın bulunduğu tüm konumlar eşleşmelidir.

Satır içi: `# nosec B105`, `# nosemgrep`, `# gitleaks:allow`, `# zizmor: ignore[<denetim>]`.

## Derin tarama (staging)

Yalnızca private repolarda çalışır. Copier'da `deep_scan` seçilirse `security-deep.yml` eklenir; her cumartesi staging API'sine karşı
Schemathesis ve ZAP çalışır, Flutter varsa APK derlenip MobSF ile incelenir. Bu üçünün sonuçları `deep-findings` artifact'inde
`findings.json` şemasında birleşir; hızlı taramayla aynı biçimdedir. MobSF'te Flutter'ın yanlış pozitif olarak belgelediği
`libapp.so` bulguları ayıklanır. Strix varsayılan olarak
kapalıdır, yalnızca elle tetiklemede seçilir. Repo secrets:

| Secret | Gerekli olduğu yer |
|---|---|
| `TEST_USER_EMAIL`, `TEST_USER_PASSWORD` | `api_login_url` verilirse: Schemathesis ve ZAP taramadan önce giriş yapıp taze token alır |
| `TEST_USER_B_EMAIL`, `TEST_USER_B_PASSWORD` | İsteğe bağlı ikinci kullanıcı: Schemathesis'te IDOR kontrolünü açar (`api_login_url` gerekir) |
| `API_AUTH_HEADER` | Giriş adresi yoksa sabit başlık, ör. API anahtarı |
| `STRIX_LLM`, `LLM_API_KEY` | Yalnızca Strix kullanılacaksa |

Test kullanıcısı için:

- Hesap **yalnızca staging'de** bulunsun, canlıda kullanılan bir parola olmasın. Sabit token süresi
  dolarak kendiliğinden geçersizleşir; parola ise siz değiştirene kadar geçerlidir.
- En düşük yetkiyle, MFA gerektirmeden çalışacak şekilde ayarlayın.
- Tarama giriş ucunu da hedef aldığı için hesabı kilitleme kuralından muaf tutun; aksi halde sonraki
  girişler başarısız olur. Çıkış ve parola değiştirme uçları da test kullanıcısının token'ını
  geçersiz kılabilir.
- Giriş başarısız olursa iş durur, kimliksiz taramaya sessizce düşmez. Token ZAP taraması sürerken
  dolarsa yenilenmez; süresini en az bir saat tutun.

### Yetki kontrolleri

Schemathesis işi, kimlik doğrulaması uygulanmayan bir uç (`ST401`) veya başka kullanıcının nesnesini
okuyabilen bir kullanıcı (`ST402`, IDOR) bulursa başarısız olur. Şema yüklenemezse, rapor okunamazsa veya hiçbir işlem
test edilemezse de başarısız olur. Diğer kontrollerin bulguları yalnızca raporlanır.

Her taramadan önce aynı akış bilerek açıklı yerel bir API'de çalışır; IDOR orada bulunamazsa iş durur. Şemada güvenlik
bildirmeyen uçlar iş özetinde listelenir, çünkü `ST401` bunlar için sonuç üretmeyebilir.

IDOR kontrolü yalnızca ikinci kullanıcı tanımlıysa çalışır; yoksa iş özeti bunu açıkça söyler. Bu
kontrol için API'nin kayıt oluşturup kimliğini döndürmesi (veya kullanıcıya özel liste sunması) ve
kaydı o kimlikle okuyan bir `GET` ucu olması gerekir. Kontrol okumayı sınar; yazma ve silme için
[yetki matrisi testlerini](examples/authz/README.md) kullanın. Tasarım gereği paylaşılan kaynaklar
yanlış pozitif verebilir.

Bulgular takip sistemine gitmez; özet ve artifact'te kalır. Artifact'e yazılmadan önce raporlarda test kullanıcısı
token'ı düz, URL ve base64 kodlu biçimde aranır: Schemathesis raporu token içeriyorsa yüklenmez, ZAP ve Strix
raporlarında token maskelenir.

### Strix

Ödeme veya hassas veri içeren projelerde büyük sürüm öncesi tek seferlik kullanım içindir; düzenli
kontroller Schemathesis, [yetki matrisi](examples/authz/README.md) ve skill ile yapılır.

- Test kullanıcısı token'ları talimat olarak verilir ve **LLM sağlayıcısına gider**; kaynak kod da
  taranır. Bu yüzden yalnızca staging hesabı ve kısa ömürlü token kullanın.
- Giriş bilgisi yoksa canlı test girişsiz yüzeyle sınırlı kalır, iş özeti bunu belirtir.
- Token'lar artifact'ten önce maskelenir, telemetri kapalıdır, artifact 14 gün saklanır.
- Yalnızca elle tetiklenir; PR ve zamanlanmış çalışmada başlamaz. Sandbox konteynerleri yalnızca DNS ve staging adreslerine
  çıkabilir (`scripts/strix_egress.sh`); LLM çağrıları konteyner dışından gider.
- Doğrulanmış bulgu ve çalışamayan tarama işi başarısız yapar. Yalnızca raporlamak için `strix-fail-on-finding: false` verin.

> ⚠️ Derin tarama hedefe saldırı trafiği gönderir. Yalnızca kendi staging ortamınızı hedefleyin;
> workflow `authorized: true` olmadan çalışmaz ve test ortamına benzemeyen adresler için uyarır.

## Claude skill'i

Kurulum: `skills/security-review` klasörünü `~/.claude/skills/` altına kopyalayın ve `SECURITY_TOOLKIT_DIR` değişkenine bu
reponun yolunu verin. Copier skill'i kurmaz.

`skills/security-review/SKILL.md` — taramayı çalıştırır, her bulguyu kodu okuyarak doğrular,
araçların kaçırdığı IDOR / yetkilendirme / toplu atama hatalarını elle arar ve düzeltme önerir.
"Bu projenin güvenliğini incele" demeniz yeterli.

"Bulguları staging'de kanıtla" derseniz iki test kullanıcısıyla istek atıp açığı doğrular. Her
oturumda hedef onayı ister, varsayılan olarak yalnızca okuma isteği gönderir. İstekler `scripts/staging_request.py`
üzerinden gider: adres, 50 istek sınırı ve yazma onayı bu betikte uygulanır. Betik, modelin başka bir komut çalıştırmasını
engellemez; daha sıkı sınır için Claude Code izinlerinde `curl` ve benzerlerini reddedin. Kullanıcı bilgilerini
sohbete yazmayın; `~/.config/security-toolkit/staging-users.env` dosyasına koyun. Token'lar
`~/.cache/security-toolkit/` altında tutulur, iş bitince silinir. Windows'ta dosya izinleri
(`chmod 600`) bu dosyaları korumaz; yalnızca staging hesabı kullanın.

## Bilinen sınırlar

- pip-audit önem derecesi vermez; OSV-Scanner aynı açığı bulursa onun derecesi kullanılır,
  bulamazsa `medium` sayılır.
- `packages.config` kullanan eski .NET Framework projeleri `dotnet list package` ile taranamaz;
  bu projeler için OSV-Scanner ve Semgrep sonuçları geçerlidir. Tarama bu projelerde `3` döner; `--skip dotnet`
  (workflow'da `skip: dotnet`) ile çalıştırın.
- Semgrep kural kayıt defterine ulaşamazsa yalnızca yerel kurallarla çalışır, bunu raporda belirtir ve tarama `3`
  döner. Ağsız ortamlarda `--allow-incomplete` kullanın.
- Kilit dosyası kontrolü `pyproject.toml`, `setup.py`, `Pipfile`, `pubspec.yaml`, `package.json` ve `deno.json` dosyalarına
  bakar; kilit dosyası aynı dizinde veya üst dizinlerde aranır. Bağımlılık tanımlamayan `pyproject.toml`, `package.json` ve
  `deno.json` atlanır.
- `deno.lock` içindeki `jsr:` paketleri ve uzak modüller OSV'de karşılık bulmadığı için açık taramasına girmez; sayıları
  araç durumu tablosunda yazılır.
- Gitleaks yalnızca git geçmişini tarar: `.gitignore`'daki `.env` dosyaları görünmez. Flutter `assets:` altına konan böyle bir
  dosya APK'ya girer; bunu derin taramadaki MobSF veya APK'nın elle incelenmesi ortaya çıkarabilir.
- Supabase denetimi SQL'i ayrıştırmaz, ifadeleri düzenli ifadeyle tanır: `DO` bloğu veya dinamik SQL ile açılan RLS,
  yalnızca panelden yapılan değişiklikler ve `supabase/migrations` dışındaki SQL görünmez. Canlı veritabanının son durumu
  için Supabase'in kendi Security Advisor'ına da bakın.
- Edge Functions kontrolündeki "doğrulama izi" (`auth.getUser`, `Authorization` başlığını okuma vb.) yalnızca bir işarettir;
  izin bulunması doğrulamanın doğru yapıldığını göstermez.
- Semgrep'in kısmen ayrıştırabildiği dosyalar taramayı eksik saydırmaz, araç durumu tablosunda listelenir.

## Geliştirme

```bash
python -m unittest discover tests -v
PYTHONUTF8=1 semgrep --test --metrics=off --config rules/semgrep tests/semgrep  # Windows'ta PYTHONUTF8 olmadan kod sayfası hatası verir
python tests/contract.py     # install-tools.sh gerekir: gerçek araç çıktılarını sınar
python tests/e2e_authz.py    # pip install --require-hashes --only-binary=:all: -r scripts/requirements-deep.txt gerekir
shellcheck scripts/*.sh docker/*.sh
~/.security-tools/bin/actionlint   # selftest de çalıştırır; install-tools.sh kurar
bash scripts/scan.sh --path . --fail-on high   # self-scan; kabul edilen bulgular kökteki .security-ignore.yml'de
```

Python araç sürümleri `scripts/requirements-*.in` dosyalarındadır. Sürümü orada değiştirip hash'li kilit dosyalarını
yeniden üretin (`uv` gerekir; yalnızca bu adım için): `bash scripts/update-python-locks.sh` (geçişli bağımlılıkları
da yükseltmek için `--upgrade`). Kilit `.in` ile ayrışırsa birim testleri kırılır; Dependabot'un `.in` güncellediği
PR'larda kilidi bu betikle yenileyip aynı PR'a ekleyin.

`scripts/summarize.py` raporları birleştirir. Araç ayrıştırıcıları `scripts/parsers/<arac>.py` içindedir, bastırma
`scripts/ignores.py`, SARIF ve Markdown `scripts/reporting.py` içinde üretilir. Yeni araç için
`parsers/<arac>.py` yazın (`parse_<arac>` ve `SPEC`), `tests/fixtures/` altına gerçek bir rapor koyun ve
`parsers/__init__.py`'deki `REGISTRY`'ye bir satır ekleyin. `tests/test_golden.py` çıktıları bayt düzeyinde
karşılaştırır. Bilerek değişen bir çıktıyı `UPDATE_GOLDEN=1 python -m unittest discover tests -p test_golden.py`
ile yenileyin ve farkı `tests/golden/` altında gözden geçirin.
