# Threat Triage Workbench

[English](README.md) | **Türkçe**

Şüpheli e-postaları, dosyaları ve tehdit göstergelerini komut satırından ön incelemeye alan bir Blue Team aracı. Bulguları gerekçesiyle açıklar, MITRE ATT&CK ile eşleştirir ve tek bir vaka raporunda birleştirir.

![Vaka özeti](docs/images/terminal.svg)

**Kimler için:** SOC analistleri, olay müdahale ekipleri, zararlı yazılım ve tehdit istihbaratı analistleri, tespit mühendisleri.

**Durum:** 1.0.0rc1. Tüm modüller çalışır. VirusTotal ve AbuseIPDB entegrasyonları geçerli bir API anahtarıyla henüz denenmemiştir.

## İçindekiler

- [Ne yapar, ne yapmaz](#ne-yapar-ne-yapmaz)
- [Kurulum](#kurulum)
- [Hızlı başlangıç](#hızlı-başlangıç)
- [Kullanım](#kullanım): [e-posta](#şüpheli-bir-e-postayı-incelemek) · [dosya](#şüpheli-bir-dosyayı-incelemek) · [IP, alan adı, URL, hash](#bir-göstergeyi-sorgulamak) · [vaka raporu](#hepsini-bir-vakada-birleştirmek)
- [Sonuçları okumak](#sonuçları-okumak)
- [Çıktı biçimleri](#çıktı-biçimleri)
- [Yapılandırma](#yapılandırma)
- [Docker](#docker)
- [Sorun giderme](#sorun-giderme)
- [Gizlilik ve güvenlik sınırları](#gizlilik-ve-güvenlik-sınırları)
- [Mimari](#mimari)
- [Geliştirme](#geliştirme)

## Ne yapar, ne yapmaz

| Çözdüğü problem | Nasıl |
|---|---|
| Ön inceleme birçok araca dağılıyor | Başlık, link, ek, dosya, YARA ve itibar sonuçları tek kayıtta toplanır |
| Skorlar neden verildiğini söylemiyor | Her bulguda gerekçe, kanıt, güven düzeyi ve sınırlama yazar |
| Örneğe yanlışlıkla dokunuluyor | Link açılmaz, ek çalıştırılmaz, adresler `hxxps://site[.]com` biçiminde gösterilir |
| Kurum verisi dışarı sızıyor | E-posta ve dosya analizi tamamen yereldir |

Araç **"zararlı" veya "temiz" kararı vermez.** Analistin kararını hızlandıracak bulguları ve bir inceleme önceliği sunar. Dosya çalıştırmaz, sandbox içermez ve hedeflere istek göndermez.

## Kurulum

Python **3.11, 3.12 veya 3.13** gerekir. macOS ve Linux'ta test edilmiştir; Windows denenmemiştir.

```bash
cd threat-triage-workbench      # projeyi indirdiğiniz dizin
python3 --version               # 3.11 - 3.13 olmalı
python3 -m venv .venv
source .venv/bin/activate
pip install .
ttw --version
```

Yeni bir terminal açtığınızda `source .venv/bin/activate` komutunu yeniden çalıştırın. Python kurmak istemiyorsanız [Docker](#docker) kullanabilirsiniz.

## Hızlı başlangıç

Depodaki zararsız, sentetik örnekle başlayın:

```bash
ttw email analyze examples/emails/suspicious_invoice.eml
```

Çıktıdan bir bölüm:

```
[HIGH] Link text shows a different domain than its target (1)  EML-URL-001, confidence medium
  Why       The reader sees one domain but the link leads to another.
  Evidence  part 1.1.2, a[href]: text: hxxps://www.bank.example/login -> link: hxxps://login.collector.test/session
  Caveat    Click-tracking and link-protection services rewrite links in the same way.
```

Karşılaştırmak için hiçbir kurala takılmayan örneği deneyin: `ttw email analyze examples/emails/ordinary_message.eml`

## Kullanım

Her komutun seçenekleri için sonuna `--help` ekleyin.

### Şüpheli bir e-postayı incelemek

1. Mesajı posta programınızdan **`.eml`** olarak kaydedin. Gmail'de "Orijinali indir", Apple Mail'de "Farklı Kaydet" ve "Ham Mesaj Kaynağı" seçenekleri kullanılır. Mesajı iletmeyin; iletmek özgün başlıkları kaybettirir. Outlook'un `.msg` biçimi desteklenmez.
2. Analiz edin:

```bash
ttw email analyze mail.eml
```

3. Kendi posta sunucunuzun adını biliyorsanız ekleyin:

```bash
ttw email analyze mail.eml --trusted-authserv-id mx.sirketiniz.com
```

SPF, DKIM ve DMARC sonuçları mesajdaki `Authentication-Results` başlığından okunur. Bu başlığı gönderen de ekleyebileceği için, sunucu adını vermezseniz sonuçlar "UNVERIFIED" görünür. Doğru ad, size ulaşan normal bir e-postada `Authentication-Results:` ifadesinden hemen sonra yazar.

Kural listesi: [docs/EMAIL_ANALYZER.md](docs/EMAIL_ANALYZER.md)

### Şüpheli bir dosyayı incelemek

```bash
ttw file analyze ornek.exe
ttw file analyze ornek.exe --yara kurallarim/
```

Dosyanın gerçek türü, hash'leri, entropisi, içindeki metinler ve Windows programlarında PE bilgileri çıkarılır. YARA kuralları otomatik yüklenmez; `--yara` ile bir dosya veya dizin verirsiniz. Hazır örnekle denemek için:

```bash
ttw file analyze examples/files/report.pdf --yara rules/examples
```

Kural listesi: [docs/FILE_ANALYZER.md](docs/FILE_ANALYZER.md) · YARA kullanımı: [rules/README.md](rules/README.md)

### Bir göstergeyi sorgulamak

IP, alan adı, URL ve dosya hash'i desteklenir. Önce anahtarsız, uydurma verilerle deneyin:

```bash
ttw ioc lookup 198.51.100.23 'collector[.]test' --sample-data
```

Gerçek sorgu için [API anahtarı](#api-anahtarları) tanımlayın:

```bash
ttw ioc lookup 'hxxps://supheli[.]example/giris'
ttw ioc lookup 203.0.113.45 --source abuseipdb     # tek servis
ttw ioc lookup 203.0.113.45 --offline              # yalnızca önceki sonuçlar, istek gönderilmez
ttw ioc clear-cache                                # sorgu geçmişini siler
```

`[.]` veya `?` içeren değerleri tırnak içinde yazın; aksi hâlde kabuk onları yorumlar.

> **Yazdığınız gösterge servislere gönderilir.** İç ağ adresleri ve parola içeren URL'ler reddedilir; sorgu dizeli URL'ler `--allow-url-query` ister. Ayrıntılar: [docs/IOC_INTELLIGENCE.md](docs/IOC_INTELLIGENCE.md)

### Hepsini bir vakada birleştirmek

Analizleri JSON olarak kaydedin, sonra vaka oluşturun. `reports/` dizini git tarafından yok sayılır, böylece gerçek veriler yanlışlıkla depoya girmez:

```bash
export TTW_ANALYST="Adınız"
mkdir -p reports

ttw email analyze examples/emails/suspicious_invoice.eml --format json --output reports/mail.json
ttw file analyze examples/files/report.pdf --format json --output reports/dosya.json

ttw case create reports/vaka.json reports/mail.json reports/dosya.json --title "Şüpheli fatura"
ttw case report reports/vaka.json
```

Araç ATT&CK tekniklerini **tahmin** (`PREDICTED`) olarak önerir. Her birini `M1`, `M2` gibi kimliğiyle siz karara bağlarsınız:

```bash
ttw case review reports/vaka.json M2 --status confirmed --note "Link hedefi proxy loguyla doğrulandı"
ttw case review reports/vaka.json M1 --status rejected --note "Bilinen bir yönlendirme sorunu"
ttw attack search "spearphishing"
ttw case map reports/vaka.json T1204.002 --observation "Kullanıcı eki açtı" --rationale "EDR kaydı"
```

Not, öneri ve kendi risk değerlendirmenizi ekleyip raporu alın:

```bash
ttw case note reports/vaka.json "Aynı gönderenden üç mesaj daha bulundu."
ttw case recommend reports/vaka.json "Gönderen alan adını ağ geçidinde engelleyin."
ttw case risk reports/vaka.json moderate --reason "Ek açılmadan silindi"
ttw case report reports/vaka.json --format html --output reports/rapor.html
```

Sonradan analiz eklemek için `ttw case add reports/vaka.json reports/yeni.json` kullanın. Ayrıntılar ve risk hesabı: [docs/CASES_AND_ATTACK.md](docs/CASES_AND_ATTACK.md)

## Sonuçları okumak

Her bulguda iki ayrı ölçü vardır:

- **Önem** (`HIGH`, `MEDIUM`, `LOW`, `INFO`): Gözlem doğruysa ne kadar dikkat gerektirir?
- **Güven** (`confidence`): Kanıt bu endişeyi ne kadar destekler?

| Gördüğünüz | Anlamı |
|---|---|
| `Why` / `Evidence` / `Caveat` | Neden önemli / neye dayanıyor / hangi masum durumda da görülür |
| `EML-…`, `FIL-…`, `INT-…` | Kural kimliği; `docs/` altındaki listelerde açıklanır |
| `No rule matched` | Kural eşleşmedi. Örneğin **güvenli olduğu anlamına gelmez** |
| `INCOMPLETE ANALYSIS` | Bir bölüm incelenemedi; altındaki uyarılara bakın |
| `not_found` | Servisin kaydı yok. Temiz demek değildir |
| `PREDICTED` / `CONFIRMED` | Aracın tahmini / analistin onayı |
| `Computed review priority` | İnceleme sırası önerisi. Eşikler gerçek vakalarla ayarlanmamıştır |

## Çıktı biçimleri

| Seçenek | Ne için |
|---|---|
| `--format text` (varsayılan) | Terminalde okumak |
| `--format html` | Tek dosyalık rapor; script, link ve dış kaynak içermez |
| `--format markdown` | Ticket ve wiki |
| `--format json` | Vakaya eklemek ve otomasyon |

`--output dosya` ile kaydedilir; var olan dosyayı değiştirmek için `--force` gerekir.

Sentetik verilerle üretilmiş örnekler: [Markdown](examples/reports/case.md) · [HTML](examples/reports/case.html) (indirip tarayıcıda açın)

![HTML raporu](docs/images/report.png)

**Çıkış kodları:** `0` tamamlandı (bulgu olsa da) · `2` yanlış kullanım · `3` girdi, kural veya çıktı sorunu · `4` sınır aşıldı veya analiz başarısız. Betiklerde bulguları çıkış koduyla değil JSON'daki `findings` alanıyla kontrol edin.

## Yapılandırma

### API anahtarları

Yalnızca `ttw ioc lookup` için gerekir ve biri yeterlidir. Geçici olarak, komut geçmişine yazmadan tanımlamak için:

```bash
read -rs TTW_VIRUSTOTAL_API_KEY && export TTW_VIRUSTOTAL_API_KEY
```

Kalıcı kullanım için [.env.example](.env.example) dosyasını `.env` adıyla kopyalayıp doldurun, sonra `set -a; source .env; set +a` çalıştırın. Araç `.env` dosyasını kendisi okumaz.

| Servis | Değişken | Göstergeler |
|---|---|---|
| VirusTotal | `TTW_VIRUSTOTAL_API_KEY` | IP, alan adı, URL, hash |
| AlienVault OTX | `TTW_OTX_API_KEY` | IP, alan adı, URL, hash |
| AbuseIPDB | `TTW_ABUSEIPDB_API_KEY` | IP |

> VirusTotal'ın ücretsiz API'si ticari ürün ve hizmetlerde kullanılamaz. Kurumda kullanmadan önce lisans koşullarını kontrol edin.

### Sık kullanılan ayarlar

| Ortam değişkeni | Varsayılan | Açıklama |
|---|---|---|
| `TTW_ANALYST` | – | Vaka kararlarına yazılan ad |
| `TTW_PRIVATE_DOMAINS` | – | Asla sorgulanmayacak alan adları, virgülle ayrılmış |
| `TTW_TIMEOUT_SECONDS` | 30 | Analiz süresi sınırı |
| `TTW_MAX_FILE_BYTES` | 104857600 | En büyük dosya (100 MB) |
| `TTW_MAX_EMAIL_BYTES` | 26214400 | En büyük e-posta (25 MB) |
| `TTW_CACHE_DIR` | `~/.cache/ttw` | Sorgu cache'i |

<details>
<summary>Diğer sınırlar</summary>

| Ortam değişkeni | Varsayılan |
|---|---|
| `TTW_MAX_MIME_PARTS` | 500 |
| `TTW_MAX_MIME_DEPTH` | 20 |
| `TTW_MAX_HEADERS` | 1000 |
| `TTW_MAX_URLS` | 1000 |
| `TTW_MIN_STRING_LENGTH` | 6 |
| `TTW_MAX_STRINGS` | 10000 |
| `TTW_MAX_YARA_FILES` | 1000 |
| `TTW_MAX_YARA_FILE_BYTES` | 10485760 |
| `TTW_MAX_TEXT_LENGTH` | 8192 |

Kota ve cache ayarları: [docs/IOC_INTELLIGENCE.md](docs/IOC_INTELLIGENCE.md)

</details>

## Docker

```bash
docker build -t ttw .
docker run --rm --network none --read-only --cap-drop ALL -v "$PWD:/data:ro" ttw \
  email analyze examples/emails/suspicious_invoice.eml
```

Bulunduğunuz dizin konteynerde salt okunur `/data` olur. Rapor kaydetmek için yazılabilir bir dizin ekleyin:

```bash
mkdir -p reports
docker run --rm --network none --read-only --user "$(id -u):$(id -g)" \
  -v "$PWD:/data:ro" -v "$PWD/reports:/out" ttw \
  email analyze examples/emails/suspicious_invoice.eml --format html --output /out/mail.html
```

Gerçek `ioc lookup` sorguları ağ ister: `--network none` seçeneğini kaldırın, `-e TTW_VIRUSTOTAL_API_KEY -v ttw-cache:/cache` ekleyin.

## Sorun giderme

| Mesaj | Çözüm |
|---|---|
| `command not found: ttw` | `source .venv/bin/activate` çalıştırın |
| `pip install` sırasında `yara-python` hatası | Python 3.14 kullanıyor olabilirsiniz; 3.11 - 3.13 ile yeni bir `.venv` oluşturun |
| `no email headers found` | Dosya gerçek bir `.eml` değil; mesajı yeniden dışa aktarın |
| `refusing to follow a symbolic link` | Bağlantının gösterdiği dosyanın kendisini verin |
| `output file already exists` | Başka bir ad seçin veya `--force` ekleyin |
| `analysis exceeded the 30 second limit` | `TTW_TIMEOUT_SECONDS=120 ttw …` deneyin |
| `undefined identifier` (YARA) | Kural, aracın tanımlamadığı bir harici değişken istiyor; bkz. [rules/README.md](rules/README.md) |
| `no API key configured` | Anahtar tanımlayın veya `--sample-data` kullanın |
| `API key was rejected` | Anahtarı kontrol edin. OTX yanlış anahtarda hata vermeyebilir |

## Gizlilik ve güvenlik sınırları

- **Sandbox değildir.** Örnek ayrı bir süreçte incelenir, ancak bu süreç sizin kullanıcı yetkilerinizle çalışır. Bilinmeyen örnekleri izole bir makinede veya yukarıdaki Docker komutuyla inceleyin.
- **Raporlar hassastır.** JSON, HTML ve vaka dosyaları alıcı adresleri ve mesajdan alınan metinler içerir. JSON'daki URL'ler ayrıca tıklanabilir hâldedir. Dosyalar yalnızca sizin okuyabileceğiniz izinle yazılır; paylaşmadan önce gözden geçirin.
- **Dışarı yalnızca `ttw ioc lookup` veri gönderir,** o da komuta yazdığınız göstergelerle sınırlıdır. API anahtarları log, rapor ve cache'e yazılmaz.
- **Vaka dosyası delil kaydı değildir.** İmzalanmaz ve analist adı doğrulanmaz.
- **Tespit başarısı ölçülmemiştir.** Araç bugüne kadar sentetik örneklerle test edilmiştir.

## Mimari

```
email / file / ioc  ──►  AnalysisRecord  ──►  metin, JSON, HTML, Markdown
                               │
                               ▼  bir veya daha fazla kayıt
                  Case: ATT&CK eşleştirme, analist kararları, risk  ──►  vaka raporu
```

| Dizin | İçerik |
|---|---|
| `app/analyzers/` | Analizler, kurallar, ATT&CK eşleştirme, risk hesabı |
| `app/models/` | Tüm modüllerin paylaştığı veri modeli |
| `app/core/` | Sınırlar, güvenli dosya okuma, süreç izolasyonu, metin temizleme |
| `app/integrations/` | API istemcileri ve ATT&CK verisi |
| `app/reporting/` | Rapor biçimleri |
| `app/storage/` | SQLite cache ve vaka dosyası |
| `app/cli/` | Komutlar |

Kuralları incelemek veya değiştirmek için iyi bir başlangıç noktası: [app/analyzers/email/rules.py](app/analyzers/email/rules.py)

## Geliştirme

```bash
pip install -e '.[dev]'
sh scripts/check.sh               # lint, biçim, tip denetimi ve testler
sh scripts/docker_check.sh        # Docker imajını derler ve dener
python -m scripts.make_examples  # örnek raporları yeniler
```

Uzun fuzz testi için `TTW_FUZZ_EXAMPLES=5000 pytest tests/unit/test_fuzz.py`, bilinen açıklar için `pip install pip-audit && pip-audit -r requirements.lock --require-hashes --disable-pip` çalıştırın. Depoya gerçek örnek, rapor veya anahtar eklemeyin.

**Roadmap:** [docs/PLAN.md](docs/PLAN.md) · **Değişiklikler:** [CHANGELOG.md](CHANGELOG.md)

## Lisans

[MIT](LICENSE). MITRE ATT&CK verisi: © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. ([tam metin](app/integrations/attack_license.txt))
