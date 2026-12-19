# Vakalar, ATT&CK eşleştirme ve birleşik rapor

Vaka, bir veya daha fazla analizi, ATT&CK eşleştirmelerini ve analistin kararlarını tutan tek bir JSON dosyasıdır.

```bash
export TTW_ANALYST="Adınız"
ttw email analyze mail.eml --format json --output mail.json
ttw file analyze ek.bin --format json --output ek.json

ttw case create vaka.json mail.json ek.json --title "Şüpheli fatura"
ttw case report vaka.json                                   # kısa özet, eşleştirme kimlikleri
ttw case review vaka.json M1 --status confirmed --note "Gateway loguyla doğrulandı"
ttw case review vaka.json M2 --status rejected --note "Pazarlama e-postası"
ttw case review vaka.json M3 --status confirmed --technique T1598.003 --note "Amaç bilgi toplama"
ttw case map vaka.json T1204.002 --observation "..." --rationale "..."
ttw case note vaka.json "..."
ttw case recommend vaka.json "..."
ttw case risk vaka.json moderate --reason "..."
ttw case add vaka.json ioc.json
ttw case report vaka.json --format html --output rapor.html  # veya markdown, json
ttw attack search phishing
```

Vaka dosyası analizlerin tamamını, dolayısıyla alıcı adreslerini ve örnekten alınan metinleri içerir. `0600` izniyle yazılır; paylaşmadan önce gözden geçirin.

## ATT&CK eşleştirme

- Veri MITRE'nin resmî STIX yayınından ([attack-stix-data](https://github.com/mitre-attack/attack-stix-data)) türetilmiş, **Enterprise 20.1** sürümüne sabitlenmiş bir indekstir. Ağ gerekmez.
- Otomatik eşleştirmeler daima `predicted` başlar ve güvenleri en fazla `medium` olur. Statik bir özellik tekniğin kullanıldığını kanıtlamaz.
- `confirmed` ve `rejected` yalnızca analist adı ve gerekçesiyle verilebilir. Teknik ve güven düzeyi düzeltilebilir.
- İncelenmiş bir eşleştirmeye yeni kanıt eklenirse durumu yeniden `predicted` olur.
- Analist adı bir beyandır; kimlik doğrulaması yapılmaz. Vaka dosyası imzalı değildir, geçmiş kaydı dosyayı düzenleyebilen biri tarafından değiştirilebilir.
- Yürürlükten kalkan kimlikler MITRE'nin belirttiği yeni tekniğe çevrilir (ör. T1672 → T1684.002).

| Bulgu | Önerilen teknik |
|---|---|
| EML-SND-003 | T1684.001 Impersonation |
| EML-DMARC-001 (yalnızca fail) | T1684.002 Email Spoofing |
| EML-URL-001, 003, 005 | T1566.002 Spearphishing Link |
| EML-ATT-001 … 006 | T1566.001 Spearphishing Attachment |
| EML-ATT-001, FIL-NAM-001 | T1036.002 Right-to-Left Override |
| EML-ATT-002, FIL-NAM-002 | T1036.007 Double File Extension |
| EML-ATT-004, FIL-TYP-001 (çalıştırılabilir içerik) | T1036.008 Masquerade File Type |
| FIL-DOC-001 | T1059.005 Visual Basic |
| FIL-PE-001 (kod bölümü), FIL-PE-002 | T1027.002 Software Packing |
| FIL-PE-004 | T1055 Process Injection |
| FIL-YAR-001 | Kuralın meta/tag alanında yazan teknik kimliği |

Yeni ATT&CK sürümüne geçmek için resmî dosyayı indirip çalıştırın, ardından testleri koşturun (kurallardaki tekniklerin güncelliği denetlenir):

```bash
python -m app.integrations.attack_data enterprise-attack-<sürüm>.json
```

## Risk değerlendirmesi

Düzey, inceleme **önceliğidir**; zararlı yazılım kararı değildir.

- Beş alan vardır: gönderen kimliği, linkler, dosyalar/ekler, YARA, itibar. Her alan yalnızca en güçlü bulgusuyla sayılır: high 3, medium 2, low 1; güven düşükse bir eksik.
- Onaylanmış teknikler 2 puan ekler, ama ayrı alan sayılmaz.
- `high`: en az 5 puan **ve** en az 2 puanlık iki ayrı alan. Tek bir tespit veya itibar skoru bu düzeye ulaşamaz.
- `moderate`: en az 3 puan. `low`: en az 1 puan. `none observed`: puan yok; güvenli anlamına gelmez.
- Puanlar ve eşikler projenin kendi seçimidir, gerçek vaka verisiyle kalibre edilmemiştir.
- Analistin verdiği düzey, hesaplanan düzeyin yanında gösterilir; onu gizlemez.
- `--sample-data` ile üretilen kayıtlar hesaba katılmaz.

## Markdown çıktısı

Örnekten alınan metinler kod parçası olarak yazılır; link, resim, HTML veya bahsetme (@) olarak çalışmaz. URL'ler defanged'dır.

## Lisans

ATT&CK verisi MITRE'nin izniyle kullanılır: © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. Tam metin: [attack_license.txt](../app/integrations/attack_license.txt)
