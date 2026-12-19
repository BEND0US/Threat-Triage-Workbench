# IoC Intelligence

IP adresi, alan adı, URL ve dosya hash'lerini (MD5, SHA-1, SHA-256) VirusTotal, AlienVault OTX ve AbuseIPDB'de sorgular.

```bash
ttw ioc lookup 198.51.100.23 'hxxp://download[.]collector[.]test/stage' --sample-data   # anahtarsız deneme
ttw ioc lookup <gösterge> --source virustotal --source otx
ttw ioc lookup <gösterge> --offline      # yalnızca yerel cache
ttw ioc clear-cache
```

## Ne gönderilir, ne gönderilmez

- **Yalnızca komuta yazdığınız göstergeler** gönderilir. E-posta ve dosya analizleri hiçbir şeyi otomatik sorgulamaz.
- Servislerde yalnızca mevcut kayıt sorgulanır. Dosya/URL yüklenmez, yeniden tarama başlatılmaz, göstergenin kendisine bağlanılmaz.
- Tüm göstergeler, ilk istekten önce denetlenir. Biri reddedilirse hiçbir istek gönderilmez. Reddedilenler:
  - iç ağ IP'leri, tek kelimelik host adları, `.local`, `.internal`, `.corp`, `.lan` gibi iç alan adları
  - `TTW_PRIVATE_DOMAINS` içindeki alan adları ve alt alan adları
  - kullanıcı adı/parola içeren URL'ler
  - sorgu dizesi veya `#` içeren URL'ler (token veya kişisel veri taşıyabilir); bilinçli olarak `--allow-url-query` ile gönderilebilir
- Sorguladığınız göstergeyi servis görür. Hedefli bir saldırıyı araştırıyorsanız bu, saldırgana ipucu verebilir.

## Sonuçların yorumu

Kaynaklar ayrı gösterilir, tek skorda birleştirilmez.

| `status` | Anlamı |
|---|---|
| `found` | Kaynakta kayıt var |
| `not_found` | Kayıt yok; güvenli olduğu anlamına **gelmez** |
| `error` | Sorgu başarısız; analiz eksik sayılır |
| `not_cached` | Çevrimdışı modda yerel kayıt yok |
| `not_configured` | Bu kaynağın anahtarı yok |
| `unsupported` | Kaynak bu türü kapsamıyor (AbuseIPDB yalnızca IP) |

`signal` (`reported`, `not_reported`, `unknown`) kaynağın yanıtının ortak karşılığıdır; özgün sayılar `metrics` içinde korunur.

| Kural | Gözlem | Önem |
|---|---|---|
| INT-VTL-001 | VirusTotal'da işaretlenmiş | 3+ motor "malicious" ise medium, değilse low |
| INT-ABU-001 | AbuseIPDB'ye bildirilmiş | güven puanı ≥ 25 ise medium, değilse low |
| INT-OTX-001 | OTX pulse'larında geçiyor | low; OTX beyaz listesindeyse info |

Eşikler projenin kendi seçimidir, servislerin önerisi değildir. İtibar tek başına hiçbir zaman `high` üretmez.
OTX eşleşmesi zayıf bir sinyaldir: `example.com` gibi meşru alan adları da onlarca pulse içinde geçer.

## Yapılandırma

| Ortam değişkeni | Varsayılan | Açıklama |
|---|---|---|
| `TTW_VIRUSTOTAL_API_KEY`, `TTW_OTX_API_KEY`, `TTW_ABUSEIPDB_API_KEY` | – | En az biri gerekir |
| `TTW_PRIVATE_DOMAINS` | – | Virgülle ayrılmış, asla gönderilmeyecek alan adları |
| `TTW_VIRUSTOTAL_PER_MINUTE` / `_PER_DAY` | 4 / 500 | Ücretsiz plan sınırları |
| `TTW_ABUSEIPDB_PER_DAY` | 1000 | Ücretsiz plan sınırı |
| `TTW_ABUSEIPDB_MAX_AGE_DAYS` | 30 | Ücretsiz planın üst sınırı 30 gün |
| `TTW_CACHE_TTL_HOURS` | 24 | |
| `TTW_CACHE_DIR` | `~/.cache/ttw` | |
| `TTW_REQUEST_TIMEOUT_SECONDS` | 20 | İstek başına |
| `TTW_MAX_LOOKUPS` | 25 | Komut başına gösterge |

Sınırlar Aralık 2026'da servislerin kendi dokümanlarından alınmıştır. OTX için yayımlanmış bir sayı bulunamadığından yerel sınır
uygulanmaz; servisin 429 yanıtına uyulur.

> VirusTotal'ın ücretsiz API'si ticari ürün ve hizmetlerde ve yeni dosya katkısı yapmayan iş süreçlerinde **kullanılamaz**.
> Kurumsal kullanım için uygun lisansı kontrol edin.

## Cache, kota ve hatalar

- Yanıtlar `0600` izinli bir SQLite dosyasında tutulur. Dosya neyi sorguladığınızı gösterir; `ttw ioc clear-cache` siler. Anahtarlar saklanmaz.
- Hatalar cache'lenmez. Cache'ten gelen sonuç "cached" olarak ve ilk sorgu tarihiyle gösterilir.
- Kota sayacı aynı cache'i kullanan komutlar arasında ortaktır. Dakika sınırında beklenir, günlük sınırda istek gönderilmez.
- Zaman aşımı, 429 ve 5xx hatalarında en fazla 3 deneme yapılır; `Retry-After` 65 saniyeyi aşarsa beklenmez.
- Yönlendirmeler izlenmez; anahtar başka bir sunucuya taşınmaz.
- `HTTPS_PROXY` gibi standart proxy değişkenleri geçerlidir.

## Doğrulama durumu

Testler sentetik yanıtlarla çalışır. OTX'in yanıt yapısı gerçek yanıtlarla karşılaştırılmıştır. OTX, denemede geçersiz bir
anahtara da yanıt vermiştir; yanlış bir OTX anahtarı hata olarak görünmeyebilir. VirusTotal ve AbuseIPDB'de yalnızca adres ve
"geçersiz anahtar" yanıtı canlı denenmiştir. Bu ikisi resmî dokümanlarına göre yazılmış, **geçerli bir anahtarla gerçek bir sorgu henüz yapılmamıştır**.
