# Uygulama Planı

Durum işaretleri: ✅ tamamlandı ve testle doğrulandı · ⬜ başlanmadı

## 1. Tasarım ilkeleri

| İlke | Uygulanışı |
|---|---|
| Çevrimdışı varsayılan | Analyzer'lar ağ kullanmaz. Dış sorgu yalnızca 0.3'teki `ioc` komutuyla, kullanıcının verdiği gösterge için yapılır. |
| Girdi düşmandır | Dosya boyutu sınırı, yalnızca normal dosya okuma, ayrı süreç ve zorla sonlandırma, çıktı temizleme. |
| Hiçbir şey çalıştırılmaz | Ekler yalnızca bellekte hash'lenir, diske yazılmaz. HTML yalnızca metin olarak ayrıştırılır. |
| Gözlem ≠ karar | Araç "zararlı" kararı vermez. Her bulguda önem, güven, gerekçe, kanıt ve sınırlama bulunur. |
| Sessiz eksiklik yok | İncelenemeyen her şey `warnings` alanına yazılır ve `complete=false` olur. |

## 2. Mimari

```
CLI (app/cli) ──► Analyzer (app/analyzers/*) ──► AnalysisRecord (app/models) ──► Renderer (app/reporting)
                        │                               ▲
                  app/core: sınırlar, güvenli I/O,      │ 0.3: integrations + storage
                  süreç izolasyonu, metin temizleme     │ 0.4: case + attack mapper
```

- Analyzer'ın çekirdeği saf fonksiyondur: `bytes → AnalysisRecord`. Dosya ve süreç yönetimi dış katmandadır.
- Renderer'lar yalnızca `AnalysisRecord` okur; analiz mantığı içermez.
- `AnalysisRecord.schema_version` ile sürümlenir. Yeni modüller kendi isteğe bağlı bölümünü ekler
  (`email`, `file`, `threat_intel`). ATT&CK eşleştirmeleri ve analist kararları, analizleri içeren `Case` modelindedir.

## 3. Sürümler

### Release 0.1 — altyapı, CLI, Email Analyzer ✅
- ✅ Paket yapısı, sınırlar, güvenli okuma, süreç izolasyonu ve zaman aşımı
- ✅ Ortak veri modeli: `AnalysisRecord`, `Finding`, `Indicator`
- ✅ Başlıklar, adresler, Received zinciri, Authentication-Results, SPF/DKIM/DMARC yorumu
- ✅ URL ve ek envanteri, ek hash'leri, gerekçeli bulgular
- ✅ `ttw email analyze` (terminal metni ve ham JSON)

### Release 0.2 — Static File Analyzer, YARA, raporlama ✅
- ✅ İçeriğe dayalı dosya türü, uzantı uyumsuzluğu, ZIP giriş listesi
- ✅ MD5/SHA-1/SHA-256, entropi (dosya ve PE bölümü), ASCII ve UTF-16LE strings
- ✅ PE metadata (`pefile`); sentetik ve rastgele bozulmuş PE'lerle test
- ✅ YARA: `include` kapalı, derlenmiş kural reddi, zaman aşımı; eşleşmede kural, meta, string ve offset
- ✅ JSON ve Jinja2 HTML rapor: autoescape, script/link/dış kaynak yok, sıkı CSP, defanged göstergeler
- ✅ **Kabul:** dosya çalıştıran kod yolu yok; HTML raporuna enjekte edilen işaretleme metin olarak görünür

### Release 0.3 — IoC Intelligence, SQLite cache ✅ (gerçek anahtarla doğrulama bekliyor)
- ✅ Ortak `Provider` arayüzü; VirusTotal, OTX, AbuseIPDB. Yalnız desteklenen türler sorgulanır
- ✅ Yalnızca komuta yazılan göstergeler gönderilir; iç adresler ve `TTW_PRIVATE_DOMAINS` reddedilir
- ✅ Yalnızca mevcut kayıt sorgulanır; yükleme veya yeniden tarama yok
- ✅ Kaynak sayıları korunur, tek skorda eritilmez; sorgu tarihi ve cache durumu gösterilir
- ✅ Rate limit, `Retry-After`, sınırlı retry, timeout; TTL'li cache; "kayıt yok" ile "hata" ayrımı
- ✅ Çevrimdışı mod ve sentetik örnek yanıtlar (`--sample-data`)
- ✅ **Kabul:** anahtarsız ve ağsız test paketi geçer; anahtar log, hata, rapor ve cache'te yer almaz (testli)
- ⬜ VirusTotal ve AbuseIPDB'nin geçerli anahtarla canlı doğrulanması

### Release 0.4 — MITRE ATT&CK Mapper, birleşik rapor ✅
- ✅ MITRE'nin resmî STIX yayınından türetilen, 20.1 sürümüne sabitlenmiş indeks; yürürlükten kalkan kimlikler çözülür
- ✅ Eşleme: technique/sub-technique, tactic, gözlem, gerekçe, kaynak, güven, `predicted | confirmed | rejected`
- ✅ Onay, red, düzeltme ve analist eşleştirmesi; her işlem vaka geçmişine yazılır
- ✅ Birden fazla analizi birleştiren vaka raporu, 12 bölümün tamamı; HTML, Markdown, JSON
- ✅ Analist notları, öneriler, ortak göstergeler
- ✅ Risk Assessment: katkılar açık; tek sinyal en yüksek düzeye çıkamaz
- ✅ **Kabul:** onaysız eşleşme hiçbir formatta kesin gibi görünmez

### Release 1.0 — olgunlaştırma (1.0.0rc1)
- ✅ Fuzz testleri (Hypothesis): parser'lar, gösterge denetimi ve tüm rapor biçimleri
- ✅ Kapsam eşiği (%90), hash'li kilit dosyası, bağımlılık denetimi
- ✅ Örnek raporlar ve ekran görüntüleri
- ✅ Docker imajı: root olmayan kullanıcı, salt-okunur kök, `--network none` ile denendi (Linux arm64)
- ✅ Yerel denetim betikleri: `scripts/check.sh`, `scripts/docker_check.sh`
- ⬜ VirusTotal ve AbuseIPDB'nin geçerli anahtarla doğrulanması; tamamlanınca sürüm 1.0.0 olur
- GitHub Actions kapsamdan çıkarıldı

### Daha sonra
- Web arayüzü: gerçek kullanım sonrası karar verilecek. Yapılırsa FastAPI, varsayılan `127.0.0.1`, yükleme sınırları, CSRF koruması
- E-posta eklerinin diske yazılmadan dosya analizine aktarılması
- OLE2 makro tespiti, Safe Links çözümü, `.msg` desteği
- Risk eşiklerinin gerçek vakalarla ayarlanması

## 4. Riskler

| Risk | Önlem |
|---|---|
| `Authentication-Results` gönderen tarafından sahte eklenebilir | `--trusted-authserv-id`; verilmezse sonuçlar "unverified" ve güven düşürülür |
| Parser'ı kilitleyen girdi | Ayrı süreç, süre dolunca kill |
| Terminal/rapor enjeksiyonu | Kontrol ve bidi karakterleri görünür kaçışa çevrilir; HTML'de autoescape |
| Yanlış pozitif (ESP, mailing list) | Düşük önem/güven ve bulgu içinde sınırlama notu |
| Public Suffix List eskimesi | Paketle gelen kopya kullanılır; bağımlılık güncellemesiyle yenilenir |
| API koşulları/limitleri değişir | 0.3 başında resmî dokümanlardan doğrulandı; sınırlar ortam değişkeniyle değiştirilebilir |
