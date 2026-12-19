# YARA kuralları

Hiçbir kural otomatik yüklenmez. Kullanılacak dosya veya dizini siz belirtirsiniz:

```bash
ttw file analyze ornek.bin --yara rules/examples
```

- Dizinlerde `.yar` ve `.yara` dosyaları alt dizinlerle birlikte okunur.
- Derlenmiş kurallar reddedilir, `include` kapalıdır.
- Tanımlı harici değişkenler: `filename`, `extension` (noktayla). Başka değişken isteyen kural derleme hatası verir.
- Geçersiz tek bir kural dosyası analizi durdurur; hiçbir dosya sessizce atlanmaz.

`examples/` yalnızca projenin zararsız örneklerini bulan bir deneme kuralı içerir.
Üçüncü taraf kuralları eklemeden önce lisanslarını kontrol edin.
