# Değişiklikler

## 1.0.0rc1 — 2026-12-19

### Güvenlik
Fuzz testlerinin bulduğu sorunlar giderildi:
- Sonu noktalı, yüzde kodlu veya benzer karakterlerle yazılmış iç IP'ler (`http://10.0.0.1./`) `ioc lookup` denetimini aşabiliyordu.
- Bir harfe bitişik URL'ler (`xhttp://...`) raporlarda defang edilmiyordu.

### Eklenenler
- Fuzz testleri, kapsam eşiği, hash'li `requirements.lock`
- Docker imajı, yerel denetim betikleri (`scripts/check.sh`, `scripts/docker_check.sh`)
- Örnek raporlar ve ekran görüntüleri

## 0.4.0
- MITRE ATT&CK eşleştirme, vaka dosyası, risk değerlendirmesi, birleşik rapor, Markdown çıktısı

## 0.3.0
- VirusTotal, AlienVault OTX ve AbuseIPDB sorguları; SQLite cache, kota, çevrimdışı ve örnek veri modları

## 0.2.0
- Static File Analyzer, YARA, HTML rapor

## 0.1.0
- Proje altyapısı, CLI, ortak veri modeli, Email Analyzer
