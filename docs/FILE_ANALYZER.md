# Static File Analyzer

Yerel bir dosyayı ağ kullanmadan, yalnızca baytlarını okuyarak inceler. Dosya çalıştırılmaz, arşivler açılmaz, sandbox'a gönderilmez.

```bash
ttw file analyze ornek.exe --yara kurallarim/ --format html --output rapor.html
```

## İncelenenler

- MD5, SHA-1, SHA-256, boyut, dosya sistemi değişiklik zamanı
- İçeriğe göre dosya türü (uzantıya bakılmaz)
- Entropi: tüm dosya ve her PE bölümü
- ASCII ve UTF-16LE string'ler (Türkçe harfler dahil); içlerindeki URL ve IPv4 adresleri gösterge olur
- ZIP tabanlı dosyalarda yalnızca giriş listesi: şifre, makro projesi, çalıştırılabilir adlar
- PE: mimari, derleme zamanı, giriş noktası, bölümler, import/export, imphash, sürüm bilgisi, PDB yolu, overlay, imza varlığı
- Sizin verdiğiniz YARA kuralları. Ayrıntılar: [rules/README.md](../rules/README.md)

## Bulgular

| Kural | Gözlem | Önem |
|---|---|---|
| FIL-NAM-001 | Adda yazı yönü kontrol karakteri | high |
| FIL-NAM-002 | Çift uzantıyla gizlenen çalıştırılabilir tür | high |
| FIL-TYP-001 | İçerik uzantıyla uyuşmuyor | low; içerik çalıştırılabilirse high |
| FIL-DOC-001 | Office belgesinde VBA makro projesi | medium |
| FIL-ARC-001 | Parola korumalı arşiv girişi | low |
| FIL-ARC-002 | ZIP içinde çalıştırılabilir/script adı | medium |
| FIL-ENT-001 | Yüksek entropi (≥ 7,2), PE dışı ikililer | low |
| FIL-YAR-001 | YARA kuralı eşleşti | medium (sabit) |
| FIL-PE-001 | Yüksek entropili bölüm | medium (kod) / low (veri) |
| FIL-PE-002 | Hem yazılabilir hem çalıştırılabilir bölüm | medium |
| FIL-PE-003 | Giriş noktası çalıştırılabilir bölüm dışında | medium |
| FIL-PE-004 | Başka süreçleri değiştirebilen import'lar | medium |
| FIL-PE-005 | Son bölümden sonra ek veri | info |
| FIL-PE-006 | Derleme zamanı gelecekte | info |
| FIL-PE-007 | Gömülü Authenticode imzası yok | info |

## Bilinen sınırlamalar

- Authenticode imzasının yalnızca **varlığına** bakılır; geçerliliği doğrulanmaz.
- Eski Office (OLE2) dosyalarındaki makrolar tespit edilmez; makro kodu hiçbir biçimde çıkarılmaz.
- ELF, Mach-O ve PDF için yalnızca tür belirlenir, yapı ayrıştırılmaz.
- Arşiv içerikleri analiz edilmez; RAR, 7z ve diğerlerinde giriş listesi de yoktur.
- UTF-16BE ile Latin dışı alfabelerdeki UTF-16 string'ler bulunmaz. Gizlenmiş string'ler çözülmez.
- String içindeki IPv4 benzeri değerler sürüm numarası olabilir; raporda böyle işaretlenir.
- String'den alınan URL'ler çoğunlukla zararsızdır (XML şemaları, sertifika adresleri).
- String listesi `TTW_MAX_STRINGS` ile sınırlıdır; sayılar ve göstergeler dosyanın tamamını kapsar.
- 100 MB'lık bir dosya yaklaşık 10–15 saniye sürer. Yoğun YARA kurallarıyla `TTW_TIMEOUT_SECONDS` değerini artırmanız gerekebilir.
