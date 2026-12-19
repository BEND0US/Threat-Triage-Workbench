# Email Analyzer

Yerel bir EML dosyasını ağ kullanmadan inceler. Linkleri açmaz, HTML'i render etmez, ekleri diske yazmaz.

## Kimlik doğrulama sonuçlarının yorumu

Araç SPF, DKIM veya DMARC'ı **yeniden hesaplamaz**. Alıcı sunucunun `Authentication-Results` başlığına yazdığı sonucu okur.
Gönderen de bu başlığı ekleyebildiği için sonuç, kaynağı kadar güvenilirdir:

| `trust` | Anlamı |
|---|---|
| `analyst_trusted` | Başlık, `--trusted-authserv-id` ile belirttiğiniz sunucuya ait |
| `unverified_topmost` | Seçenek verilmedi; en üstteki başlık kullanıldı, güven düzeyi düşürüldü |
| `no_trusted_header` | Seçenek verildi ama eşleşen başlık yok; sonuçlar değerlendirilmedi |
| `absent` | Başlık yok |

Seçenek yalnızca isim karşılaştırır. Koruma, ağ geçidinizin aynı isimle dışarıdan gelen başlıkları silmesine bağlıdır.

## Bulgular

| Kural | Gözlem | Önem |
|---|---|---|
| EML-SND-001 | From yok veya ayrıştırılamıyor | medium |
| EML-SND-002 | Birden fazla From başlığı/adresi | medium |
| EML-SND-003 | Görünen adda farklı bir e-posta adresi | high |
| EML-SND-004 | Gönderen alan adı IDN | low |
| EML-DOM-001 | Reply-To alan adı From'dan farklı | medium |
| EML-DOM-002 | Return-Path alan adı From'dan farklı | low |
| EML-AUT-001 | Authentication-Results yok | info |
| EML-AUT-002 | Güvenilen sunucudan başlık yok | medium |
| EML-AUT-003 | Başarılı kontroller görünen göndereni kapsamıyor | medium |
| EML-SPF-001, EML-DKIM-001 | Sonuç pass değil | info–medium |
| EML-DMARC-001 | Sonuç pass değil | low–high |
| EML-RCV-001 | Received yok | info |
| EML-RCV-002 | Received zamanları 5 dakikadan fazla geriye gidiyor | low |
| EML-URL-001 | Link metni ile hedef alan adı farklı | high |
| EML-URL-002 | URL'de IP adresi (tam sayı/hex biçimleri dahil) | medium |
| EML-URL-003 | Host bölümünde `@` öncesi metin | medium |
| EML-URL-004 | URL alan adı IDN | low |
| EML-URL-005 | `javascript:`, `data:`, `vbscript:` veya `file:` linki | medium |
| EML-URL-006 | HTML gövdesinde form | medium |
| EML-ATT-001 | Ek adında yazı yönü kontrol karakteri | high |
| EML-ATT-002 | Çift uzantıyla gizlenen çalıştırılabilir tür | high |
| EML-ATT-003 | Çalıştırılabilir/script uzantısı | high |
| EML-ATT-004 | İçerik MZ/ELF ile başlıyor, ad bunu göstermiyor | high |
| EML-ATT-005 | Makro içerebilen Office biçimi | medium |
| EML-ATT-006 | HTML/SVG eki | medium |
| EML-ATT-007 | Arşiv veya disk imajı | low |

`severity`, gözlem doğruysa ne kadar dikkat gerektirdiğini; `confidence`, kanıtın bu endişeyi ne ölçüde desteklediğini belirtir.

## Bilinen sınırlamalar

- Outlook `.msg` desteklenmez. S/MIME ve PGP içerikleri çözülmez.
- HTML eklerinin ve arşivlerin içi incelenmez; eklerin dosya türü tam olarak belirlenmez. Eki kendiniz dışa aktarırsanız `ttw file analyze` ile inceleyebilirsiniz.
- Safe Links gibi sarmalanmış URL'ler çözülmez.
- ARC ve Received-SPF başlıkları listelenir ama yorumlanmaz.
- Ekli e-postanın hash'i, yeniden serileştirilmiş hâline aittir ve özgün dosyadan farklı olabilir.
- Base64/quoted-printable kodlanmış `message/rfc822` ekleri incelenmez; bu durum uyarı olarak bildirilir.
