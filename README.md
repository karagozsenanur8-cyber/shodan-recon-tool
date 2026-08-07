# Shodan IoT Recon Tool

Shodan üzerinde pasif IoT/kamera keşfi yapan, banner verilerini fingerprint kurallarıyla değerlendiren, aday CVE kayıtları üreten ve sonuçları CSV/HTML olarak raporlayan komut satırı aracıdır.

Araç hedef cihazlara doğrudan bağlanmaz ve aktif port taraması yapmaz. Analiz, Shodan tarafından daha önce toplanmış veriler üzerinde gerçekleştirilir.

## Temel özellikler

- Vendor, port ve ülke tabanlı Shodan sorguları
- JSON envanter dosyasından public IP ve port kontrolü
- Harici fingerprint JSON dosyasından port ve banner string tabanlı keşif
- `any` ve `all` tabanlı sorgu terimi birleştirme
- Port, protokol, Shodan modülü ve banner alanı doğrulama
- Zorunlu kurallar ve puan eşiğiyle fingerprint eşleştirme
- Eşleşme nedenini ve kanıt skorunu raporlama
- Yerel JSON veri tabanından aday CVE eşleştirme
- Envanter modunda isteğe bağlı NVD API sorgusu
- Ayrıntılı CSV, özet CSV ve HTML raporu
- Çoklu Shodan sayfası desteği
- Sorgu ve varlık limitleri
- Excel formül enjeksiyonuna karşı CSV alan koruması
- Windows için bağımsız EXE paketi
- Otomatik test, derleme ve ZIP oluşturma betiği

## Teknik sınırlar

Bu araç aşağıdaki iddialarda bulunmaz:

- Fingerprint eşleşmesi, cihaz kimliğinin yüzde yüz doğrulandığı anlamına gelmez.
- CVE eşleşmesi, cihazın kesin olarak zafiyetli olduğunu kanıtlamaz.
- Shodan’da görülen portun şu anda açık olduğunu garanti etmez.
- Bulunan public IP’nin belirli bir şirkete veya müşteriye ait olduğunu kanıtlamaz.
- Araç aktif zafiyet istismarı veya doğrudan hedef taraması gerçekleştirmez.

Shodan kayıtları geçmiş zamanda yapılmış gözlemler olabilir. Kesin cihaz ve zafiyet doğrulaması için yetkili ortamda model, firmware, build ve üretici güvenlik duyuruları ayrıca incelenmelidir.

## Çalışma modları

Araç üç farklı giriş modunu destekler:

1. Vendor modu
2. Envanter modu
3. Fingerprint dosyası modu

Bu modlar aynı komutta birlikte kullanılamaz.

---

## 1. Vendor modu

Vendor adı, portlar ve isteğe bağlı ülke kodlarından Shodan sorguları üretir.

Ön izleme:

```powershell
python -m src.main `
  --vendor Axis `
  --ports 21 `
  --countries TR `
  --pages 1 `
  --format all
```

Gerçek Shodan sorgusu:

```powershell
python -m src.main `
  --vendor Axis `
  --ports 21 `
  --countries TR `
  --pages 1 `
  --format all `
  --execute
```

`--execute` verilmezse API isteği gönderilmez ve yalnızca sorgu planı gösterilir.

---

## 2. Envanter modu

Public IP ve public port içeren şirket kamera envanterini doğrular. Aynı public IP yalnızca bir kez Shodan’dan alınır; ardından envanterdeki portlarla karşılaştırılır.

Örnek dosya:

```text
examples/company_cameras.example.json
```

Örnek yapı:

```json
{
  "schema_version": 1,
  "company": "Example Company",
  "cameras": [
    {
      "asset_id": "CAM-001",
      "public_ip": "203.0.113.10",
      "public_port": 554,
      "expected_vendor": "Dahua",
      "model": "",
      "firmware_version": "",
      "build_date": "",
      "location": "Building A"
    }
  ]
}
```

Ön izleme:

```powershell
python -m src.main `
  --inventory .\examples\company_cameras.example.json `
  --format all
```

Gerçek Shodan kontrolü:

```powershell
python -m src.main `
  --inventory .\examples\company_cameras.example.json `
  --format all `
  --execute
```

Yerel CVE sonucu bulunmayan vendor-model kayıtlarında NVD araması:

```powershell
python -m src.main `
  --inventory .\examples\company_cameras.example.json `
  --online-cve `
  --max-nvd-results 20 `
  --format all `
  --execute
```

`--online-cve` şimdilik yalnızca envanter modunda kullanılabilir.

Örnek dosyadaki `203.0.113.0/24` ve `198.51.100.0/24` adresleri dokümantasyon amacıyla ayrılmış örnek IP bloklarıdır. Gerçek Shodan sorgusu için yetkili public IP adresleri kullanılmalıdır.

---

## 3. Fingerprint dosyası modu

Bu mod, önceden IP adresi bilinmeyen cihazları port, protokol ve ayırt edici banner stringleriyle Shodan üzerinde arar.

Mentör veya kullanıcı, desteklenen şemaya uygun bir fingerprint JSON dosyası hazırlar. Araç:

1. Dosyayı doğrular.
2. Port ve keşif stringlerinden Shodan sorguları üretir.
3. Shodan’dan aday kayıtları alır.
4. Aday kayıtları yerel eşleştirme kurallarıyla tekrar değerlendirir.
5. Eşleşen public IP adreslerini ve kanıtları raporlar.

Örnek dosyalar:

```text
examples/customer_fingerprints.example.json
examples/axis_fingerprint.real.json
```

Ön izleme:

```powershell
python -m src.main `
  --fingerprint-file .\examples\customer_fingerprints.example.json `
  --countries TR `
  --pages 1 `
  --format all
```

Gerçek keşif:

```powershell
python -m src.main `
  --fingerprint-file .\examples\customer_fingerprints.example.json `
  --countries TR `
  --pages 1 `
  --format all `
  --execute
```

Fingerprint dosyası modunda `--ports` kullanılmaz. Portlar JSON dosyasındaki `service.ports` alanından okunur.

### Fingerprint şemasının temel alanları

Her fingerprint kaydı genel olarak şunları içerir:

- `id`: Benzersiz fingerprint kimliği
- `enabled`: Kuralın etkin olup olmadığı
- `vendor`: Üretici
- `product_family`: Ürün ailesi
- `device_type`: Cihaz türü
- `service.ports`: Beklenen portlar
- `service.protocols`: Beklenen uygulama protokolleri
- `service.shodan_modules`: Beklenen Shodan modülleri
- `discovery.terms`: Shodan sorgusunda kullanılacak stringler
- `discovery.term_mode`: `any` veya `all`
- `match_rules`: Shodan kaydında aranacak doğrulama kuralları
- `match_policy.minimum_score`: Kabul için gereken puan
- `match_policy.required_rule_ids`: Mutlaka eşleşmesi gereken kurallar

### `any` ve `all` farkı

`term_mode: "any"` kullanılırsa her keşif stringi için ayrı sorgu üretilir.

Örnek:

```text
port:80 "Vendor Camera"
port:80 "Vendor-WebServer"
```

`term_mode: "all"` kullanılırsa terimler aynı sorguda birlikte aranır.

Örnek:

```text
port:21 "AXIS" "Network Camera"
```

### Match kuralları

Kurallar şu operatörleri destekler:

- `contains`: Alan, verilen stringi içerir.
- `equals`: Alan tamamen verilen değere eşittir.

Kurallar birden fazla Shodan alanında aranabilir. Örneğin:

```json
{
  "id": "axis_vendor_signature",
  "fields": [
    "data",
    "product"
  ],
  "operator": "contains",
  "value": "AXIS",
  "score": 50
}
```

Bir kayıt ancak:

- Port koşulu,
- Protokol koşulu,
- Zorunlu kurallar,
- Minimum kanıt skoru

sağlandığında eşleşmiş kabul edilir.

### Eşleşme açıklaması

Raporlarda şu kanıtlar gösterilir:

- Kullanılan fingerprint kimliği
- Gözlemlenen ve beklenen port
- Gözlemlenen ve beklenen protokol
- Eşleşen stringler
- Stringlerin bulunduğu Shodan alanları
- Karşılanan kural kimlikleri
- Toplam kanıt skoru
- Gerekli minimum eşik
- Kaydın neden kabul veya reddedildiği

Aynı fingerprint ve aynı kanıtlarla eşleşen farklı cihazlarda açıklamanın ana kısmı aynı olabilir. IP, ürün/model ve ham Shodan kaydı her sonuç satırında ayrıca raporlanır.

---

## API anahtarları

Proje kökündeki `.env.example` dosyasını `.env` adıyla kopyalayın:

```powershell
Copy-Item .\.env.example .\.env
```

Ardından `.env` dosyasını düzenleyin:

```env
SHODAN_API_KEY=GERCEK_SHODAN_API_ANAHTARI
NVD_API_KEY=ISTEGE_BAGLI_NVD_API_ANAHTARI
```

- `SHODAN_API_KEY`, gerçek Shodan sorguları için zorunludur.
- `NVD_API_KEY`, isteğe bağlıdır ve NVD istek limitlerini iyileştirir.
- `.env` Git tarafından takip edilmez.
- Gerçek anahtarlar `.env.example` içine yazılmamalıdır.

## Python ile kurulum

Gereksinimler:

- Python 3.12
- İnternet bağlantısı
- Shodan API hesabı

Sanal ortam oluşturma:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Bağımlılıkları yükleme:

```powershell
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Yardım ekranı:

```powershell
python -m src.main --help
```

## Windows EXE kullanımı

ZIP paketini açın ve PowerShell’i `shodan-recon` klasöründe başlatın.

`.env.example` dosyasını `.env` olarak kopyalayın:

```powershell
Copy-Item .\.env.example .\.env
notepad .\.env
```

Yardım ekranı:

```powershell
.\shodan-recon.exe --help
```

Fingerprint ön izlemesi:

```powershell
.\shodan-recon.exe `
  --fingerprint-file .\examples\customer_fingerprints.example.json `
  --countries TR `
  --pages 1 `
  --format all
```

Gerçek çalıştırma:

```powershell
.\shodan-recon.exe `
  --fingerprint-file .\examples\customer_fingerprints.example.json `
  --countries TR `
  --pages 1 `
  --format all `
  --execute
```

EXE paketi için ayrıca Python kurulması gerekmez. `_internal` klasörü ve EXE’nin yanındaki veri klasörleri silinmemelidir.

## Ortak komut seçenekleri

| Seçenek | Açıklama |
|---|---|
| `--vendor` | Vendor tabanlı çalışma modunu seçer |
| `--inventory` | JSON kamera envanteri modunu seçer |
| `--fingerprint-file` | Gelişmiş fingerprint JSON modunu seçer |
| `--ports` | Vendor modunda virgülle ayrılmış portlar |
| `--countries` | ISO alpha-2 ülke kodları |
| `--pages` | Her sorgu için alınacak Shodan sayfası |
| `--format` | `detailed`, `summary`, `both`, `html` veya `all` |
| `--execute` | Gerçek API isteklerini etkinleştirir |
| `--max-queries` | Üretilebilecek en yüksek sorgu sayısı |
| `--max-assets` | Envanter modundaki public IP sınırı |
| `--online-cve` | Envanter modunda NVD sorgusunu etkinleştirir |
| `--max-nvd-results` | Vendor-model başına NVD CVE sınırı |

## Raporlar

Raporlar `output/` klasöründe oluşturulur.

### Ayrıntılı CSV

Şunları içerir:

- Sorgu ve çalışma bilgileri
- Public IP, port ve transport
- Shodan modülü
- Product, version, organization ve location
- Ham banner verisi
- Fingerprint kimliği
- Port ve protokol kanıtları
- Eşleşen kurallar ve stringler
- Kanıt skoru ve açıklaması
- Aday CVE kimlikleri
- Severity, CVSS, açıklama, kaynak ve öneri

### Özet CSV

İnceleme için gerekli temel cihaz, fingerprint ve CVE alanlarını içerir. Ham banner ve geniş Shodan metadata alanları azaltılmıştır.

CSV dosyaları:

- UTF-8 BOM ile yazılır.
- `;` ayırıcı kullanır.
- Türkçe Excel kurulumlarıyla uyumludur.
- Potansiyel Excel formülleri güvenli hâle getirilir.

### HTML raporu

Şunları sunar:

- Toplam kayıt sayısı
- Tanınan cihaz sayısı
- Aday CVE sayısı
- Vendor ve severity dağılımı
- Cihaz/IP tablosu
- Fingerprint kanıt skoru
- Açılır eşleşme açıklaması

## CVE değerlendirmesi

Yerel CVE kayıtları:

```text
config/cve_database.json
```

Yerel eşleştirme kanıt seviyeleri vendor, ürün ailesi, model, sürüm veya build bilgisine göre değişebilir.

`vendor_candidate`, yalnızca vendor seviyesinde bir inceleme adayıdır. Bu, rapordaki cihazın ilgili CVE’den kesin olarak etkilendiğini göstermez.

NVD verisi kullanıldığında sonuçlar CPE tabanlı aday kayıtlardır. NVD kullanımı da tek başına kesin zafiyet doğrulaması değildir.

## Proje yapısı

```text
shodan-recon-tool/
├── config/
│   ├── cve_database.json
│   └── fingerprints.json
├── examples/
│   ├── axis_fingerprint.real.json
│   ├── company_cameras.example.json
│   └── customer_fingerprints.example.json
├── scripts/
│   └── build_release.ps1
├── src/
│   ├── banner_parser.py
│   ├── cve_checker.py
│   ├── fingerprint_discovery.py
│   ├── fingerprint_loader.py
│   ├── fingerprint_matcher.py
│   ├── fingerprint_query_builder.py
│   ├── html_reporter.py
│   ├── inventory_analyzer.py
│   ├── inventory_loader.py
│   ├── inventory_reporter.py
│   ├── main.py
│   ├── nvd_client.py
│   ├── paths.py
│   ├── query_granularizer.py
│   ├── reporter.py
│   └── shodan_client.py
├── templates/
│   └── report_template.html
├── tests/
├── .env.example
├── requirements.txt
├── shodan-recon.spec
└── README.md
```

## Modüller

- `main.py`: CLI argümanları ve çalışma modu yönlendirmesi
- `shodan_client.py`: Shodan API iletişimi
- `query_granularizer.py`: Vendor sorgularını port ve ülkeye göre parçalama
- `banner_parser.py`: Yerleşik fingerprint eşleştirmesi
- `fingerprint_loader.py`: Harici fingerprint JSON doğrulaması
- `fingerprint_query_builder.py`: Fingerprint kurallarından Shodan sorgusu üretimi
- `fingerprint_matcher.py`: Puanlı ve zorunlu kurallı banner değerlendirmesi
- `fingerprint_discovery.py`: Shodan sorgusu, sayfalama, eşleştirme ve sonuç birleştirme
- `inventory_loader.py`: Kamera envanteri doğrulaması
- `inventory_analyzer.py`: Envanter-Shodan karşılaştırması
- `cve_checker.py`: Yerel aday CVE eşleştirmesi
- `nvd_client.py`: İsteğe bağlı NVD API sorgusu
- `reporter.py`: CSV satırları ve rapor dosyaları
- `html_reporter.py`: Genel HTML raporu
- `inventory_reporter.py`: Envanter raporları
- `paths.py`: Kaynak kod ve EXE için taşınabilir dosya yolları

## Testler

Tüm testleri çalıştırmak için:

```powershell
python -m unittest discover -s tests -v
```

Mevcut sürümde 183 test bulunmaktadır.

Test kapsamı şunları içerir:

- Fingerprint ve CVE veri doğrulaması
- Port ve protokol kontrolü
- Pozitif ve negatif banner eşleşmeleri
- Query üretimi
- Sayfalama
- Hata yönetimi
- Envanter analizi
- NVD istemcisi
- CSV ve HTML raporları
- CLI ön izleme ve çalıştırma davranışları
- EXE dosya yolları

## Windows release oluşturma

PyInstaller kurulumu:

```powershell
python -m pip install pyinstaller
```

Otomatik derleme:

```powershell
powershell.exe `
  -NoProfile `
  -ExecutionPolicy Bypass `
  -File .\scripts\build_release.ps1
```

Betik:

1. Python dosyalarını derler.
2. Tüm testleri çalıştırır.
3. Eski `build`, `dist` ve `release` klasörlerini temizler.
4. PyInstaller ile EXE oluşturur.
5. Config, template ve örnekleri kopyalar.
6. EXE kabul testini çalıştırır.
7. Gerçek `.env` sızıntısını kontrol eder.
8. `release/shodan-recon-windows-x64.zip` dosyasını oluşturur.

## Güvenli kullanım

Bu araç yalnızca:

- Sahibi olduğunuz,
- Açıkça test yetkisi aldığınız,
- Kurumsal politika ve yürürlükteki mevzuat kapsamında inceleyebildiğiniz

sistemler için kullanılmalıdır.

Fingerprint modu global Shodan sonuçları üretebilir. Bir cihazın belirli bir müşteriye ait olduğu yalnızca banner benzerliğinden çıkarılamaz. Sahiplik doğrulaması için ayrı kurumsal kayıtlar ve yetkili süreçler gerekir.