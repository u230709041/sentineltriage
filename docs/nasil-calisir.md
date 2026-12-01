# SentinelTriage nasıl çalışır?

Bu belge projenin tasarım kararlarını Türkçe anlatır. Kodu okurken yanında açık tutmak için yazıldı.

## 1. Çözülen sorun

Bir güvenlik operasyon merkezinde (SOC) analistin önüne gelen uyarıların çok büyük kısmı ya zararsızdır ya da aynı olayın tekrarıdır:

- İnternete açık her sunucu günde yüzlerce farklı IP'den taranır. Her tarama bir IDS uyarısı üretir.
- Kurallar "tehlikeli olabilir" diye yazılır. Dropbox kullanan bir çalışan, curl kullanan bir betik, şirketin kendi zafiyet tarayıcısı her gün aynı uyarıları tetikler.
- Gerçek bir saldırı tek bir büyük uyarı olarak gelmez. Bir tarama uyarısı, birkaç yanlış şifre, bir başarılı giriş, dışarı giden bir veri akışı olarak gelir; her biri farklı bir araçta ve tek başına sıradan görünür.

Uyarılar en yüksek önem derecesinden başlanarak tek tek açılırsa, analist günün çoğunu zararsız uyarılarla geçirir ve parçalara bölünmüş gerçek saldırıyı fark etmeyebilir. Buna **uyarı yorgunluğu** (alert fatigue) denir.

SentinelTriage'ın cevabı: uyarıları tek tek değil, **ait oldukları olay** üzerinden değerlendirmek ve olayları **gerekçeli bir puanla** sıralamak.

## 2. Akış

```
girdi dosyaları → normalleştirme → bastırma → tekilleştirme → ilişkilendirme → puanlama → sıralı olaylar
```

Her adım `pipeline.py` içindeki `process` fonksiyonunda sırayla çağrılır. Adımların hiçbiri veritabanına ya da ağa dokunmaz. Sadece veri alıp veri döndürürler. Bu yüzden her biri ayrı ayrı test edilebilir.

## 3. Normalleştirme (`adapters/`)

Her kaynağın kendi formatı var: Suricata `eve.json` satırları, Windows olay kayıtları, SentinelAuth'un JSON listesi. Adaptörler bunları tek bir yapıya, `models.py` içindeki `Alert` sınıfına çevirir. Böylece sonraki adımlar uyarının nereden geldiğini bilmek zorunda kalmaz.

Her uyarıya iki ortak etiket verilir:
- **Önem** (`Severity`): low, medium, high, critical. Suricata'nın 1–3 arası önceliği burada ters çevrilerek eşlenir (Suricata'da 1 en ciddi olanıdır).
- **Kategori** (`Category`): MITRE ATT&CK taktiklerine benzer bir sınıflandırma. Keşif, kimlik bilgisi erişimi, ilk erişim, ..., veri sızdırma. Eşleme `taxonomy.py` içinde. Önce kural adındaki anahtar kelimelere bakılır ("MALWARE", "SCAN", "exfil"), bulunamazsa Suricata'nın sınıf türüne (classtype).

**Windows adaptörü ayrıca bir tespit motoru.** Tek bir başarısız giriş (4625) bir yazım hatasıdır, uyarı değildir. Bu yüzden adaptör olayları zaman sırasıyla gezer ve örüntü arar:
- Aynı IP'den 10 dakika içinde 5 başarısız giriş → kaba kuvvet uyarısı.
- Kaba kuvvetten sonraki 30 dakika içinde aynı IP ya da hesapla başarılı bir ağ girişi (4624, LogonType 3/10) → **saldırı başarılı oldu** uyarısı. Bu uyarı "compromise" olarak işaretlenir.
- Yeni kullanıcı (4720), ayrıcalıklı gruba ekleme (4732...), güvenlik günlüğünün silinmesi (1102).

Her `Alert`, oluşturulduğu ham kayıtların kimliklerini `origin_ids` alanında tutar. Değerlendirme adımı etiketleri bu kimlikler üzerinden eşleştirir.

## 4. Bastırma (`suppress.py`)

Bilinen ve zararsız olduğu kesin olan uyarılar baştan atılır. Örnek: şirketin kendi zafiyet tarayıcısı her gece bütün ağı tarar. Bu uyarılar doğrudur ama kimsenin bakmasına gerek yoktur. Bastırma kuralları config dosyasında tanımlanır; bir uyarı, kuralda yazan her alanla eşleşirse atılır. Atılan uyarılar sayılır ve raporda gösterilir, böylece bir kuralın ne kadar şey gizlediği her zaman görünür kalır.

## 5. Tekilleştirme (`dedup.py`)

Bir port taraması aynı kuralı bir dakikada yüzlerce kez tetikleyebilir. Analist için bu tek bir olaydır. Aynı kural, aynı varlıklar arasında, aralarında en fazla 15 dakika olacak şekilde tekrar ederse tek bir **grup** (`Group`) olur. Daha uzun bir aradan sonra yeni bir grup başlar, böylece saatler sonra geri gelen bir saldırı eski grubun içinde kaybolmaz.

## 6. İlişkilendirme (`correlate.py`)

Projenin özü bu adım. Fikir bir grafik:
- Her grup bir düğüm.
- İki grup ortak bir **varlığa** (entity: saldırgan IP'si, kullanıcı adı, makine) sahipse ve zamanları birbirine 60 dakikadan yakınsa aralarına kenar çizilir.
- Birbirine bağlı her küme bir **olay** (`Incident`) olur.

Kümeleri bulmak için **union-find** (birleşim-bul) veri yapısı kullanılır. Her varlık için, o varlığı içeren gruplar zaman sırasına dizilir ve ardışık olanlar arasındaki boşluk pencereden küçükse birleştirilir. Bütün grup çiftlerini karşılaştırmaya gerek kalmaz.

**Varlık eşleme** (`entities.py`): Suricata bir makineyi IP'siyle (10.0.0.10), Windows ise adıyla (WEB-01) bildirir. Config'deki `assets` listesi ikisini aynı isme (`asset:web-01`) bağlar, böylece iki kaynaktan gelen uyarılar birleşebilir.

Gerçek trafikte bu basit fikrin iki sorunu var:

**Sorun 1: Hub'lar.** İnternetin her yerinden taranan bir web sunucusu binlerce ilgisiz uyarıda geçer. Bu sunucu üzerinden bağlantı kurulursa, dünyadaki bütün tarayıcılar tek bir dev olayda birleşir. Çözüm: bir varlık, `hub_degree` (25) değerinden fazla farklı varlıkla birlikte görünüyorsa **hub** sayılır ve bağlantı kurmak için kullanılmaz.

**Sorun 2: Saldırı tam da hub üzerinden devam eder.** Saldırgan web sunucusuna girdikten sonraki adımlar artık saldırganın IP'sinden değil, **sunucunun kendisinden** gelir: sunucudan dışarı giden veri, sunucuda silinen günlük. Sunucu hub olduğu için bu adımlar bağlanamaz. Çözüm **pivot** kuralı:
- Bir makinede "saldırı başarılı" işareti görülürse (kaba kuvvetten sonra giriş, içeriden dışarı komuta-kontrol trafiği, silinen günlük) ya da bir makineye yanal hareket yapılırsa,
- o makineden **çıkan** ve bir saldırı aşamasına ait olan uyarılar, sonraki 2 saat (ve önceki 30 dakika) içinde olaya eklenir.
- Makineyi **hedef alan** uyarılar (başka botların taramaları) eklenmez. Politika ve bilgi uyarıları (sunucunun olağan güncellemesi) da eklenmez.

## 7. Puanlama (`scoring.py`)

Her olay, isimli faktörlerin toplamıyla 0–100 arası bir puan alır. Her faktör analiste puanıyla ve gerekçesiyle gösterilir. SentinelAuth'taki risk motoruyla aynı ilke: puan her zaman açıklanabilir olmalı.

En önemli faktörler:
- **kill_chain:** olayın kaç farklı saldırı aşamasını kapsadığı. Tek aşamada kalan bir olay (sadece tarama) çoğunlukla gürültüdür. Taramadan girişe, girişten veri sızdırmaya ilerleyen bir olay gerçek bir saldırıya çok daha çok benzer.
- **progression:** aşamaların saldırı sırasıyla gerçekleşmesi.
- **compromise:** saldırının başarılı olduğuna dair işaret.
- **multi_source:** birbirinden bağımsız araçların aynı olayı görmesi. Bir IDS kuralı yanılabilir; aynı şeyi Windows günlüğünün de görmesi yanılma olasılığını düşürür.
- **noisy_rules (eksi):** olaydaki bütün uyarılar, ağın her yerinde sürekli tetiklenen kurallardan geliyorsa. Bunun için bir kuralın hem bütün grupların belli bir payını oluşturması hem de çok sayıda farklı kaynaktan gelmesi gerekir. Tek bir saldırganın tek bir kuralı yüzlerce kez tetiklemesi gürültü sayılmaz.
- **feedback:** analist daha önce aynı kurallar için "yanlış alarm" dediyse puan düşer, "gerçek saldırı" dediyse artar.

## 8. Değerlendirme (`simulate.py`, `evaluate.py`)

Bir önceliklendirme yönteminin işe yarayıp yaramadığını ölçmek için hangi uyarıların gerçek saldırıya ait olduğunu bilmek gerekir. `simulate.py`, gerçekçi arka plan gürültüsü ve içine gizlenmiş beş saldırı kampanyası içeren bir gün üretir. Hangi ham kaydın hangi kampanyaya ait olduğu `ground-truth.json` dosyasına yazılır.

`evaluate.py` üç yöntemi karşılaştırır:
1. **SentinelTriage:** ilişkilendirilmiş olaylar, açıklanabilir puana göre.
2. **Sadece önem derecesi:** aynı olaylar, ama sadece en ciddi uyarılarına göre sıralı. Puanlamanın katkısını ayrıca görmek için.
3. **Ham uyarı kuyruğu:** hiç ilişkilendirme yok, her uyarı bir satır, en ciddiden başlayarak.

Ölçülenler:
- **recall@k:** saldırıların kaçının ilk k öğe içinde bulunduğu.
- **MRR (mean reciprocal rank):** 1/sıra değerlerinin ortalaması. Bütün saldırılar birinci sıradaysa 1.0.
- **Parçalanma:** bir kampanyanın kaç olaya bölündüğü (ideal: 1).
- **Kapsama:** kampanyanın uyarılarının ne kadarının ana olayında olduğu.
- **Saflık:** ana olaydaki uyarıların ne kadarının gerçekten o kampanyaya ait olduğu.

**Dürüst sınır:** Senaryoyu yöntemle birlikte tasarladığımız için bu değerlendirme yöntemin genel geçer olduğunu kanıtlamaz. Tekrarlanabilir bir test ortamıdır: config'deki pencereleri ya da ağırlıkları değiştirip sonucun nasıl değiştiğini görebilirsin. Gerçek bir değerlendirme, etiketli açık veri setlerindeki paket kayıtlarının Suricata'dan geçirilmesiyle yapılır.

## 9. Web arayüzü ve güvenliği (`web/app.py`)

Arayüz analistin kendi bilgisayarında çalışmak için tasarlandı ve sadece 127.0.0.1'de dinliyor. Giriş ekranı olmadığı için üç önlem var:
- **TrustedHostMiddleware:** sadece `localhost` adına gelen istekler kabul edilir. Bu, kötü niyetli bir sitenin tarayıcıyı kendi alan adı üzerinden 127.0.0.1'e istek attırdığı **DNS rebinding** saldırısını engeller.
- **X-Requested-With başlığı:** değişiklik yapan istekler sadece bu başlığa sahip JSON istekleri olarak kabul edilir. Başka bir sitedeki form bu başlığı ekleyemez; JavaScript ile eklemeye çalışırsa tarayıcı önce sunucuya izin sorar (CORS preflight) ve sunucu izin vermez. Bu, **CSRF** (siteler arası istek sahteciliği) saldırısını engeller.
- **Content-Security-Policy:** sayfalar sadece bu sunucudan gelen betik ve stilleri yükleyebilir. Bu yüzden şablonlarda satır içi `style` ya da `<script>` yok.

## 10. Eksikler ve geliştirme fikirleri

- Toplu (batch) çalışıyor. Gerçek bir sistem yeni uyarıları sürekli işlemeli ve açık olayları güncellemeli.
- İlişkilendirme sadece ortak varlıklara dayanıyor. Her adımda IP ve kullanıcı değiştiren saldırılar bağlanamaz.
- Ağırlıklar elle seçildi. Analist geri bildirimleri biriktikçe ağırlıklar bu verilerden öğrenilebilir.
- Etiketli açık bir veri setiyle gerçek bir değerlendirme yapılabilir.
