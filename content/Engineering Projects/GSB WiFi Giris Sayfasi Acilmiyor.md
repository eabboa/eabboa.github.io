---
title: "GSB WiFi giriş sayfası açılmıyor: KYK yurt interneti için çözüm"
description: "GSBWIFI ağına bağlanıyorsunuz ama wifi.gsb.gov.tr açılmıyor mu? Nedenleri, elle çözümü ve sorunu kendisi bulup düzelten ücretsiz Windows script'i."
date: 2026-12-26
lang: tr
tags:
  - gsb-wifi
  - kyk-wifi
aliases:
  - gsb-wifi
---

Laptopunuz GSBWIFI ağına bağlanıyor ama `wifi.gsb.gov.tr` açılmıyorsa sorun çoğu zaman şifrenizde değildir. Laptop giriş sayfasına ulaşamıyordur. Aynı sorunu kendi laptopumda yaşadım, nedenini buldum ve çözümü ücretsiz bir script'e koydum.

**[Script'i GitHub'dan indirin: gsb-wifi-onar](https://github.com/eabboa/gsb-wifi-onar)**

## Bu sayfa hangi hatalar için

- GSB WiFi bağlanıyor ama internet yok
- KYK WiFi giriş ekranı gelmiyor
- `wifi.gsb.gov.tr` için "Bu siteye ulaşılamıyor" yazıyor
- `DNS_PROBE_FINISHED_NXDOMAIN` ya da "DNS adresi bulunamadı" hatası çıkıyor
- Yurt interneti telefonda çalışıyor, laptopta çalışmıyor

## Önce telefonunuzdan deneyin

Mobil veriyi kapatın, telefonunuzla aynı ağa bağlanın ve `http://wifi.gsb.gov.tr` adresini açın. Telefonda da açılmıyorsa sorun büyük ihtimalle yurdun ağındadır. Bu durumda yurt yönetimine haber vermek gerekir, laptopta yapacağınız bir ayar bunu düzeltmez.

Telefonda açılıyorsa aşağıdaki adımlarla devam edin.

## Elle çözüm

1. **VPN ve DPI araçlarını kapatın.** GoodbyeDPI, zapret, Cloudflare WARP ve benzeri araçlar DNS isteklerini başka bir sunucuya yollayabilir. `wifi.gsb.gov.tr` adresini ise sadece yurdun kendi DNS sunucusu bilir.
2. **DNS ayarını otomatiğe alın.** Ayarlar, Ağ ve İnternet, Wi-Fi, GSBWIFI özellikleri yolunu izleyin ve DNS sunucusu atamasını Otomatik (DHCP) yapın. 8.8.8.8 ya da 1.1.1.1 yazılıysa giriş sayfası açılmaz.
3. **Tarayıcıda "Güvenli DNS kullan" ayarını kapatın.** Chrome'da Ayarlar, Gizlilik ve güvenlik, Güvenlik bölümündedir.
4. **Rastgele donanım adresini açın.** Aynı GSBWIFI özellikleri sayfasında "Rastgele donanım adresleri" ayarını açın, ağdan çıkıp yeniden bağlanın. Benim laptopumda sorunu bu çözdü.

## Script ile çözüm

[gsb-wifi-onar](https://github.com/eabboa/gsb-wifi-onar) tek bir `.bat` dosyasıdır, kurulum istemez. Bağlantının nerede koptuğuna bakar, çözümleri sırayla dener ve sorun düzelince durur. TC kimlik numaranızı ve şifrenizi istemez.

1. Dosyayı telefonunuzun internetiyle indirin ve çift tıklayın.
2. Yönetici iznini onaylayın.
3. Onarmak için `1`, yapılan değişiklikleri geri almak için `2`, hiçbir şeyi değiştirmeden sadece sorunu görmek için `3` yazın.

Windows, dosya imzalı olmadığı için uyarı gösterebilir. Kodun tamamı GitHub'da açıktır, çalıştırmadan önce okuyabilirsiniz.

## Sorunun nedenini nasıl buldum

Laptopum ağdan IP adresi alıyordu, tarayıcı ise DNS hatası veriyordu. DNS sunucusu başka bir ağda olduğu için sorgunun önce gateway'e, yani laptopu yurt ağının dışına bağlayan cihaza gitmesi gerekiyordu.

Laptop bir cihaza paket yollamadan önce ARP protokolü ile onun MAC adresini sorar. ARP tablosuna baktığımda gateway'in satırında `Incomplete` yazıyordu. Laptop soruyordu ama gateway cevap vermiyordu. DNS hatası bunun sonucuydu.

![GSB WiFi sorununda gateway için ARP durumu Incomplete, rastgele MAC adresi açılınca bağlantı düzeliyor](../attachments/gsb-wifi/gsb-wifi-gateway-incomplete.png)

Sadece bu ağ için rastgele MAC adresi açınca gateway cevap verdi ve giriş sayfası açıldı. Ayar kapalıyken tekrar denedim, sayfa yine açılmadı. Ayarı açınca yine düzeldi. Gateway'in eski adrese neden cevap vermediğini bilmiyorum, çünkü bunu sadece ağı yönetenler görebilir.

## Sık sorulan sorular

### GSB WiFi giriş adresi nedir?

Adres `wifi.gsb.gov.tr`. Sadece yurdun ağına bağlıyken açılır, mobil veriyle açılmaz.

### DNS'i 8.8.8.8 yapmak neden işe yaramıyor?

Google'ın DNS sunucusu `wifi.gsb.gov.tr` adresini bilmiyor, çünkü bu adres sadece yurt ağının içinde var. Bu yüzden DNS ayarının otomatik kalması gerekiyor.

### Rastgele MAC adresini açmak güvenli mi?

Evet, Windows'un kendi gizlilik ayarıdır ve sadece seçtiğiniz ağ için geçerli olur. Giriş sayfası sizde zaten açılıyorsa bu ayara dokunmanıza gerek yok.

### Script her laptopta çalışır mı?

Garantisi yok. Yurdun ağı çalışmıyorsa, kotanız dolduysa ya da Wi-Fi kartınız bozuksa işe yaramaz. Çalışmazsa masaüstündeki `gsbwifi-rapor.txt` dosyasındaki hatayı [GitHub'da](https://github.com/eabboa/gsb-wifi-onar/issues) yazabilirsiniz.

---

Bu araç resmi değildir, GSB ile ilgisi yoktur. Script'i yapay zeka yardımıyla yazdım.
