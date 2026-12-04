#pragma once
// Arama motoru botlarini (Googlebot, Bingbot ...) dogrulama.
//
// User-Agent'a "Googlebot" yazmak kolay; gercek olup olmadigini
// iki yonlu DNS ile kontrol ediyoruz:
//   1. Ters DNS:  IP -> isim          (66.249.66.1 -> crawl-66-249-66-1.googlebot.com)
//   2. Isim izin verilen bir alan adiyla mi bitiyor?   (googlebot.com)
//   3. Ileri DNS: isim -> IP'ler      (ayni IP'ye mi donuyor?)
//
// DNS sorgulari yavas oldugu icin bu fonksiyon mutex'in DISINDA cagrilir
// ve sonuclari IP basina bir sure onbellekte tutar (kendi kilidiyle).

#include <string>

struct GoodBotCheck {
    bool claimed = false;    // User-Agent bilinen bir arama botu oldugunu iddia ediyor mu?
    bool verified = false;   // DNS ile dogrulandi mi?
    std::string name;        // "Googlebot"
    std::string hostname;    // ters DNS sonucu
};

GoodBotCheck checkGoodBot(const std::string& request, const std::string& clientIp);

// Test icin disariya acildi: "crawl-1.googlebot.com" "googlebot.com" ile mi bitiyor?
bool hostnameInDomain(const std::string& host, const std::string& domain);
