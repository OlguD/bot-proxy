#pragma once
// HTTP mesajlariyla ilgili yardimcilar: header okuma/yazma, yanit uretme.

#include <string>

// String'i kucuk harfe cevirir.
std::string toLower(std::string text);

// Mesajdaki bir header'in degerini dondurur (buyuk/kucuk harf fark etmez).
// Yoksa "" dondurur.  getHeaderValue(istek, "content-length") -> "1234"
std::string getHeaderValue(const std::string& message, const std::string& name);

// Header'i ayarlar: varsa degerini degistirir, yoksa ekler.
std::string setHeader(const std::string& message, const std::string& name, const std::string& value);

// Tam bir HTTP yaniti uretir: durum satiri, Content-Type, Content-Length,
// Connection: close ve govde.
std::string makeResponse(int status, const std::string& statusText, const std::string& body,
                         const std::string& contentType = "text/plain; charset=utf-8");

// Istegin metodunu dondurur: "GET /x HTTP/1.1..." -> "GET"
std::string getMethod(const std::string& request);

// Istegin govdesini dondurur (header'lardan sonraki kisim, "\r\n\r\n"'den sonrasi).
std::string getBody(const std::string& request);

// Bir metni JSON string'i icine gomulebilecek hale getirir: ", \, kontrol
// karakterleri (\n, \t, < 0x20) kacirilir. Digger her byte oldugu gibi kalir
// (gecerli UTF-8 boylece bozulmadan gecer).
std::string jsonEscape(const std::string& text);
