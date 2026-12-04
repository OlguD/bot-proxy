#pragma once
// Tum ayarlar tek yerde. Degistirdikten sonra yeniden derle.

#include <chrono>
#include <cstdint>
#include <cstddef>
#include <set>
#include <string>

using Clock = std::chrono::steady_clock;

// Portlar
inline constexpr int PROXY_PORT          = 8443;   // HTTPS
inline constexpr int BACKEND_PORT        = 3000;
inline constexpr const char* BACKEND_IP  = "127.0.0.1";

// Token / bulmaca
inline constexpr auto TOKEN_LIFETIME     = std::chrono::seconds(30);
inline constexpr uint32_t DIFFICULTY     = 1000000;

// Rate limit
inline constexpr int MAX_REQUESTS        = 5;
inline constexpr auto RATE_WINDOW        = std::chrono::seconds(10);

// IP yasaklari
inline constexpr auto BAN_DURATION          = std::chrono::seconds(30);
inline constexpr int  MAX_CHALLENGES_PER_IP = 10;
inline constexpr auto CHALLENGE_WINDOW      = std::chrono::seconds(60);

// Header kontrolu
inline constexpr int HEADER_SCORE_LIMIT = 4;

// HTTP mesaj sinirlari ve zaman asimlari
inline constexpr size_t MAX_HEADER_SIZE  = 16 * 1024;          // 16 KB
inline constexpr size_t MAX_BODY_SIZE    = 10 * 1024 * 1024;   // 10 MB
inline constexpr int CLIENT_TIMEOUT_SEC  = 5;    // istemci bu surede istegini gondermezse birak
inline constexpr int BACKEND_TIMEOUT_SEC = 10;   // backend bu surede yanit vermezse birak

// Eszamanlilik
inline constexpr int MAX_CONNECTIONS = 200;   // ayni anda en fazla bu kadar baglanti

// HTTPS (TLS)
inline constexpr bool TLS_ENABLED    = true;                  // false: duz HTTP
inline constexpr const char* CERT_FILE = "localhost.pem";      // mkcert localhost
inline constexpr const char* KEY_FILE  = "localhost-key.pem";

// TLS parmak izi kara listesi. /__stats sayfasindaki "TLS parmak izleri" tablosundan
// bot oldugu belli olanlari buraya kopyala.  Ornek: "e1d8b04eeb8ef3954ec4f49267a783ef"
inline const std::set<std::string> BLOCKED_FINGERPRINTS = {
    "90a369ebd76665d3296677774ee22ea2"
};