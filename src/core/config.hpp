#pragma once
// Ayarlar. Varsayilan degerler burada; proxy.conf dosyasi bunlari ezer.
// proxy.conf calisirken degistirilirse 2 saniye icinde yeniden yuklenir
// (port, TLS ve gizli anahtar haric; onlar yeniden baslatma ister).

#include <chrono>
#include <cstdint>
#include <cstddef>
#include <set>
#include <string>
#include <vector>

using Clock = std::chrono::steady_clock;
using Seconds = std::chrono::seconds;

// Dogrulanabilen arama motoru botu: User-Agent'ta 'name' geciyorsa,
// IP'nin ters DNS ismi 'domains'ten birine ait olmali.
struct GoodBot {
    std::string name;
    std::vector<std::string> domains;
};

struct Config {
    // --- Ag (yeniden baslatma ister) ---
    int proxyPort = 8443;
    std::string backendIp = "127.0.0.1";
    int backendPort = 3000;
    bool tlsEnabled = true;
    std::string certFile = "localhost.pem";
    std::string keyFile = "localhost-key.pem";
    std::string secretFile = "secret.key";
    std::string dashboardFile = "web/dashboard.html";
    bool redisEnabled = true;            // kapaliysa her sey bellekte
    std::string redisHost = "127.0.0.1";
    int redisPort = 6379;
    std::string redisPrefix = "botproxy:";   // ayni Redis'i baska uygulamalar da kullanabilir

    // --- Bulmaca / token ---
    Seconds tokenLifetime{30};
    uint32_t difficulty = 1000000;       // normal bulmaca (~0.5 sn)
    uint32_t hardDifficulty = 10000000;  // supheliler icin (~5 sn)

    // --- Hiz limitleri ---
    int maxRequests = 5;                 // token basina, pencere basina
    Seconds rateWindow{10};
    int maxChallengesPerIp = 10;         // IP basina, pencere basina
    Seconds challengeWindow{60};
    Seconds banDuration{30};

    // --- Risk puani ---
    int riskHardChallenge = 30;          // bu ve ustu: zor bulmaca
    int riskFake = 70;                   // bu ve ustu: sahte veri
    int riskBlockedFingerprint = 100;
    int riskPerHeaderPoint = 10;
    int riskPerRecentChallenge = 4;
    int riskApiBeforePage = 70;
    int riskRateExceeded = 70;
    int riskIpChanged = 50;
    int riskFingerprintChanged = 50;

    // --- HTTP sinirlari ---
    size_t maxHeaderSize = 16 * 1024;
    size_t maxBodySize = 10 * 1024 * 1024;
    int clientTimeoutSec = 5;
    int backendTimeoutSec = 10;
    int maxConnections = 200;

    // --- Listeler ---
    std::set<std::string> honeypotPaths = {
        "/.env", "/.env.local", "/.env.production", "/.git/config", "/.git/HEAD",
        "/wp-login.php", "/wp-admin", "/admin-backup",
    };
    std::set<std::string> blockedUserAgents = {
        "curl", "python-requests", "wget", "go-http-client", "scrapy",
    };
    std::set<std::string> blockedFingerprints;
    std::vector<GoodBot> goodBots = {
        {"Googlebot", {"googlebot.com", "google.com", "googleusercontent.com"}},
        {"bingbot",   {"search.msn.com"}},
        {"Applebot",  {"applebot.apple.com"}},
        {"YandexBot", {"yandex.ru", "yandex.net", "yandex.com"}},
    };
};

// Bu thread'in kullandigi ayarlar. Bir baglanti boyunca hep ayni kalir.
const Config& config();

// Bu thread'in ayarlarini en guncel haline getirir. Her baglantinin basinda cagrilir.
void useLatestConfig();

// Ayar dosyasini okur. Basariliysa yeni ayarlari yayinlar ve true dondurur.
// Hata varsa eski ayarlar aynen kalir, hata mesaji 'error'a yazilir.
bool loadConfigFile(const std::string& path, std::string& error);

// Arka planda dosyayi izler, degisince yeniden yukler.
void watchConfigFile(const std::string& path);