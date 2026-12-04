#include "core/config.hpp"

#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <sstream>
#include <thread>
#include <sys/stat.h>

// ---------------------------------------------------------------------------
// Ayarlarin paylasimi
//
// Ayarlar ASLA yerinde degistirilmez. Yeniden yuklemede yepyeni bir Config
// olusturulur ve 'current' onu gosterecek sekilde degistirilir.
// Her thread kendi kopyasini (shared_ptr) tutar; eski ayarlari kullanan bir
// baglanti varken o nesne silinmez, son kullanan birakinca kendiliginden silinir.
// ---------------------------------------------------------------------------
static std::mutex currentMutex;
static std::shared_ptr<const Config> current = std::make_shared<Config>();   // varsayilanlar

thread_local std::shared_ptr<const Config> threadConfig;

void useLatestConfig() {
    std::lock_guard<std::mutex> lock(currentMutex);
    threadConfig = current;
}

const Config& config() {
    if (!threadConfig) useLatestConfig();
    return *threadConfig;
}

// ---------------------------------------------------------------------------
// Dosya okuma
// ---------------------------------------------------------------------------
static std::string trim(const std::string& text) {
    size_t first = text.find_first_not_of(" \t\r");
    if (first == std::string::npos) return "";
    size_t last = text.find_last_not_of(" \t\r");
    return text.substr(first, last - first + 1);
}

// Tek bir "anahtar = deger" satirini uygular. Bilinmeyen anahtar ya da
// gecersiz sayi icin hata dondurur.
static bool applySetting(Config& c, const std::string& key, const std::string& value,
                         std::string& error) {
    try {
        // Sayilar
        if (key == "proxy_port")                 c.proxyPort = std::stoi(value);
        else if (key == "backend_ip")            c.backendIp = value;
        else if (key == "backend_port")          c.backendPort = std::stoi(value);
        else if (key == "tls_enabled")           c.tlsEnabled = (value == "true" || value == "1");
        else if (key == "cert_file")             c.certFile = value;
        else if (key == "key_file")              c.keyFile = value;
        else if (key == "secret_file")           c.secretFile = value;
        else if (key == "dashboard_file")        c.dashboardFile = value;
        else if (key == "redis_enabled")         c.redisEnabled = (value == "true" || value == "1");
        else if (key == "redis_host")            c.redisHost = value;
        else if (key == "redis_port")            c.redisPort = std::stoi(value);
        else if (key == "redis_prefix")          c.redisPrefix = value;
        else if (key == "token_lifetime")        c.tokenLifetime = Seconds(std::stoi(value));
        else if (key == "difficulty")            c.difficulty = std::stoul(value);
        else if (key == "hard_difficulty")       c.hardDifficulty = std::stoul(value);
        else if (key == "max_requests")          c.maxRequests = std::stoi(value);
        else if (key == "rate_window")           c.rateWindow = Seconds(std::stoi(value));
        else if (key == "max_challenges_per_ip") c.maxChallengesPerIp = std::stoi(value);
        else if (key == "challenge_window")      c.challengeWindow = Seconds(std::stoi(value));
        else if (key == "ban_duration")          c.banDuration = Seconds(std::stoi(value));
        else if (key == "risk_hard_challenge")   c.riskHardChallenge = std::stoi(value);
        else if (key == "risk_fake")             c.riskFake = std::stoi(value);
        else if (key == "risk_blocked_fingerprint") c.riskBlockedFingerprint = std::stoi(value);
        else if (key == "risk_per_header_point") c.riskPerHeaderPoint = std::stoi(value);
        else if (key == "risk_per_recent_challenge") c.riskPerRecentChallenge = std::stoi(value);
        else if (key == "risk_api_before_page")  c.riskApiBeforePage = std::stoi(value);
        else if (key == "risk_rate_exceeded")    c.riskRateExceeded = std::stoi(value);
        else if (key == "risk_ip_changed")       c.riskIpChanged = std::stoi(value);
        else if (key == "risk_fingerprint_changed") c.riskFingerprintChanged = std::stoi(value);
        else if (key == "max_header_size")       c.maxHeaderSize = std::stoul(value);
        else if (key == "max_body_size")         c.maxBodySize = std::stoul(value);
        else if (key == "client_timeout")        c.clientTimeoutSec = std::stoi(value);
        else if (key == "backend_timeout")       c.backendTimeoutSec = std::stoi(value);
        else if (key == "max_connections")       c.maxConnections = std::stoi(value);
        // Listeler: her satir bir eleman ekler
        else if (key == "honeypot")              c.honeypotPaths.insert(value);
        else if (key == "blocked_user_agent")    c.blockedUserAgents.insert(value);
        else if (key == "blocked_fingerprint")   c.blockedFingerprints.insert(value);
        else if (key == "good_bot") {
            std::istringstream parts(value);
            GoodBot bot;
            parts >> bot.name;
            std::string domain;
            while (parts >> domain) bot.domains.push_back(domain);
            if (bot.domains.empty()) {
                error = "good_bot icin en az bir alan adi gerekli: " + value;
                return false;
            }
            c.goodBots.push_back(bot);
        }
        else {
            error = "bilinmeyen ayar: " + key;
            return false;
        }
    } catch (...) {
        error = key + " icin gecersiz deger: " + value;
        return false;
    }
    return true;
}

bool loadConfigFile(const std::string& path, std::string& error) {
    std::ifstream file(path);
    if (!file) {
        error = "dosya acilamadi: " + path;
        return false;
    }

    Config c;   // varsayilanlardan basla
    std::set<std::string> listsSeen;
    std::string line;
    int lineNumber = 0;

    while (std::getline(file, line)) {
        lineNumber++;
        size_t hash = line.find('#');            // yorum: # ve sonrasini at
        if (hash != std::string::npos) line = line.substr(0, hash);
        line = trim(line);
        if (line.empty()) continue;

        size_t equals = line.find('=');
        if (equals == std::string::npos) {
            error = "satir " + std::to_string(lineNumber) + ": '=' yok";
            return false;
        }
        std::string key = trim(line.substr(0, equals));
        std::string value = trim(line.substr(equals + 1));

        // Bir liste dosyada ilk kez geciyorsa varsayilan icerigini bosalt
        if (!listsSeen.count(key)) {
            listsSeen.insert(key);
            if (key == "honeypot") c.honeypotPaths.clear();
            if (key == "blocked_user_agent") c.blockedUserAgents.clear();
            if (key == "blocked_fingerprint") c.blockedFingerprints.clear();
            if (key == "good_bot") c.goodBots.clear();
        }

        if (!applySetting(c, key, value, error)) {
            error = "satir " + std::to_string(lineNumber) + ": " + error;
            return false;
        }
    }

    if (c.riskHardChallenge > c.riskFake) {
        error = "risk_hard_challenge, risk_fake'ten buyuk olamaz";
        return false;
    }
    if (c.difficulty == 0 || c.hardDifficulty == 0) {
        error = "difficulty 0 olamaz";
        return false;
    }

    // Her sey yolunda: yeni ayarlari yayinla
    std::lock_guard<std::mutex> lock(currentMutex);
    current = std::make_shared<const Config>(std::move(c));
    return true;
}

static long long modificationTime(const std::string& path) {
    struct stat info{};
    if (stat(path.c_str(), &info) != 0) return 0;
    return (long long)info.st_mtime;
}

void watchConfigFile(const std::string& path) {
    std::thread([path]() {
        long long lastSeen = modificationTime(path);
        while (true) {
            std::this_thread::sleep_for(std::chrono::seconds(2));
            long long now = modificationTime(path);
            if (now == 0 || now == lastSeen) continue;
            lastSeen = now;

            std::string error;
            if (loadConfigFile(path, error)) {
                std::cout << "⚙️  Ayarlar yeniden yuklendi: " << path << std::endl;
            } else {
                std::cout << "⚠️  Ayar dosyasinda hata, eski ayarlar kullaniliyor: " << error << std::endl;
            }
        }
    }).detach();
}