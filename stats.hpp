#pragma once
// Istatistikler ve olay kaydi (log).

#include "config.hpp"
#include <string>
#include <deque>
#include <map>

struct FingerprintInfo {
    int count = 0;
    std::string userAgent;   // bu parmak iziyle gelen son User-Agent
};

struct Stats {
    Clock::time_point startedAt = Clock::now();

    int totalRequests     = 0;   // gelen tum istekler
    int passed            = 0;   // backend'e iletilen (temiz) istekler
    int honeypot          = 0;   // tuzaga dusenler
    int blockedUserAgent  = 0;   // kara listedeki araclar (curl, python...)
    int challengesIssued  = 0;   // verilen bulmaca sayisi
    int ipBans            = 0;   // yasaklanan IP sayisi
    int fakeResponses     = 0;   // sahte veri verilen istekler
    int highRisk          = 0;   // risk >= RISK_FAKE (sahte veri)
    int hardChallenges    = 0;   // risk orta seviyede, zor bulmaca verildi
    int goodBots          = 0;   // DNS ile dogrulanmis arama motoru botlari
    int fakeGoodBots      = 0;   // arama botu taklidi yapanlar

    std::map<std::string, FingerprintInfo> fingerprints;   // parmak izi -> bilgi

    std::deque<std::string> recentEvents;   // son olaylar (en yenisi basta)
};

// Bir olayi kaydeder: terminale basar, proxy.log dosyasina yazar,
// istatistik sayfasindaki "son olaylar" listesine ekler.
void logEvent(Stats& stats, const std::string& emoji,
              const std::string& ip, const std::string& detail);

// Bir parmak izinin goruldugunu kaydeder.
void recordFingerprint(Stats& stats, const std::string& fingerprint, const std::string& userAgent);

// /__stats sayfasinin HTTP yanitini uretir.
std::string buildStatsPage(const Stats& stats);