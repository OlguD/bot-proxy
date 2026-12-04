#pragma once
// Istatistikler ve olay kaydi (log).

#include "core/config.hpp"
#include <array>
#include <string>
#include <deque>
#include <map>
#include <utility>
#include <vector>

struct FingerprintInfo {
    int count = 0;
    std::string userAgent;   // bu parmak iziyle gelen son User-Agent
};

// Bir istegin sonunda ne oldugu. Zaman serisi ve panel bunun uzerine kurulu.
enum class Outcome { Passed, Challenge, HardChallenge, Fake, Blocked };

// Zaman serisi: 10 saniyelik dilimler, 30 dakikalik pencere (180 dilim).
inline constexpr int TIMELINE_BUCKETS = 180;
inline constexpr int TIMELINE_BUCKET_SECONDS = 10;

struct TimelineBucket {
    int passed = 0;
    int challenge = 0;
    int hardChallenge = 0;
    int fake = 0;
    int blocked = 0;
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

    // Dashboard icin: zaman serisi, yakalanma sebepleri, en suphheli IP'ler
    std::array<TimelineBucket, TIMELINE_BUCKETS> timeline{};
    long long timelineLastBucket = -1;        // son yazilan dilimin numarasi (unix_saniye / 10)
    std::map<std::string, int> reasonCounts;  // "header'lar" -> kac kez yakaladi
    std::map<std::string, int> ipBadCounts;   // IP -> Fake/Blocked sonuclanan istek sayisi
};

// Bir olayi kaydeder: terminale basar, proxy.log dosyasina yazar,
// istatistik sayfasindaki "son olaylar" listesine ekler.
void logEvent(Stats& stats, const std::string& emoji,
              const std::string& ip, const std::string& detail);

// Bir parmak izinin goruldugunu kaydeder.
void recordFingerprint(Stats& stats, const std::string& fingerprint, const std::string& userAgent);

// Istegin sonucunu zaman serisine isler. Su anki zamani kullanir.
void recordOutcome(Stats& stats, Outcome outcome);

// Ayni sey, zamani disaridan verir (testler icin; proxy'nin kendisi kullanmaz).
void recordOutcomeAt(Stats& stats, Outcome outcome, long long unixSeconds);

// Bir yakalanma sebebini sayar: "header'lar +50" -> "header'lar" olarak sayilir.
void recordReason(Stats& stats, const std::string& reasonWithPoints);

// " +50" gibi puan sonekini atar. Sonek yoksa metni degistirmeden dondurur.
std::string stripRiskSuffix(const std::string& reasonWithPoints);

// Fake ya da Blocked sonuclanan bir istegin IP'sini sayar.
void recordBadIp(Stats& stats, const std::string& ip);

// /__stats sayfasinin HTTP yanitini uretir.
std::string buildStatsPage(const Stats& stats);

// /__stats.json'un govdesini (sadece JSON metni) uretir.
// activeConnections ve bans, Stats disinda tutulan veriler oldugu icin disaridan verilir.
std::string buildStatsJson(const Stats& stats, int activeConnections,
                           const std::vector<std::pair<std::string, int>>& bans);