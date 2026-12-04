#include "stats/stats.hpp"
#include "http/http.hpp"
#include "storage/redis_store.hpp"
#include "core/config.hpp"

#include <iostream>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <ctime>
#include <cctype>
#include <vector>
#include <algorithm>

static const size_t MAX_RECENT_EVENTS = 50;
static const char* LOG_FILE = "proxy.log";

// Su anki tarih ve saat: "2026-12-04 19:30:12"
static std::string currentTime() {
    std::time_t now = std::time(nullptr);
    std::tm local = *std::localtime(&now);
    std::ostringstream out;
    out << std::put_time(&local, "%Y-%m-%d %H:%M:%S");
    return out.str();
}

// HTML'de ozel anlami olan karakterleri zararsiz hale getirir.
// Olay detaylarinda saldirganin gonderdigi yollar var; kacirmazsak
// "/<script>..." gibi bir istek kendi istatistik sayfamizda calisir!
static std::string htmlEscape(const std::string& text) {
    std::string out;
    for (char c : text) {
        switch (c) {
            case '<': out += "&lt;";   break;
            case '>': out += "&gt;";   break;
            case '&': out += "&amp;";  break;
            case '"': out += "&quot;"; break;
            default:  out += c;
        }
    }
    return out;
}

void logEvent(Stats& stats, const std::string& emoji,
              const std::string& ip, const std::string& detail) {
    std::string line = "[" + currentTime() + "] " + emoji + " " + ip + " " + detail;

    std::cout << line << std::endl;

    std::ofstream file(LOG_FILE, std::ios::app);   // app = dosyanin sonuna ekle
    file << line << "\n";

    stats.recentEvents.push_front(line);
    if (stats.recentEvents.size() > MAX_RECENT_EVENTS) {
        stats.recentEvents.pop_back();
    }
}

void recordFingerprint(Stats& stats, const std::string& fingerprint, const std::string& userAgent) {
    if (fingerprint.empty()) return;
    FingerprintInfo& info = stats.fingerprints[fingerprint];
    info.count++;
    info.userAgent = userAgent;
}

// ---------------------------------------------------------------------------
// Zaman serisi
//
// stats.timeline, 10 saniyelik dilimlerden olusan bir halka tampon. timelineLastBucket
// o tamponda en son yazilan dilimin numarasi (unix_saniye / 10). Yeni bir dilime
// gecildiginde, araya giren (hic yazilmamis) dilimler sifirlanir; boylece proxy
// bir sure bos durursa eski veriler grafikte "hayalet" olarak gorunmez.
// ---------------------------------------------------------------------------
static void advanceTimeline(Stats& stats, long long bucketIndex) {
    if (stats.timelineLastBucket < 0) {        // ilk kayit: tampon zaten sifir
        stats.timelineLastBucket = bucketIndex;
        return;
    }
    long long gap = bucketIndex - stats.timelineLastBucket;
    if (gap == 0) return;
    if (gap < 0 || gap >= TIMELINE_BUCKETS) {  // zaman geri gitti ya da tam tur atlandi
        for (TimelineBucket& bucket : stats.timeline) bucket = TimelineBucket{};
    } else {
        for (long long i = 1; i <= gap; i++) {
            stats.timeline[(stats.timelineLastBucket + i) % TIMELINE_BUCKETS] = TimelineBucket{};
        }
    }
    stats.timelineLastBucket = bucketIndex;
}

void recordOutcomeAt(Stats& stats, Outcome outcome, long long unixSeconds) {
    long long bucketIndex = unixSeconds / TIMELINE_BUCKET_SECONDS;
    advanceTimeline(stats, bucketIndex);
    TimelineBucket& bucket = stats.timeline[((bucketIndex % TIMELINE_BUCKETS) + TIMELINE_BUCKETS) % TIMELINE_BUCKETS];
    switch (outcome) {
        case Outcome::Passed:        bucket.passed++;        break;
        case Outcome::Challenge:     bucket.challenge++;     break;
        case Outcome::HardChallenge: bucket.hardChallenge++; break;
        case Outcome::Fake:          bucket.fake++;          break;
        case Outcome::Blocked:       bucket.blocked++;       break;
    }
}

void recordOutcome(Stats& stats, Outcome outcome) {
    recordOutcomeAt(stats, outcome, (long long)std::time(nullptr));
}

// ---------------------------------------------------------------------------
// Yakalanma sebepleri ve suphheli IP'ler
// ---------------------------------------------------------------------------
std::string stripRiskSuffix(const std::string& reasonWithPoints) {
    size_t pos = reasonWithPoints.rfind(" +");
    if (pos == std::string::npos || pos + 2 == reasonWithPoints.size()) return reasonWithPoints;
    for (size_t i = pos + 2; i < reasonWithPoints.size(); i++) {
        if (!std::isdigit((unsigned char)reasonWithPoints[i])) return reasonWithPoints;
    }
    return reasonWithPoints.substr(0, pos);
}

void recordReason(Stats& stats, const std::string& reasonWithPoints) {
    stats.reasonCounts[stripRiskSuffix(reasonWithPoints)]++;
}

void recordBadIp(Stats& stats, const std::string& ip) {
    if (stats.ipBadCounts.size() > 10000) stats.ipBadCounts.clear();   // sinirsiz buyumesin
    stats.ipBadCounts[ip]++;
}

static std::string row(const std::string& label, int value) {
    return "<tr><td>" + label + "</td><td>" + std::to_string(value) + "</td></tr>";
}

// En cok gorulen 'n' parmak izi, azalan sirada.
static std::vector<std::pair<std::string, FingerprintInfo>> topFingerprints(const Stats& stats, size_t n) {
    std::vector<std::pair<std::string, FingerprintInfo>> top(stats.fingerprints.begin(), stats.fingerprints.end());
    std::sort(top.begin(), top.end(), [](const auto& a, const auto& b) {
        return a.second.count > b.second.count;
    });
    if (top.size() > n) top.resize(n);
    return top;
}

std::string buildStatsPage(const Stats& stats) {
    auto uptime = std::chrono::duration_cast<std::chrono::seconds>(
        Clock::now() - stats.startedAt).count();

    std::string body =
        "<html><head>"
        "<meta charset='utf-8'>"
        "<meta http-equiv='refresh' content='5'>"   // 5 saniyede bir yenile
        "<title>Proxy istatistikleri</title>"
        "<style>"
        "body{font-family:monospace;background:#111;color:#eee;padding:20px}"
        "table{border-collapse:collapse;margin-bottom:20px}"
        "td{border:1px solid #444;padding:6px 12px}"
        "td:last-child{text-align:right}"
        "</style></head><body>"
        "<h2>Proxy istatistikleri</h2>"
        "<p>Calisma suresi: " + std::to_string(uptime) + " sn &nbsp;|&nbsp; Redis: " +
        std::string(!config().redisEnabled ? "kapali" : redisIsConnected() ? "bagli ✅" : "ULASILAMIYOR ⚠️ (bellek kullaniliyor)") + "</p>"
        "<table>"
        + row("Toplam istek", stats.totalRequests)
        + row("✅ Backend'e iletilen", stats.passed)
        + row("🧩 Verilen bulmaca", stats.challengesIssued)
        + row("🧱 Zor bulmaca (orta risk)", stats.hardChallenges)
        + row("🤖 Dogrulanmis arama botu", stats.goodBots)
        + row("🎭 Sahte arama botu", stats.fakeGoodBots)
        + row("🍯 Tuzaga dusen", stats.honeypot)
        + row("🖕 Kara listedeki arac", stats.blockedUserAgent)
        + row("🎭 Yuksek risk", stats.highRisk)
        + row("🚫 IP yasagi", stats.ipBans)
        + row("🤡 Sahte veri verilen", stats.fakeResponses)
        + "</table>";

    // En cok gorulen 10 parmak izi
    auto top = topFingerprints(stats, 10);

    body += "<h3>TLS parmak izleri</h3><table>";
    for (const auto& [fingerprint, info] : top) {
        body += "<tr><td>" + fingerprint + "</td><td>" + std::to_string(info.count) +
                "</td><td>" + htmlEscape(info.userAgent.substr(0, 70)) + "</td></tr>";
    }
    body += "</table><h3>Son olaylar</h3><pre>";

    for (const std::string& event : stats.recentEvents) {
        body += htmlEscape(event) + "\n";
    }
    body += "</pre></body></html>";

    return makeResponse(200, "OK", body, "text/html; charset=utf-8");
}

// ---------------------------------------------------------------------------
// JSON (/__stats.json)
// ---------------------------------------------------------------------------
static std::string jsonIntArray(const std::vector<int>& values) {
    std::string out = "[";
    for (size_t i = 0; i < values.size(); i++) {
        if (i) out += ",";
        out += std::to_string(values[i]);
    }
    out += "]";
    return out;
}

std::string buildStatsJson(const Stats& stats, int activeConnections,
                           const std::vector<std::pair<std::string, int>>& bans) {
    auto uptime = std::chrono::duration_cast<std::chrono::seconds>(
        Clock::now() - stats.startedAt).count();

    std::string redisStatus = !config().redisEnabled ? "disabled"
                             : redisIsConnected()      ? "connected"
                                                        : "unreachable";

    // --- Zaman serisi: en eskiden en yeniye, tam TIMELINE_BUCKETS eleman ---
    long long endBucket = stats.timelineLastBucket;
    long long nowUnix = (long long)std::time(nullptr);
    if (endBucket < 0) endBucket = nowUnix / TIMELINE_BUCKET_SECONDS;   // hic istek gelmedi: su anki dilim
    long long endUnix = endBucket * TIMELINE_BUCKET_SECONDS + (TIMELINE_BUCKET_SECONDS - 1);

    std::vector<int> passedSeries, challengeSeries, hardSeries, fakeSeries, blockedSeries;
    for (int i = TIMELINE_BUCKETS - 1; i >= 0; i--) {
        long long bucketIndex = endBucket - i;
        size_t slot = (size_t)(((bucketIndex % TIMELINE_BUCKETS) + TIMELINE_BUCKETS) % TIMELINE_BUCKETS);
        const TimelineBucket& bucket = stats.timeline[slot];
        passedSeries.push_back(bucket.passed);
        challengeSeries.push_back(bucket.challenge);
        hardSeries.push_back(bucket.hardChallenge);
        fakeSeries.push_back(bucket.fake);
        blockedSeries.push_back(bucket.blocked);
    }

    // --- Yakalanma sebepleri: buyukten kucuge ---
    std::vector<std::pair<std::string, int>> reasons(stats.reasonCounts.begin(), stats.reasonCounts.end());
    std::sort(reasons.begin(), reasons.end(), [](const auto& a, const auto& b) { return a.second > b.second; });

    // --- En suphheli IP'ler: ilk 10 ---
    std::vector<std::pair<std::string, int>> topIps(stats.ipBadCounts.begin(), stats.ipBadCounts.end());
    std::sort(topIps.begin(), topIps.end(), [](const auto& a, const auto& b) { return a.second > b.second; });
    if (topIps.size() > 10) topIps.resize(10);

    // --- TLS parmak izleri: ilk 15 ---
    auto fingerprints = topFingerprints(stats, 15);

    std::ostringstream out;
    out << "{"
        << "\"uptimeSeconds\":" << uptime << ","
        << "\"redis\":\"" << redisStatus << "\","
        << "\"activeConnections\":" << activeConnections << ","
        << "\"totals\":{"
            << "\"requests\":" << stats.totalRequests << ","
            << "\"passed\":" << stats.passed << ","
            << "\"challenges\":" << stats.challengesIssued << ","
            << "\"hardChallenges\":" << stats.hardChallenges << ","
            << "\"fake\":" << stats.fakeResponses << ","
            << "\"blocked\":" << (stats.blockedUserAgent + stats.honeypot) << ","
            << "\"honeypot\":" << stats.honeypot << ","
            << "\"goodBots\":" << stats.goodBots << ","
            << "\"fakeGoodBots\":" << stats.fakeGoodBots
        << "},"
        << "\"timeline\":{"
            << "\"bucketSeconds\":" << TIMELINE_BUCKET_SECONDS << ","
            << "\"endUnix\":" << endUnix << ","
            << "\"passed\":" << jsonIntArray(passedSeries) << ","
            << "\"challenge\":" << jsonIntArray(challengeSeries) << ","
            << "\"hardChallenge\":" << jsonIntArray(hardSeries) << ","
            << "\"fake\":" << jsonIntArray(fakeSeries) << ","
            << "\"blocked\":" << jsonIntArray(blockedSeries)
        << "},"
        << "\"reasons\":[";
    for (size_t i = 0; i < reasons.size(); i++) {
        if (i) out << ",";
        out << "{\"reason\":\"" << jsonEscape(reasons[i].first) << "\",\"count\":" << reasons[i].second << "}";
    }
    out << "],\"topIps\":[";
    for (size_t i = 0; i < topIps.size(); i++) {
        if (i) out << ",";
        out << "{\"ip\":\"" << jsonEscape(topIps[i].first) << "\",\"count\":" << topIps[i].second << "}";
    }
    out << "],\"bans\":[";
    for (size_t i = 0; i < bans.size(); i++) {
        if (i) out << ",";
        out << "{\"ip\":\"" << jsonEscape(bans[i].first) << "\",\"secondsLeft\":" << bans[i].second << "}";
    }
    out << "],\"fingerprints\":[";
    for (size_t i = 0; i < fingerprints.size(); i++) {
        if (i) out << ",";
        out << "{\"hash\":\"" << jsonEscape(fingerprints[i].first) << "\",\"count\":" << fingerprints[i].second.count
            << ",\"userAgent\":\"" << jsonEscape(fingerprints[i].second.userAgent) << "\"}";
    }
    out << "],\"events\":[";
    for (size_t i = 0; i < stats.recentEvents.size(); i++) {
        if (i) out << ",";
        out << "\"" << jsonEscape(stats.recentEvents[i]) << "\"";
    }
    out << "]}";

    return out.str();
}