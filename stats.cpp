#include "stats.hpp"
#include "http.hpp"
#include "redis_store.hpp"
#include "config.hpp"

#include <iostream>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <ctime>
#include <vector>
#include <algorithm>

static const size_t MAX_RECENT_EVENTS = 20;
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

static std::string row(const std::string& label, int value) {
    return "<tr><td>" + label + "</td><td>" + std::to_string(value) + "</td></tr>";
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
    std::vector<std::pair<std::string, FingerprintInfo>> top(stats.fingerprints.begin(),
                                                              stats.fingerprints.end());
    std::sort(top.begin(), top.end(), [](const auto& a, const auto& b) {
        return a.second.count > b.second.count;
    });
    if (top.size() > 10) top.resize(10);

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