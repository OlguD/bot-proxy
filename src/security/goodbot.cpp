#include "security/goodbot.hpp"
#include "core/config.hpp"
#include "http/http.hpp"

#include <map>
#include <mutex>
#include <netdb.h>
#include <arpa/inet.h>
#include <sys/socket.h>

// ---------------------------------------------------------------------------
// DNS
// ---------------------------------------------------------------------------

// IP -> isim. Bulamazsa "" dondurur.
static std::string reverseLookup(const std::string& ip) {
    sockaddr_in address{};
    address.sin_family = AF_INET;
    if (inet_pton(AF_INET, ip.c_str(), &address.sin_addr) != 1) return "";

    char host[NI_MAXHOST];
    // NI_NAMEREQD: isim bulunamazsa IP'yi metin olarak dondurme, hata ver
    if (getnameinfo((sockaddr*)&address, sizeof(address), host, sizeof(host),
                    nullptr, 0, NI_NAMEREQD) != 0) {
        return "";
    }
    return host;
}

// Isim -> IP'ler. Isim verilen IP'yi gosteriyorsa true.
static bool forwardLookupMatches(const std::string& hostname, const std::string& ip) {
    addrinfo hints{};
    hints.ai_family = AF_INET;
    addrinfo* results = nullptr;
    if (getaddrinfo(hostname.c_str(), nullptr, &hints, &results) != 0) return false;

    bool found = false;
    for (addrinfo* r = results; r != nullptr; r = r->ai_next) {
        char text[INET_ADDRSTRLEN];
        auto* address = (sockaddr_in*)r->ai_addr;
        inet_ntop(AF_INET, &address->sin_addr, text, sizeof(text));
        if (ip == text) {
            found = true;
            break;
        }
    }
    freeaddrinfo(results);
    return found;
}

// "crawl-1.googlebot.com" alan adi "googlebot.com" ile mi bitiyor?
// (sadece sondan bakmak yetmez: "evilgooglebot.com" de "googlebot.com" ile biter,
//  o yuzden tam esitlik ya da ".googlebot.com" ile bitis ariyoruz)
bool hostnameInDomain(const std::string& host, const std::string& domain) {
    std::string h = toLower(host);
    std::string d = toLower(domain);
    if (h == d) return true;
    std::string suffix = "." + d;
    return h.size() > suffix.size() && h.compare(h.size() - suffix.size(), suffix.size(), suffix) == 0;
}

// ---------------------------------------------------------------------------
// Onbellek
// ---------------------------------------------------------------------------
struct CacheEntry {
    bool verified = false;
    std::string hostname;
    Clock::time_point expires;
};

static std::mutex cacheMutex;
static std::map<std::string, CacheEntry> cache;   // anahtar: "Googlebot|66.249.66.1"
static const auto CACHE_DURATION = std::chrono::hours(1);

// ---------------------------------------------------------------------------

GoodBotCheck checkGoodBot(const std::string& request, const std::string& clientIp) {
    GoodBotCheck result;
    std::string userAgent = toLower(getHeaderValue(request, "User-Agent"));
    if (userAgent.empty()) return result;

    // User-Agent bilinen bir arama botunu iddia ediyor mu?
    const GoodBot* bot = nullptr;
    for (const GoodBot& candidate : config().goodBots) {
        if (userAgent.find(toLower(candidate.name)) != std::string::npos) {
            bot = &candidate;
            break;
        }
    }
    if (!bot) return result;   // iddia yok: normal akis

    result.claimed = true;
    result.name = bot->name;
    std::string key = bot->name + "|" + clientIp;

    // Onbellekte var mi?
    {
        std::lock_guard<std::mutex> lock(cacheMutex);
        auto it = cache.find(key);
        if (it != cache.end() && Clock::now() < it->second.expires) {
            result.verified = it->second.verified;
            result.hostname = it->second.hostname;
            return result;
        }
    }

    // Yok: DNS ile dogrula (kilitsiz, yavas olabilir)
    std::string host = reverseLookup(clientIp);
    bool verified = false;
    if (!host.empty()) {
        for (const std::string& domain : bot->domains) {
            if (hostnameInDomain(host, domain) && forwardLookupMatches(host, clientIp)) {
                verified = true;
                break;
            }
        }
    }

    {
        std::lock_guard<std::mutex> lock(cacheMutex);
        if (cache.size() > 10000) cache.clear();   // sinirsiz buyumesin
        cache[key] = CacheEntry{verified, host, Clock::now() + CACHE_DURATION};
    }

    result.verified = verified;
    result.hostname = host;
    return result;
}
