#include "botcheck.hpp"
#include "http.hpp"
#include <random>
#include <algorithm>
#include <cctype>

// ---------------------------------------------------------------------------
// Bu dosyaya ozel yardimcilar (static = disaridan gorunmez)
// Kullanildiklari yerden ONCE tanimli olmalari gerekiyor.
// ---------------------------------------------------------------------------
static bool hasHeader(const std::string& lowerRequest, const std::string& name) {
    return lowerRequest.find("\r\n" + name + ":") != std::string::npos;
}

static std::string getCookieValue(const std::string& request, const std::string& name) {
    size_t start = request.find(name + "=");
    if (start == std::string::npos) return "";
    start += name.length() + 1;
    size_t end = request.find_first_of(";\r", start);
    return request.substr(start, end - start);
}

static void removeExpiredTokens(TokenMap& tokens) {
    auto it = tokens.begin();
    while (it != tokens.end()) {
        if (Clock::now() - it->second.createdAt >= TOKEN_LIFETIME) {
            it = tokens.erase(it);
        } else {
            ++it;
        }
    }
}

// ---------------------------------------------------------------------------
// Hash ve token
// ---------------------------------------------------------------------------
uint32_t fnv1a(const std::string& text) {
    uint32_t hash = 2166136261u;
    for (unsigned char c : text) {
        hash ^= c;
        hash *= 16777619u;
    }
    return hash;
}

std::string generateToken() {
    thread_local std::random_device rd;   // thread_local: her thread kendi kopyasini kullanir
    thread_local std::mt19937 gen(rd());
    std::uniform_int_distribution<> dist(100000, 999999);
    return std::to_string(dist(gen));
}

// ---------------------------------------------------------------------------
// User-Agent ve header kontrolleri
// ---------------------------------------------------------------------------
bool isBlockedUserAgent(const std::string& request) {
    static const std::string tools[] = {
        "curl", "python-requests", "wget", "go-http-client", "scrapy",
    };
    std::string r = toLower(request);
    for (const std::string& tool : tools) {
        if (r.find(tool) != std::string::npos) return true;
    }
    return false;
}

int headerSuspicionScore(const std::string& request) {
    std::string r = toLower(request);
    int score = 0;

    bool claimsBrowser = r.find("user-agent: mozilla") != std::string::npos;
    bool claimsChrome  = r.find("chrome/") != std::string::npos;

    if (!hasHeader(r, "accept-language"))                 score += 2;
    if (!hasHeader(r, "accept-encoding"))                 score += 1;
    if (claimsBrowser && !hasHeader(r, "sec-fetch-mode")) score += 2;
    if (claimsChrome  && !hasHeader(r, "sec-ch-ua"))      score += 2;
    if (!claimsBrowser)                                   score += 2;   // tarayici oldugunu bile iddia etmiyor

    return score;
}

// ---------------------------------------------------------------------------
// Token / proof-of-work / rate limit
// ---------------------------------------------------------------------------
Verdict checkToken(const std::string& request, TokenMap& tokens) {
    std::string cookie = getCookieValue(request, "pass");   // "482917:1384721"

    size_t colon = cookie.find(':');
    if (colon == std::string::npos) return Verdict::Challenge;

    std::string challenge = cookie.substr(0, colon);
    std::string answer = cookie.substr(colon + 1);

    auto it = tokens.find(challenge);
    if (it == tokens.end()) return Verdict::Challenge;           // bu bulmacayi biz vermedik

    if (Clock::now() - it->second.createdAt >= TOKEN_LIFETIME) {  // suresi dolmus
        tokens.erase(it);
        return Verdict::Challenge;
    }

    if (fnv1a(challenge + answer) % DIFFICULTY != 0) {           // cevap yanlis
        return Verdict::Challenge;
    }

    TokenInfo& info = it->second;
    if (info.flaggedAsBot) return Verdict::Fake;

    // Davranis: sayfa acmadan dogrudan API'ye giden bot
    std::string path = getPath(request);
    bool isApi = path.rfind("/api/", 0) == 0;          // "/api/" ile mi basliyor?
    if (isApi && !info.visitedPage) {
        info.flaggedAsBot = true;
        return Verdict::Fake;
    }
    if (!isApi) info.visitedPage = true;

    auto now = Clock::now();
    if (now - info.windowStart >= RATE_WINDOW) {                  // yeni pencere
        info.windowStart = now;
        info.requestCount = 0;
    }
    info.requestCount++;

    if (info.requestCount > MAX_REQUESTS) {
        info.flaggedAsBot = true;
        return Verdict::Fake;
    }

    return Verdict::Pass;
}

std::string issueToken(TokenMap& tokens) {
    removeExpiredTokens(tokens);
    std::string token = generateToken();
    tokens[token] = TokenInfo{Clock::now(), Clock::now(), 0};
    return token;
}

// ---------------------------------------------------------------------------
// Honeypot
// ---------------------------------------------------------------------------
bool isHoneypotPath(const std::string& path) {
    static const std::set<std::string> traps = {
        "/.env",
        "/.env.local",
        "/.env.production",
        "/.git/config",
        "/.git/HEAD",
        "/wp-login.php",
        "/wp-admin",
        "/admin-backup",
    };
    return traps.count(path) > 0;
}

std::string getPath(const std::string& request) {
    size_t start = request.find(' ');
    if (start == std::string::npos) return "";
    size_t end = request.find(' ', start + 1);
    if (end == std::string::npos) return "";
    return request.substr(start + 1, end - start - 1);
}

// ---------------------------------------------------------------------------
// IP yasaklari ve IP bazli rate limit
// ---------------------------------------------------------------------------
bool isBanned(const std::string& ip, IpMap& ips) {
    auto it = ips.find(ip);
    if (it == ips.end()) return false;
    return Clock::now() < it->second.bannedUntil;
}

void banIp(const std::string& ip, IpMap& ips) {
    ips[ip].bannedUntil = Clock::now() + BAN_DURATION;
}

bool recordChallenge(const std::string& ip, IpMap& ips) {
    IpInfo& info = ips[ip];                 // IP'nin kaydi (yoksa bos bir kayit olusur)
    auto now = Clock::now();

    if (now - info.windowStart >= CHALLENGE_WINDOW) {   // pencere dolduysa sifirla
        info.windowStart = now;
        info.challengeCount = 0;
    }
    info.challengeCount++;

    if (info.challengeCount > MAX_CHALLENGES_PER_IP) {  // limit asildi
        banIp(ip, ips);
        return true;
    }
    return false;
}