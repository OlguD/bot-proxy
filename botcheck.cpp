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
// ---------------------------------------------------------------------------
// Risk puani
// ---------------------------------------------------------------------------
void addRisk(RiskReport& report, int points, const std::string& reason) {
    if (points <= 0) return;
    report.score += points;
    report.reasons.push_back(reason + " +" + std::to_string(points));
}

std::string describeRisk(const RiskReport& report) {
    std::string out = "risk " + std::to_string(report.score);
    for (size_t i = 0; i < report.reasons.size(); i++) {
        out += (i == 0 ? ": " : ", ") + report.reasons[i];
    }
    return out;
}

// Token'a kalici risk ekler: bu token'la gelen sonraki her istek de bu puani tasir.
static void addTokenRisk(TokenInfo& info, int points, const std::string& reason) {
    info.risk += points;
    info.riskReasons.push_back(reason + " +" + std::to_string(points));
}

// ---------------------------------------------------------------------------
// Token / proof-of-work / rate limit
// ---------------------------------------------------------------------------
bool inspectToken(const std::string& request, const std::string& clientIp,
                  const std::string& fingerprint, TokenMap& tokens, RiskReport& risk) {
    std::string cookie = getCookieValue(request, "pass");   // "482917:1384721"

    size_t colon = cookie.find(':');
    if (colon == std::string::npos) return false;

    std::string challenge = cookie.substr(0, colon);
    std::string answer = cookie.substr(colon + 1);

    auto it = tokens.find(challenge);
    if (it == tokens.end()) return false;                        // bu bulmacayi biz vermedik

    TokenInfo& info = it->second;
    if (Clock::now() - info.createdAt >= TOKEN_LIFETIME) {       // suresi dolmus
        tokens.erase(it);
        return false;
    }

    if (fnv1a(challenge + answer) % info.difficulty != 0) {     // cevap yanlis
        return false;
    }

    // --- Token gecerli. Simdi token'in nasil kullanildigina bakiyoruz. ---

    // Ilk kullanimda parmak izini kaydet; sonra degisirse cookie baska bir araca aktarilmis demektir
    if (info.fingerprint.empty()) {
        info.fingerprint = fingerprint;
    } else if (fingerprint != info.fingerprint) {
        addTokenRisk(info, RISK_FINGERPRINT_CHANGED, "baska TLS parmak izi");
        info.fingerprint = fingerprint;   // ayni sebeple tekrar tekrar puan eklenmesin
    }

    // Bulmacayi cozen IP ile cookie'yi kullanan IP ayni olmali
    if (clientIp != info.issuedIp) {
        addTokenRisk(info, RISK_IP_CHANGED, "baska IP");
        info.issuedIp = clientIp;
    }

    // Davranis: sayfa acmadan dogrudan API
    std::string path = getPath(request);
    bool isApi = path.rfind("/api/", 0) == 0;
    if (isApi && !info.visitedPage) {
        addTokenRisk(info, RISK_API_BEFORE_PAGE, "sayfadan once API");
        info.visitedPage = true;           // ayni sebeple tekrar puan eklenmesin
    }
    if (!isApi) info.visitedPage = true;

    // Hiz limiti
    auto now = Clock::now();
    if (now - info.windowStart >= RATE_WINDOW) {
        info.windowStart = now;
        info.requestCount = 0;
    }
    info.requestCount++;
    if (info.requestCount == MAX_REQUESTS + 1) {   // sadece limit ilk asildiginda
        addTokenRisk(info, RISK_RATE_EXCEEDED, "cok hizli");
    }

    // Token'in birikmis riskini bu istegin raporuna ekle
    if (info.risk > 0) {
        risk.score += info.risk;
        risk.reasons.insert(risk.reasons.end(), info.riskReasons.begin(), info.riskReasons.end());
    }

    // Token'in kendi riski orta seviyedeyse (orn. cookie baska IP'ye / araca tasinmis)
    // token'a artik guvenmiyoruz: iptal et, bulmacayi yeniden (zor haliyle) cozsun.
    // Riski cok yuksekse token'i silmiyoruz; o token'la gelen her sey sahte veri almaya devam eder.
    if (info.risk >= RISK_HARD_CHALLENGE && info.risk < RISK_FAKE) {
        tokens.erase(it);
        return false;
    }
    return true;
}

std::string issueToken(TokenMap& tokens, const std::string& clientIp, uint32_t difficulty) {
    removeExpiredTokens(tokens);
    std::string token = generateToken();
    TokenInfo info;
    info.createdAt = Clock::now();
    info.difficulty = difficulty;
    info.issuedIp = clientIp;
    tokens[token] = info;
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

int recentChallenges(const std::string& ip, IpMap& ips) {
    auto it = ips.find(ip);
    if (it == ips.end()) return 0;
    if (Clock::now() - it->second.windowStart >= CHALLENGE_WINDOW) return 0;   // pencere bitmis
    return it->second.challengeCount;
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