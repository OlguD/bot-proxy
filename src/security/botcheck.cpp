#include "security/botcheck.hpp"
#include "http/http.hpp"
#include "security/signing.hpp"
#include "storage/redis_store.hpp"
#include <ctime>
#include <optional>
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
    // Sadece User-Agent satirina bakiyoruz (eskiden butun istegi ariyorduk;
    // o zaman "/curl-nedir" gibi bir yol da kara listeye takilirdi)
    std::string userAgent = toLower(getHeaderValue(request, "User-Agent"));
    for (const std::string& tool : config().blockedUserAgents) {
        if (userAgent.find(toLower(tool)) != std::string::npos) return true;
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
static void addTokenRisk(TokenActivity& activity, int points, const std::string& reason) {
    activity.risk += points;
    activity.riskReasons.push_back(reason + " +" + std::to_string(points));
}

// ---------------------------------------------------------------------------
// Imzali token
//
// Bicim:  zaman-zorluk-ipIzi-tlsIzi-rastgele-imza
// Ornek:  1733340000-1000000-a3f9c1e2-7b20d4aa-5e1f9c03-9c4e...b71a
//
// IP ve TLS parmak izini oldugu gibi degil, anahtarli bir hash'in ilk 8
// karakteri olarak koyuyoruz: hem kisa, hem de cookie'yi goren biri IP'yi okuyamaz.
// ---------------------------------------------------------------------------
static std::string shortHash(const std::string& kind, const std::string& value) {
    return hmacHex(kind + ":" + value).substr(0, 8);
}

struct SignedToken {
    long long issuedAt = 0;   // Unix zamani (saniye)
    uint32_t difficulty = 0;
    std::string ipHash;
    std::string fingerprintHash;
};

static std::string signPayload(const std::string& payload) {
    return hmacHex(payload).substr(0, 32);   // 16 byte imza yeterli
}

// Token'i parcalarina ayirir ve imzayi dogrular.
static bool parseAndVerify(const std::string& token, SignedToken& out) {
    // "-" ile ayrilmis tam 6 parca bekliyoruz
    std::vector<std::string> parts;
    size_t start = 0;
    while (true) {
        size_t dash = token.find('-', start);
        parts.push_back(token.substr(start, dash - start));
        if (dash == std::string::npos) break;
        start = dash + 1;
    }
    if (parts.size() != 6) return false;

    // Imza, son parca haric her seyi kapsiyor
    std::string payload = token.substr(0, token.rfind('-'));
    if (!constantTimeEquals(signPayload(payload), parts[5])) return false;

    // Imza tuttu: icerik bizim urettigimiz gibi, guvenle okuyabiliriz
    try {
        out.issuedAt = std::stoll(parts[0]);
        out.difficulty = (uint32_t)std::stoul(parts[1]);
    } catch (...) {
        return false;
    }
    out.ipHash = parts[2];
    out.fingerprintHash = parts[3];
    return out.difficulty > 0;
}

std::string issueToken(const std::string& clientIp, const std::string& fingerprint,
                       uint32_t difficulty) {
    std::string payload = std::to_string((long long)std::time(nullptr)) + "-" +
                          std::to_string(difficulty) + "-" +
                          shortHash("ip", clientIp) + "-" +
                          shortHash("fp", fingerprint) + "-" +
                          randomHex(4);
    return payload + "-" + signPayload(payload);
}

void removeExpiredTokens(TokenMap& tokens) {
    auto it = tokens.begin();
    while (it != tokens.end()) {
        if (Clock::now() - it->second.firstSeen >= config().tokenLifetime) {
            it = tokens.erase(it);
        } else {
            ++it;
        }
    }
}

// ---------------------------------------------------------------------------
// Token inceleme
// ---------------------------------------------------------------------------
bool inspectToken(const std::string& request, const std::string& clientIp,
                  const std::string& fingerprint, TokenMap& tokens, RiskReport& risk) {
    std::string cookie = getCookieValue(request, "pass");   // "<token>:<cevap>"

    size_t colon = cookie.find(':');
    if (colon == std::string::npos) return false;

    std::string token = cookie.substr(0, colon);
    std::string answer = cookie.substr(colon + 1);

    SignedToken parsed;
    if (!parseAndVerify(token, parsed)) return false;            // imza tutmuyor: sahte / degistirilmis

    long long age = (long long)std::time(nullptr) - parsed.issuedAt;
    auto lifetime = std::chrono::duration_cast<std::chrono::seconds>(config().tokenLifetime).count();
    if (age < 0 || age >= lifetime) return false;                // suresi dolmus

    if (fnv1a(cookie.substr(0, colon) + answer) % parsed.difficulty != 0) {
        return false;                                            // bulmacanin cevabi yanlis
    }

    // --- Token gecerli. Simdi token'in nasil kullanildigina bakiyoruz. ---

    // Tasinma sinyalleri: token'in icine gomulu izlerle karsilastir (bellek gerekmez)
    int transferRisk = 0;
    if (shortHash("ip", clientIp) != parsed.ipHash) {
        addRisk(risk, config().riskIpChanged, "baska IP");
        transferRisk += config().riskIpChanged;
    }
    if (shortHash("fp", fingerprint) != parsed.fingerprintHash) {
        addRisk(risk, config().riskFingerprintChanged, "baska TLS parmak izi");
        transferRisk += config().riskFingerprintChanged;
    }

    // Davranis hafizasi (yoksa olustur)
    auto [it, isNew] = tokens.try_emplace(token);
    TokenActivity& activity = it->second;
    if (isNew) activity.firstSeen = Clock::now();

    // Davranis: sayfa acmadan dogrudan API
    std::string path = getPath(request);
    bool isApi = path.rfind("/api/", 0) == 0;
    if (isApi && !activity.visitedPage) {
        addTokenRisk(activity, config().riskApiBeforePage, "sayfadan once API");
        activity.visitedPage = true;       // ayni sebeple tekrar puan eklenmesin
    }
    if (!isApi) activity.visitedPage = true;

    // Hiz limiti
    auto now = Clock::now();
    if (now - activity.windowStart >= config().rateWindow) {
        activity.windowStart = now;
        activity.requestCount = 0;
    }
    activity.requestCount++;
    if (activity.requestCount == config().maxRequests + 1) {   // sadece limit ilk asildiginda
        addTokenRisk(activity, config().riskRateExceeded, "cok hizli");
    }

    // Token'in birikmis davranis riskini bu istegin raporuna ekle
    if (activity.risk > 0) {
        risk.score += activity.risk;
        risk.reasons.insert(risk.reasons.end(), activity.riskReasons.begin(),
                            activity.riskReasons.end());
    }

    // Token'in kendi riski orta seviyedeyse (orn. cookie baska IP'ye / araca tasinmis)
    // token'a artik guvenmiyoruz: bulmacayi yeniden (zor haliyle) cozsun.
    // Riski cok yuksekse davranis kaydini silmiyoruz; o token'la gelen her sey
    // sahte veri almaya devam eder.
    int tokenRisk = transferRisk + activity.risk;
    if (tokenRisk >= config().riskHardChallenge && tokenRisk < config().riskFake) {
        tokens.erase(it);
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Honeypot
// ---------------------------------------------------------------------------
bool isHoneypotPath(const std::string& path) {
    return config().honeypotPaths.count(path) > 0;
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
// ---------------------------------------------------------------------------
// Her fonksiyon once Redis'i dener. Redis kapali ya da ulasilamiyorsa
// ayni isi bellekteki IpMap ile yapar.
// ---------------------------------------------------------------------------
static std::string banKey(const std::string& ip) {
    return config().redisPrefix + "ban:" + ip;
}

static std::string challengeKey(const std::string& ip) {
    return config().redisPrefix + "chal:" + ip;
}

static int toSeconds(Seconds s) {
    return (int)s.count();
}

bool isBanned(const std::string& ip, IpMap& ips) {
    auto it = ips.find(ip);
    if (it != ips.end() && Clock::now() < it->second.bannedUntil) return true;   // Redis cokerken yazilmis olabilir
    if (config().redisEnabled) {
        if (auto banned = redisExists(banKey(ip))) return *banned;
    }
    return false;
}

void banIp(const std::string& ip, IpMap& ips) {
    if (config().redisEnabled && redisSetWithExpiry(banKey(ip), toSeconds(config().banDuration))) {
        return;
    }
    ips[ip].bannedUntil = Clock::now() + config().banDuration;
}

int recentChallenges(const std::string& ip, IpMap& ips) {
    if (config().redisEnabled) {
        if (auto count = redisGetNumber(challengeKey(ip))) return (int)*count;
    }
    auto it = ips.find(ip);
    if (it == ips.end()) return 0;
    if (Clock::now() - it->second.windowStart >= config().challengeWindow) return 0;   // pencere bitmis
    return it->second.challengeCount;
}

bool recordChallenge(const std::string& ip, IpMap& ips) {
    int count = 0;
    std::optional<long long> fromRedis;
    if (config().redisEnabled) {
        fromRedis = redisIncrementWithExpiry(challengeKey(ip), toSeconds(config().challengeWindow));
    }

    if (fromRedis) {
        count = (int)*fromRedis;
    } else {
        IpInfo& info = ips[ip];                 // IP'nin kaydi (yoksa bos bir kayit olusur)
        auto now = Clock::now();
        if (now - info.windowStart >= config().challengeWindow) {   // pencere dolduysa sifirla
            info.windowStart = now;
            info.challengeCount = 0;
        }
        info.challengeCount++;
        count = info.challengeCount;
    }

    if (count > config().maxChallengesPerIp) {  // limit asildi
        banIp(ip, ips);
        return true;
    }
    return false;
}

std::vector<std::pair<std::string, int>> listActiveBans(IpMap& ips) {
    std::vector<std::pair<std::string, int>> result;
    std::set<std::string> seen;

    if (config().redisEnabled) {
        std::string prefix = config().redisPrefix + "ban:";
        if (auto entries = redisListWithTtl(prefix + "*", 200)) {
            for (const auto& [key, ttl] : *entries) {
                if (key.rfind(prefix, 0) != 0) continue;   // beklenmedik anahtar, atla
                std::string ip = key.substr(prefix.size());
                if (seen.insert(ip).second) {
                    result.push_back({ip, (int)ttl});
                }
            }
        }
    }

    auto now = Clock::now();
    for (const auto& [ip, info] : ips) {
        if (now >= info.bannedUntil) continue;             // suresi dolmus
        if (!seen.insert(ip).second) continue;             // Redis'ten zaten geldi
        int secondsLeft = (int)std::chrono::duration_cast<Seconds>(info.bannedUntil - now).count();
        result.push_back({ip, secondsLeft});
    }
    return result;
}

void unbanIp(const std::string& ip, IpMap& ips) {
    if (config().redisEnabled) {
        redisDelete(banKey(ip));
        redisDelete(challengeKey(ip));
    }
    ips.erase(ip);
}