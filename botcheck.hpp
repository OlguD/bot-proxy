#pragma once
// Bot tespiti: User-Agent kontrolu, token / proof-of-work, rate limit.

#include "config.hpp"
#include <string>
#include <map>
#include <cstdint>
#include <set>

struct TokenInfo {
    Clock::time_point createdAt;
    Clock::time_point windowStart;
    int requestCount = 0;
    bool flaggedAsBot = false;
    bool visitedPage = false;    // bu token ile hic sayfa acildi mi?
};

using TokenMap = std::map<std::string, TokenInfo>;

// checkToken'in verebilecegi uc karar
enum class Verdict {
    Pass,       // gecerli token, backend'e ilet
    Challenge,  // token yok / gecersiz, bulmaca goster
    Fake        // bot olarak isaretlendi, sahte veri ver
};

uint32_t fnv1a(const std::string& text);
std::string generateToken();

// User-Agent'ta engellenen bir arac (curl vb.) var mi?
bool isBlockedUserAgent(const std::string& request);

// Cookie'deki token'i kontrol eder ve karar verir.
Verdict checkToken(const std::string& request, TokenMap& tokens);

// Yeni bir bulmaca uretir, listeye kaydeder ve bulmacanin kendisini dondurur.
std::string issueToken(TokenMap& tokens);

struct IpInfo {
    Clock::time_point bannedUntil{};
    Clock::time_point windowStart{};
    int challengeCount = 0;
};

using IpMap = std::map<std::string, IpInfo>;

std::string getPath(const std::string& request);
bool isHoneypotPath(const std::string& path);
bool isBanned(const std::string& ip, IpMap& ips);
void banIp(const std::string& ip, IpMap& ips);
bool recordChallenge(const std::string& ip, IpMap& ips);
int headerSuspicionScore(const std::string& request);
