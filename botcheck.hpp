#pragma once
// Bot tespiti: risk puani, token / proof-of-work, rate limit, honeypot, IP yasaklari.

#include "config.hpp"
#include <string>
#include <map>
#include <cstdint>
#include <set>
#include <vector>

// ---------------------------------------------------------------------------
// Risk puani
// ---------------------------------------------------------------------------
struct RiskReport {
    int score = 0;
    std::vector<std::string> reasons;   // "header'lar +40", "baska IP +50" ...
};

void addRisk(RiskReport& report, int points, const std::string& reason);

// "risk 90: header'lar +40, baska IP +50"
std::string describeRisk(const RiskReport& report);

// ---------------------------------------------------------------------------
// Token'lar
// ---------------------------------------------------------------------------
struct TokenInfo {
    Clock::time_point createdAt;
    uint32_t difficulty = 0;            // bu bulmacanin zorlugu

    std::string issuedIp;               // bulmaca hangi IP'ye verildi
    std::string fingerprint;            // ilk kullanildigi TLS parmak izi

    Clock::time_point windowStart{};
    int requestCount = 0;
    bool visitedPage = false;           // bu token ile hic sayfa acildi mi?
    int risk = 0;                       // token'a kalici olarak islenmis risk
    std::vector<std::string> riskReasons;
};

using TokenMap = std::map<std::string, TokenInfo>;

uint32_t fnv1a(const std::string& text);
std::string generateToken();

// Cookie'deki token'i inceler. Gecerliyse true dondurur ve token'la ilgili
// risk sinyallerini (API'ye once gitme, hiz, IP / parmak izi degisimi) rapora ekler.
// Token yok, sahte, suresi dolmus ya da cevabi yanlissa false dondurur.
bool inspectToken(const std::string& request, const std::string& clientIp,
                  const std::string& fingerprint, TokenMap& tokens, RiskReport& risk);

// Verilen zorlukta yeni bir bulmaca uretir, listeye kaydeder ve bulmacayi dondurur.
std::string issueToken(TokenMap& tokens, const std::string& clientIp, uint32_t difficulty);

// ---------------------------------------------------------------------------
// Istek inceleme
// ---------------------------------------------------------------------------
// Istegin ilk satirindaki yolu dondurur: "GET /.env HTTP/1.1" -> "/.env"
std::string getPath(const std::string& request);

bool isHoneypotPath(const std::string& path);

// User-Agent'ta bilinen bir bot araci (curl, python-requests ...) var mi?
bool isBlockedUserAgent(const std::string& request);

// Header tutarsizlik puani. 0 = tamamen normal.
int headerSuspicionScore(const std::string& request);

// ---------------------------------------------------------------------------
// IP'ler
// ---------------------------------------------------------------------------
struct IpInfo {
    Clock::time_point bannedUntil{};
    Clock::time_point windowStart{};
    int challengeCount = 0;
};

using IpMap = std::map<std::string, IpInfo>;

bool isBanned(const std::string& ip, IpMap& ips);
void banIp(const std::string& ip, IpMap& ips);

// IP'nin su anki pencerede kac bulmaca istedigi (saymaz, sadece okur)
int recentChallenges(const std::string& ip, IpMap& ips);

// Yeni bir bulmaca istegini kaydeder. Limit asildiysa IP'yi yasaklar ve true dondurur.
bool recordChallenge(const std::string& ip, IpMap& ips);