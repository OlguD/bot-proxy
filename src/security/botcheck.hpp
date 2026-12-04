#pragma once
// Bot tespiti: risk puani, token / proof-of-work, rate limit, honeypot, IP yasaklari.

#include "core/config.hpp"
#include <string>
#include <map>
#include <cstdint>
#include <set>
#include <utility>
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
//
// Token'in kendisi imzali ve her seyi icinde tasiyor (ne zaman, zorluk, IP izi,
// TLS izi). Proxy'nin token'i dogrulamak icin hicbir sey hatirlamasina gerek yok.
//
// Bellekte sadece DAVRANIS hafizasi tutuluyor: hiz sayaci, sayfa acti mi,
// birikmis risk. Bu kaybolursa (yeniden baslatma) token gecersiz olmaz,
// sadece sayaclar sifirlanir.
// ---------------------------------------------------------------------------
struct TokenActivity {
    Clock::time_point firstSeen;
    Clock::time_point windowStart{};
    int requestCount = 0;
    bool visitedPage = false;           // bu token ile hic sayfa acildi mi?
    int risk = 0;                       // token'a kalici olarak islenmis risk
    std::vector<std::string> riskReasons;
};

using TokenMap = std::map<std::string, TokenActivity>;

uint32_t fnv1a(const std::string& text);
std::string generateToken();

// Cookie'deki token'i inceler. Gecerliyse true dondurur ve token'la ilgili
// risk sinyallerini (API'ye once gitme, hiz, IP / parmak izi degisimi) rapora ekler.
// Token yok, imzasi tutmuyor, suresi dolmus ya da cevabi yanlissa false dondurur.
bool inspectToken(const std::string& request, const std::string& clientIp,
                  const std::string& fingerprint, TokenMap& tokens, RiskReport& risk);

// Yeni, imzali bir bulmaca token'i uretir. Hicbir sey saklamaz.
std::string issueToken(const std::string& clientIp, const std::string& fingerprint,
                       uint32_t difficulty);

// Suresi dolmus token'larin davranis kayitlarini siler.
void removeExpiredTokens(TokenMap& tokens);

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

// Aktif yasakli IP'ler ve kalan saniyeleri. Redis acik ve ulasilabiliyorsa
// Redis'ten, ek olarak bellekteki suresi dolmamis yasaklar. Her IP bir kez gecer.
std::vector<std::pair<std::string, int>> listActiveBans(IpMap& ips);

// Bir IP'nin yasagini (ve bulmaca sayacini) hem Redis'ten hem bellekten kaldirir.
void unbanIp(const std::string& ip, IpMap& ips);