#include "storage/redis_store.hpp"

#include <hiredis/hiredis.h>
#include <chrono>
#include <iostream>

static redisContext* context = nullptr;
static std::string savedHost;
static int savedPort = 0;
static std::chrono::steady_clock::time_point lastAttempt{};

static bool tryConnect() {
    lastAttempt = std::chrono::steady_clock::now();
    timeval timeout{1, 0};   // en fazla 1 saniye bekle
    context = redisConnectWithTimeout(savedHost.c_str(), savedPort, timeout);
    if (context == nullptr || context->err) {
        if (context) {
            redisFree(context);
            context = nullptr;
        }
        return false;
    }
    // Komutlar da en fazla 1 saniye beklesin; Redis takilirsa proxy takilmasin
    redisSetTimeout(context, timeout);
    return true;
}

bool redisConnect(const std::string& host, int port) {
    savedHost = host;
    savedPort = port;
    return tryConnect();
}

bool redisIsConnected() {
    return context != nullptr;
}

// Baglanti yoksa en fazla 5 saniyede bir yeniden dener.
static bool ensureConnected() {
    if (context) return true;
    if (savedPort == 0) return false;   // Redis hic ayarlanmamis
    if (std::chrono::steady_clock::now() - lastAttempt < std::chrono::seconds(5)) return false;
    if (tryConnect()) {
        std::cout << "✅ Redis'e yeniden baglanildi" << std::endl;
        return true;
    }
    return false;
}

// Bir komut gonderir. Baglanti koptuysa baglantiyi kapatir ve nullptr dondurur.
static redisReply* run(const char* format, const std::string& a, const std::string& b = "") {
    if (!ensureConnected()) return nullptr;

    auto* reply = static_cast<redisReply*>(redisCommand(context, format, a.c_str(), b.c_str()));
    if (reply == nullptr) {
        std::cout << "⚠️  Redis baglantisi koptu, bellege donuluyor" << std::endl;
        redisFree(context);
        context = nullptr;
        return nullptr;
    }
    if (reply->type == REDIS_REPLY_ERROR) {
        std::cout << "⚠️  Redis hatasi: " << reply->str << std::endl;
        freeReplyObject(reply);
        return nullptr;
    }
    return reply;
}

std::optional<bool> redisExists(const std::string& key) {
    redisReply* reply = run("EXISTS %s", key);
    if (!reply) return std::nullopt;
    bool exists = reply->integer > 0;
    freeReplyObject(reply);
    return exists;
}

bool redisSetWithExpiry(const std::string& key, int seconds) {
    redisReply* reply = run("SET %s 1 EX %s", key, std::to_string(seconds));
    if (!reply) return false;
    freeReplyObject(reply);
    return true;
}

std::optional<long long> redisIncrementWithExpiry(const std::string& key, int seconds) {
    redisReply* reply = run("INCR %s", key);
    if (!reply) return std::nullopt;
    long long value = reply->integer;
    freeReplyObject(reply);

    if (value == 1) {   // yeni sayac: pencere suresi kadar yasasin
        redisReply* expire = run("EXPIRE %s %s", key, std::to_string(seconds));
        if (expire) freeReplyObject(expire);
    }
    return value;
}

std::optional<long long> redisGetNumber(const std::string& key) {
    redisReply* reply = run("GET %s", key);
    if (!reply) return std::nullopt;
    long long value = 0;
    if (reply->type == REDIS_REPLY_STRING) value = std::stoll(reply->str);
    freeReplyObject(reply);
    return value;
}

std::optional<std::vector<std::pair<std::string, long long>>> redisListWithTtl(
        const std::string& pattern, int limit) {
    if (!ensureConnected()) return std::nullopt;

    std::vector<std::pair<std::string, long long>> result;
    std::string cursor = "0";
    do {
        auto* reply = static_cast<redisReply*>(
            redisCommand(context, "SCAN %s MATCH %s COUNT 100", cursor.c_str(), pattern.c_str()));
        if (!reply) {
            std::cout << "⚠️  Redis baglantisi koptu, bellege donuluyor" << std::endl;
            redisFree(context);
            context = nullptr;
            return std::nullopt;
        }
        if (reply->type != REDIS_REPLY_ARRAY || reply->elements != 2) {
            freeReplyObject(reply);
            return std::nullopt;
        }
        cursor = reply->element[0]->str;
        redisReply* keys = reply->element[1];
        for (size_t i = 0; i < keys->elements && result.size() < (size_t)limit; i++) {
            std::string key = keys->element[i]->str;
            auto* ttlReply = static_cast<redisReply*>(redisCommand(context, "TTL %s", key.c_str()));
            long long ttl = (ttlReply && ttlReply->type == REDIS_REPLY_INTEGER) ? ttlReply->integer : -1;
            if (ttlReply) freeReplyObject(ttlReply);
            if (ttl > 0) result.push_back({key, ttl});
        }
        freeReplyObject(reply);
    } while (cursor != "0" && result.size() < (size_t)limit);

    return result;
}

bool redisDelete(const std::string& key) {
    redisReply* reply = run("DEL %s", key);
    if (!reply) return false;
    freeReplyObject(reply);
    return true;
}