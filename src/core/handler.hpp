#pragma once
// Tek bir istemci baglantisini bastan sona isler. Her baglanti kendi thread'inde calisir.

#include "security/botcheck.hpp"
#include "stats/stats.hpp"
#include <string>
#include <mutex>
#include <atomic>
#include <openssl/ssl.h>

// Butun thread'lerin ortak kullandigi veriler.
// tokens, ips ve stats'a SADECE mutex kilitliyken dokunulur.
struct ProxyState {
    std::mutex mutex;
    TokenMap tokens;
    IpMap ips;
    Stats stats;

    std::atomic<int> activeConnections{0};

    SSL_CTX* tls = nullptr;                  // nullptr ise duz HTTP   // atomic: kilitsiz guvenle artirilip azaltilabilir
};

void handleClient(int clientSocket, std::string clientIp, ProxyState& state);