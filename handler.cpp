#include "handler.hpp"
#include "config.hpp"
#include "network.hpp"
#include "responses.hpp"
#include "http.hpp"
#include "goodbot.hpp"

#include <unistd.h>

// Kilit altinda verilen karar: ya hazir bir yanit gonderilecek,
// ya da istek backend'e iletilecek.
struct Decision {
    bool forward = false;
    std::string response;
};

// Butun bot kontrolleri. Cagiran, state.mutex'i KILITLEMIS olmali.
static Decision decide(const std::string& request, const std::string& clientIp,
                       const std::string& fingerprint, const GoodBotCheck& goodBot,
                       ProxyState& state) {
    Stats& stats = state.stats;
    std::string path = getPath(request);

    // Istatistik sayfasi: sadece bu bilgisayardan
    if (path == "/__stats") {
        if (clientIp == "127.0.0.1") return {false, buildStatsPage(stats)};
        return {false, buildNotFoundResponse()};
    }

    stats.totalRequests++;
    recordFingerprint(stats, fingerprint, getHeaderValue(request, "User-Agent"));

    // ---- Kesin kurallar: puanlamaya gerek yok ----

    // Arama motoru botu oldugunu iddia ediyor
    if (goodBot.claimed) {
        if (goodBot.verified) {             // gercek: hicbir kontrole sokmadan gecir
            stats.goodBots++;
            stats.passed++;
            return {true, ""};
        }
        stats.fakeGoodBots++;               // taklitci: kesinlikle bot
        stats.fakeResponses++;
        logEvent(stats, "🎭", clientIp, "sahte " + goodBot.name + " (ters DNS: " +
                 (goodBot.hostname.empty() ? "yok" : goodBot.hostname) + ")");
        return {false, buildFakeResponse()};
    }

    if (isBanned(clientIp, state.ips)) {
        stats.fakeResponses++;
        return {false, buildFakeResponse()};
    }

    if (isHoneypotPath(path)) {
        banIp(clientIp, state.ips);
        stats.honeypot++;
        stats.ipBans++;
        logEvent(stats, "🍯", clientIp, "tuzaga dustu: " + path);
        return {false, buildNotFoundResponse()};
    }

    if (isBlockedUserAgent(request)) {
        stats.blockedUserAgent++;
        logEvent(stats, "🖕", clientIp, "kara listedeki arac");
        return {false, buildForbiddenResponse()};
    }

    // ---- Risk puani: her sinyal puan ekler ----

    RiskReport risk;

    if (config().blockedFingerprints.count(fingerprint)) {
        addRisk(risk, config().riskBlockedFingerprint, "kara liste parmak izi");
    }
    addRisk(risk, headerSuspicionScore(request) * config().riskPerHeaderPoint, "header'lar");
    addRisk(risk, recentChallenges(clientIp, state.ips) * config().riskPerRecentChallenge, "cok bulmaca");

    bool hasValidToken = inspectToken(request, clientIp, fingerprint, state.tokens, risk);

    // ---- Karar ----

    // 70+: bot. Sahte veri.
    if (risk.score >= config().riskFake) {
        stats.highRisk++;
        stats.fakeResponses++;
        logEvent(stats, "🎭", clientIp, describeRisk(risk) + " -> sahte veri " + path);
        return {false, buildFakeResponse()};
    }

    // Gecerli token yok: bulmaca. Riske gore normal ya da zor.
    if (!hasValidToken) {
        if (recordChallenge(clientIp, state.ips)) {
            stats.ipBans++;
            stats.fakeResponses++;
            logEvent(stats, "🚫", clientIp, "cok fazla bulmaca istedi, yasaklandi");
            return {false, buildFakeResponse()};
        }

        uint32_t difficulty = config().difficulty;
        if (risk.score >= config().riskHardChallenge) {
            difficulty = config().hardDifficulty;
            stats.hardChallenges++;
            logEvent(stats, "🧱", clientIp, describeRisk(risk) + " -> zor bulmaca");
        }
        stats.challengesIssued++;
        removeExpiredTokens(state.tokens);
        std::string token = issueToken(clientIp, fingerprint, difficulty);
        return {false, buildChallengePage(token, difficulty)};
    }

    // Gecerli token ve risk 70'in altinda: gecir
    stats.passed++;
    return {true, ""};
}

void handleClient(int clientSocket, std::string clientIp, ProxyState& state) {
    useLatestConfig();   // bu baglanti boyunca hep ayni ayarlar kullanilacak

    Connection conn;
    conn.fd = clientSocket;

    // 0) HTTPS ise once TLS el sikismasi. Basarisizsa (orn. https yerine http ile
    //    gelinmis) baglantiyi kapat.
    if (state.tls && !tlsHandshake(conn, state.tls)) {
        closeConnection(conn);
        state.activeConnections--;
        return;
    }

    // 1) Istegi oku: KILITSIZ. Yavas bir istemci baskalarini bekletmesin.
    std::string request = receiveRequest(conn);

    if (request.empty()) {
        closeConnection(conn);
    } else {
        // 2a) Arama motoru botu dogrulamasi: KILITSIZ, cunku DNS sorgulari yavas olabilir.
        GoodBotCheck goodBot = checkGoodBot(request, clientIp);

        // 2b) Karar ver: KILITLI. Ortak verilere sadece burada dokunuluyor.
        Decision decision;
        {
            std::lock_guard<std::mutex> lock(state.mutex);   // blok bitince kilit kendiliginden acilir
            decision = decide(request, clientIp, conn.fingerprint, goodBot, state);
        }

        // 3) Backend'e ilet: KILITSIZ. 10 saniye surebilir.
        if (decision.forward) {
            decision.response = forwardToBackend(request, clientIp);
            if (decision.response.empty()) decision.response = buildBadGatewayResponse();
        }

        sendAndClose(conn, decision.response);
    }

    state.activeConnections--;
}