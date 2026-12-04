#include "handler.hpp"
#include "config.hpp"
#include "network.hpp"
#include "responses.hpp"
#include "http.hpp"

#include <unistd.h>

// Kilit altinda verilen karar: ya hazir bir yanit gonderilecek,
// ya da istek backend'e iletilecek.
struct Decision {
    bool forward = false;
    std::string response;
};

// Butun bot kontrolleri. Cagiran, state.mutex'i KILITLEMIS olmali.
static Decision decide(const std::string& request, const std::string& clientIp,
                       const std::string& fingerprint, ProxyState& state) {
    Stats& stats = state.stats;
    std::string path = getPath(request);

    // Istatistik sayfasi: sadece bu bilgisayardan
    if (path == "/__stats") {
        if (clientIp == "127.0.0.1") return {false, buildStatsPage(stats)};
        return {false, buildNotFoundResponse()};
    }

    stats.totalRequests++;
    recordFingerprint(stats, fingerprint, getHeaderValue(request, "User-Agent"));

    if (isBanned(clientIp, state.ips)) {
        stats.fakeResponses++;
        return {false, buildFakeResponse()};
    }

    // TLS parmak izi kara listede: User-Agent ne derse desin, bu kutuphaneyi taniyoruz
    if (BLOCKED_FINGERPRINTS.count(fingerprint)) {
        stats.blockedFingerprint++;
        stats.fakeResponses++;
        logEvent(stats, "🔏", clientIp, "kara listedeki TLS parmak izi " + fingerprint.substr(0, 8));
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

    int score = headerSuspicionScore(request);
    if (score >= HEADER_SCORE_LIMIT) {
        stats.suspiciousHeaders++;
        stats.fakeResponses++;
        logEvent(stats, "🎭", clientIp, "supheli header'lar, puan " + std::to_string(score));
        return {false, buildFakeResponse()};
    }

    switch (checkToken(request, state.tokens)) {
        case Verdict::Challenge:
            if (recordChallenge(clientIp, state.ips)) {
                stats.ipBans++;
                stats.fakeResponses++;
                logEvent(stats, "🚫", clientIp, "cok fazla bulmaca istedi, yasaklandi");
                return {false, buildFakeResponse()};
            }
            stats.challengesIssued++;
            return {false, buildChallengePage(issueToken(state.tokens))};

        case Verdict::Fake:
            stats.fakeResponses++;
            logEvent(stats, "🤡", clientIp, "isaretli token, sahte veri: " + path);
            return {false, buildFakeResponse()};

        case Verdict::Pass:
            stats.passed++;
            return {true, ""};
    }
    return {false, buildBadGatewayResponse()};   // buraya hic gelinmez, derleyici icin
}

void handleClient(int clientSocket, std::string clientIp, ProxyState& state) {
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
        // 2) Karar ver: KILITLI. Ortak verilere sadece burada dokunuluyor.
        Decision decision;
        {
            std::lock_guard<std::mutex> lock(state.mutex);   // blok bitince kilit kendiliginden acilir
            decision = decide(request, clientIp, conn.fingerprint, state);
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