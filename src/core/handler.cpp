#include "core/handler.hpp"
#include "core/config.hpp"
#include "core/network.hpp"
#include "http/responses.hpp"
#include "http/http.hpp"
#include "security/goodbot.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <unistd.h>

// Kilit altinda verilen karar: ya hazir bir yanit gonderilecek,
// ya da istek backend'e iletilecek.
struct Decision {
    bool forward = false;
    std::string response;
};

// Form govdesinden bir alani okur: "ip=1.2.3.4&x=1" -> "1.2.3.4"
static std::string getFormField(const std::string& body, const std::string& name) {
    std::string key = name + "=";
    size_t start = body.find(key);
    if (start == std::string::npos) return "";
    start += key.size();
    size_t end = body.find('&', start);
    return body.substr(start, end - start);
}

static bool isValidIpv4(const std::string& ip) {
    in_addr addr{};
    return inet_pton(AF_INET, ip.c_str(), &addr) == 1;
}

// Butun bot kontrolleri. Cagiran, state.mutex'i KILITLEMIS olmali.
static Decision decide(const std::string& request, const std::string& clientIp,
                       const std::string& fingerprint, const GoodBotCheck& goodBot,
                       ProxyState& state) {
    Stats& stats = state.stats;
    std::string path = getPath(request);

    // Istatistik sayfasi ve panel adresleri: sadece bu bilgisayardan, bot
    // kontrollerinden ONCE ve sayaclara/zaman serisine girmeden ele alinir.
    if (path == "/__stats") {
        if (clientIp == "127.0.0.1") return {false, buildStatsPage(stats)};
        return {false, buildNotFoundResponse()};
    }
    if (path == "/__dashboard") {
        if (clientIp != "127.0.0.1") return {false, buildNotFoundResponse()};
        return {false, buildDashboardResponse(config().dashboardFile)};
    }
    if (path == "/__stats.json") {
        if (clientIp != "127.0.0.1") return {false, buildNotFoundResponse()};
        auto bans = listActiveBans(state.ips);
        return {false, buildJsonResponse(buildStatsJson(stats, state.activeConnections, bans))};
    }
    if (path == "/__api/unban") {
        if (clientIp != "127.0.0.1") return {false, buildNotFoundResponse()};
        if (getMethod(request) != "POST") return {false, buildMethodNotAllowedResponse()};
        // CSRF korumasi: localhost'a baska bir sitenin sayfasindan form POST'u
        // gonderilebilir (tarayici bunu engellemez), ama o form ozel bir HTTP
        // header'i EKLEYEMEZ. Bu header'in varligi istegin bizim panelimizdeki
        // fetch() cagrisindan geldigini garantiler.
        if (getHeaderValue(request, "X-BotProxy-Admin") != "1") {
            return {false, buildForbiddenResponse()};
        }
        std::string ip = getFormField(getBody(request), "ip");
        if (!isValidIpv4(ip)) return {false, buildBadRequestResponse("gecersiz IP: " + ip)};
        unbanIp(ip, state.ips);
        logEvent(stats, "🔓", clientIp, "yasak kaldirildi: " + ip);
        return {false, buildJsonResponse("{\"ok\":true}")};
    }

    stats.totalRequests++;
    recordFingerprint(stats, fingerprint, getHeaderValue(request, "User-Agent"));

    // ---- Kesin kurallar: puanlamaya gerek yok ----

    // Arama motoru botu oldugunu iddia ediyor
    if (goodBot.claimed) {
        if (goodBot.verified) {             // gercek: hicbir kontrole sokmadan gecir
            stats.goodBots++;
            stats.passed++;
            recordOutcome(stats, Outcome::Passed);
            return {true, ""};
        }
        stats.fakeGoodBots++;               // taklitci: kesinlikle bot
        stats.fakeResponses++;
        recordOutcome(stats, Outcome::Fake);
        recordReason(stats, "sahte arama botu");
        recordBadIp(stats, clientIp);
        logEvent(stats, "🎭", clientIp, "sahte " + goodBot.name + " (ters DNS: " +
                 (goodBot.hostname.empty() ? "yok" : goodBot.hostname) + ")");
        return {false, buildFakeResponse()};
    }

    if (isBanned(clientIp, state.ips)) {
        stats.fakeResponses++;
        recordOutcome(stats, Outcome::Fake);
        recordReason(stats, "yasakli IP");
        recordBadIp(stats, clientIp);
        return {false, buildFakeResponse()};
    }

    if (isHoneypotPath(path)) {
        banIp(clientIp, state.ips);
        stats.honeypot++;
        stats.ipBans++;
        recordOutcome(stats, Outcome::Blocked);
        recordReason(stats, "honeypot");
        recordBadIp(stats, clientIp);
        logEvent(stats, "🍯", clientIp, "tuzaga dustu: " + path);
        return {false, buildNotFoundResponse()};
    }

    if (isBlockedUserAgent(request)) {
        stats.blockedUserAgent++;
        recordOutcome(stats, Outcome::Blocked);
        recordReason(stats, "kara liste arac");
        recordBadIp(stats, clientIp);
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
        recordOutcome(stats, Outcome::Fake);
        for (const std::string& reason : risk.reasons) recordReason(stats, reason);
        recordBadIp(stats, clientIp);
        logEvent(stats, "🎭", clientIp, describeRisk(risk) + " -> sahte veri " + path);
        return {false, buildFakeResponse()};
    }

    // Gecerli token yok: bulmaca. Riske gore normal ya da zor.
    if (!hasValidToken) {
        if (recordChallenge(clientIp, state.ips)) {
            stats.ipBans++;
            stats.fakeResponses++;
            recordOutcome(stats, Outcome::Fake);
            recordReason(stats, "cok bulmaca (yasak)");
            recordBadIp(stats, clientIp);
            logEvent(stats, "🚫", clientIp, "cok fazla bulmaca istedi, yasaklandi");
            return {false, buildFakeResponse()};
        }

        uint32_t difficulty = config().difficulty;
        bool isHard = risk.score >= config().riskHardChallenge;
        if (isHard) {
            difficulty = config().hardDifficulty;
            stats.hardChallenges++;
            logEvent(stats, "🧱", clientIp, describeRisk(risk) + " -> zor bulmaca");
        }
        stats.challengesIssued++;
        recordOutcome(stats, isHard ? Outcome::HardChallenge : Outcome::Challenge);
        if (isHard) {
            for (const std::string& reason : risk.reasons) recordReason(stats, reason);
        }
        removeExpiredTokens(state.tokens);
        std::string token = issueToken(clientIp, fingerprint, difficulty);
        return {false, buildChallengePage(token, difficulty)};
    }

    // Gecerli token ve risk 70'in altinda: gecir
    stats.passed++;
    recordOutcome(stats, Outcome::Passed);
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