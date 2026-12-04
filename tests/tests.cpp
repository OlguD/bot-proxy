// Birim testleri. Framework yok: asagidaki CHECK/CHECK_EQ makrolarini kullanir.
// Proxy'yi, Redis'i, agi ve sertifikayi gerektirmez.

#include "core/config.hpp"
#include "http/http.hpp"
#include "security/botcheck.hpp"
#include "security/signing.hpp"
#include "security/goodbot.hpp"
#include "stats/stats.hpp"

#include <iostream>
#include <fstream>
#include <string>

static int g_total = 0;
static int g_failures = 0;

#define CHECK(cond) do { \
    g_total++; \
    if (!(cond)) { \
        g_failures++; \
        std::cerr << __FILE__ << ":" << __LINE__ << ": FAIL: " << #cond << "\n"; \
    } \
} while (0)

#define CHECK_EQ(a, b) do { \
    g_total++; \
    auto _a = (a); \
    auto _b = (b); \
    if (!(_a == _b)) { \
        g_failures++; \
        std::cerr << __FILE__ << ":" << __LINE__ << ": FAIL: " << #a << " == " << #b \
                  << "  (" << _a << " != " << _b << ")\n"; \
    } \
} while (0)

// ---------------------------------------------------------------------------
// Yardimcilar
// ---------------------------------------------------------------------------

// Varsayilan ayarlari (Redis kapali) yukler. Her test bagimsiz olsun diye
// ihtiyac duyan testler bunu kendileri cagirir.
static void loadDefaultConfig() {
    std::string path = "/tmp/botproxy_test_default.conf";
    std::ofstream out(path);
    out << "redis_enabled = false\n";
    out.close();
    std::string error;
    bool ok = loadConfigFile(path, error);
    CHECK(ok);
    useLatestConfig();
}

// Verilen icerikle bir ayar dosyasi yukler.
static bool loadConfigContents(const std::string& contents, std::string& error) {
    std::string path = "/tmp/botproxy_test.conf";
    std::ofstream out(path);
    out << contents;
    out.close();
    return loadConfigFile(path, error);
}

// ---------------------------------------------------------------------------
// http.cpp
// ---------------------------------------------------------------------------
static void testGetHeaderValue() {
    std::string request =
        "GET / HTTP/1.1\r\n"
        "Content-Length: 123\r\n"
        "Accept-Language: tr-TR\r\n"
        "X-Spaced:   padded value   \r\n"
        "\r\n";

    CHECK_EQ(getHeaderValue(request, "content-length"), std::string("123"));
    CHECK_EQ(getHeaderValue(request, "Content-Length"), std::string("123"));
    CHECK_EQ(getHeaderValue(request, "X-Spaced"), std::string("padded value"));
    CHECK_EQ(getHeaderValue(request, "Nonexistent"), std::string(""));

    // "Accept" header isminin "Accept-Language" icinde gectigi durumda bulunmamali
    std::string onlyAcceptLanguage = "GET / HTTP/1.1\r\nAccept-Language: tr-TR\r\n\r\n";
    CHECK_EQ(getHeaderValue(onlyAcceptLanguage, "Accept"), std::string(""));
}

static void testSetHeader() {
    std::string request = "GET / HTTP/1.1\r\nFoo: bar\r\n\r\nbody kismi";

    std::string changed = setHeader(request, "Foo", "baz");
    CHECK_EQ(getHeaderValue(changed, "Foo"), std::string("baz"));
    CHECK(changed.find("body kismi") != std::string::npos);

    std::string added = setHeader(request, "New-Header", "deger");
    CHECK_EQ(getHeaderValue(added, "New-Header"), std::string("deger"));
    CHECK_EQ(getHeaderValue(added, "Foo"), std::string("bar"));   // eskisi dokunulmamis
    CHECK(added.find("body kismi") != std::string::npos);
}

static void testMakeResponse() {
    std::string response = makeResponse(200, "OK", "hello");
    CHECK_EQ(getHeaderValue(response, "Content-Length"), std::string("5"));
    CHECK(response.find("Connection: close") != std::string::npos);

    // "🖕" UTF-8'de 4 byte
    std::string emojiBody = "🖕";
    CHECK_EQ(emojiBody.size(), (size_t)4);
    std::string emojiResponse = makeResponse(200, "OK", emojiBody);
    CHECK_EQ(getHeaderValue(emojiResponse, "Content-Length"), std::string("4"));
}

static void testToLower() {
    CHECK_EQ(toLower("HELLO World! 123"), std::string("hello world! 123"));
    CHECK_EQ(toLower(""), std::string(""));
}

// ---------------------------------------------------------------------------
// botcheck.cpp
// ---------------------------------------------------------------------------
static void testFnv1a() {
    CHECK_EQ(fnv1a("hello"), (uint32_t)0x4f9f2cab);
    CHECK_EQ(fnv1a(""), (uint32_t)2166136261u);
}

static void testGetPath() {
    CHECK_EQ(getPath("GET /.env HTTP/1.1\r\nHost: x\r\n\r\n"), std::string("/.env"));
    CHECK_EQ(getPath("bozuk istek"), std::string(""));
    CHECK_EQ(getPath(""), std::string(""));
}

static void testIsHoneypotPath() {
    loadDefaultConfig();
    CHECK(isHoneypotPath("/.env"));
    CHECK(isHoneypotPath("/wp-login.php"));
    CHECK(!isHoneypotPath("/"));
    CHECK(!isHoneypotPath("/index.html"));
}

static void testIsBlockedUserAgent() {
    loadDefaultConfig();
    CHECK(isBlockedUserAgent("GET / HTTP/1.1\r\nUser-Agent: curl/8.0\r\n\r\n"));
    CHECK(isBlockedUserAgent("GET / HTTP/1.1\r\nUser-Agent: python-requests/2.31\r\n\r\n"));
    CHECK(!isBlockedUserAgent(
        "GET / HTTP/1.1\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0\r\n\r\n"));
    // Yolda "curl" geciyor ama User-Agent normal: kara listeye takilmamali
    CHECK(!isBlockedUserAgent(
        "GET /curl-nedir HTTP/1.1\r\nUser-Agent: Mozilla/5.0 Firefox/120.0\r\n\r\n"));
}

static void testHeaderSuspicionScore() {
    std::string fullFirefox =
        "GET / HTTP/1.1\r\n"
        "User-Agent: Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0\r\n"
        "Accept-Language: tr-TR\r\n"
        "Accept-Encoding: gzip, deflate\r\n"
        "Sec-Fetch-Mode: navigate\r\n\r\n";
    CHECK_EQ(headerSuspicionScore(fullFirefox), 0);

    std::string fakeChrome =
        "GET / HTTP/1.1\r\nUser-Agent: Mozilla/5.0 Chrome/120\r\n\r\n";
    CHECK_EQ(headerSuspicionScore(fakeChrome), 7);

    std::string scraper =
        "GET / HTTP/1.1\r\nUser-Agent: MyScraper/1.0\r\n\r\n";
    CHECK_EQ(headerSuspicionScore(scraper), 5);

    // Header isimleri kucuk harfle gelse de ayni sonuc
    std::string lowerFakeChrome =
        "get / http/1.1\r\nuser-agent: mozilla/5.0 chrome/120\r\n\r\n";
    CHECK_EQ(headerSuspicionScore(lowerFakeChrome), 7);
}

static void testAddRiskDescribeRisk() {
    RiskReport risk;
    addRisk(risk, 0, "sifir puan");
    CHECK_EQ(risk.score, 0);
    CHECK(risk.reasons.empty());

    addRisk(risk, 40, "a");
    addRisk(risk, 50, "b");
    CHECK_EQ(risk.score, 90);
    CHECK_EQ(describeRisk(risk), std::string("risk 90: a +40, b +50"));
}

// ---------------------------------------------------------------------------
// Imzali token
// ---------------------------------------------------------------------------
static void testSignedToken() {
    loadDefaultConfig();   // riskHardChallenge / riskFake / riskIpChanged varsayilanlari

    const std::string ip = "9.9.9.9";
    const std::string fp = "fingerprint-abc";
    const std::string otherIp = "1.1.1.1";
    const std::string otherFp = "fingerprint-xyz";

    // difficulty = 1: x % 1 == 0 her zaman dogru, her cevap gecerli
    std::string token = issueToken(ip, fp, 1);
    auto makeRequest = [](const std::string& tok, const std::string& path = "/") {
        return "GET " + path + " HTTP/1.1\r\nCookie: pass=" + tok + ":0\r\n\r\n";
    };

    // 1) Ayni IP ve parmak iziyle: gecerli, risk 0
    {
        TokenMap tokens;
        RiskReport risk;
        bool ok = inspectToken(makeRequest(token), ip, fp, tokens, risk);
        CHECK(ok);
        CHECK_EQ(risk.score, 0);
    }

    // 2) Herhangi bir karakter degistirilince imza tutmaz
    {
        std::string tampered = token;
        tampered[0] = (tampered[0] == '0') ? '1' : '0';
        TokenMap tokens;
        RiskReport risk;
        bool ok = inspectToken(makeRequest(tampered), ip, fp, tokens, risk);
        CHECK(!ok);
    }

    // 3) Zorluk alani degistirilince ("-1-" -> "-2-")
    {
        size_t pos = token.find("-1-");
        CHECK(pos != std::string::npos);
        std::string tampered = token;
        tampered.replace(pos, 3, "-2-");
        TokenMap tokens;
        RiskReport risk;
        bool ok = inspectToken(makeRequest(tampered), ip, fp, tokens, risk);
        CHECK(!ok);
    }

    // 4) Uydurma token
    {
        std::string fake = "12345-1-aaaaaaaa-bbbbbbbb-cccccccc-deadbeefdeadbeefdeadbeefdeadbeef";
        TokenMap tokens;
        RiskReport risk;
        bool ok = inspectToken(makeRequest(fake), ip, fp, tokens, risk);
        CHECK(!ok);
    }

    // 5) Cookie yok
    {
        std::string request = "GET / HTTP/1.1\r\n\r\n";
        TokenMap tokens;
        RiskReport risk;
        bool ok = inspectToken(request, ip, fp, tokens, risk);
        CHECK(!ok);
    }

    // 6) Baska IP'den kullanim: orta risk, token gecersiz sayilir
    {
        TokenMap tokens;
        RiskReport risk;
        bool ok = inspectToken(makeRequest(token), otherIp, fp, tokens, risk);
        CHECK(!ok);
        bool foundReason = false;
        for (const std::string& reason : risk.reasons) {
            if (reason.find("baska IP") != std::string::npos) foundReason = true;
        }
        CHECK(foundReason);
    }

    // 7) Baska parmak iziyle kullanim
    {
        TokenMap tokens;
        RiskReport risk;
        bool ok = inspectToken(makeRequest(token), ip, otherFp, tokens, risk);
        CHECK(!ok);
        bool foundReason = false;
        for (const std::string& reason : risk.reasons) {
            if (reason.find("baska TLS parmak izi") != std::string::npos) foundReason = true;
        }
        CHECK(foundReason);
    }

    // 8) Sayfadan once API
    {
        std::string apiToken = issueToken(ip, fp, 1);
        TokenMap tokens;
        RiskReport risk;
        inspectToken(makeRequest(apiToken, "/api/odds"), ip, fp, tokens, risk);
        bool foundReason = false;
        for (const std::string& reason : risk.reasons) {
            if (reason.find("sayfadan once API") != std::string::npos) foundReason = true;
        }
        CHECK(foundReason);
        CHECK(risk.score >= config().riskFake);
    }
}

static void testConstantTimeEquals() {
    CHECK(constantTimeEquals("abc", "abc"));
    CHECK(!constantTimeEquals("abc", "abd"));
    CHECK(!constantTimeEquals("abc", "abcd"));
}

// ---------------------------------------------------------------------------
// IP yasaklari (bellek modu, Redis kapali)
// ---------------------------------------------------------------------------
static void testIpBans() {
    loadDefaultConfig();   // redis_enabled = false

    {
        IpMap ips;
        banIp("5.5.5.5", ips);
        CHECK(isBanned("5.5.5.5", ips));
        CHECK(!isBanned("6.6.6.6", ips));
    }

    {
        IpMap ips;
        int limit = config().maxChallengesPerIp;
        for (int i = 0; i < limit; i++) {
            CHECK(!recordChallenge("7.7.7.7", ips));
        }
        CHECK(recordChallenge("7.7.7.7", ips));   // bir fazlasi
        CHECK(isBanned("7.7.7.7", ips));
    }

    // Gorev 2: bellege yazilmis bir yasak isBanned tarafindan gorulmeli
    {
        IpMap ips;
        banIp("8.8.4.4", ips);   // Redis kapali, bu yasak sadece bellekte
        CHECK(isBanned("8.8.4.4", ips));
    }
}

// ---------------------------------------------------------------------------
// config.cpp
// ---------------------------------------------------------------------------
static void testConfigLoading() {
    std::string error;

    bool ok = loadConfigContents(
        "redis_enabled = false\n"
        "max_requests = 3\n",
        error);
    CHECK(ok);
    useLatestConfig();
    CHECK_EQ(config().maxRequests, 3);

    ok = loadConfigContents(
        "redis_enabled = false\n"
        "max_requests = 3   # aciklama\n",
        error);
    CHECK(ok);
    useLatestConfig();
    CHECK_EQ(config().maxRequests, 3);

    // Gecersiz sayi: hata, onceki ayarlar korunur
    ok = loadConfigContents(
        "redis_enabled = false\n"
        "max_requests = iki\n",
        error);
    CHECK(!ok);
    CHECK(error.find("satir") != std::string::npos);
    useLatestConfig();
    CHECK_EQ(config().maxRequests, 3);   // onceki basarili yuklemeden kalan deger

    // Bilinmeyen anahtar
    ok = loadConfigContents("bilinmeyen_anahtar = 5\n", error);
    CHECK(!ok);

    // Liste: sadece dosyadaki eleman kalmali
    ok = loadConfigContents(
        "redis_enabled = false\n"
        "honeypot = /gizli\n",
        error);
    CHECK(ok);
    useLatestConfig();
    CHECK_EQ(config().honeypotPaths.size(), (size_t)1);
    CHECK(config().honeypotPaths.count("/gizli") == 1);

    // good_bot: gecerli
    ok = loadConfigContents(
        "redis_enabled = false\n"
        "good_bot = TestBot localhost\n",
        error);
    CHECK(ok);
    useLatestConfig();
    bool foundTestBot = false;
    for (const GoodBot& bot : config().goodBots) {
        if (bot.name == "TestBot" && bot.domains.size() == 1 && bot.domains[0] == "localhost") {
            foundTestBot = true;
        }
    }
    CHECK(foundTestBot);

    // good_bot: alan adi yok -> hata
    ok = loadConfigContents(
        "redis_enabled = false\n"
        "good_bot = TestBot\n",
        error);
    CHECK(!ok);
}

// ---------------------------------------------------------------------------
// goodbot.cpp
// ---------------------------------------------------------------------------
static void testHostnameInDomain() {
    CHECK(hostnameInDomain("crawl-1.googlebot.com", "googlebot.com"));
    CHECK(hostnameInDomain("googlebot.com", "googlebot.com"));
    CHECK(!hostnameInDomain("evilgooglebot.com", "googlebot.com"));
    CHECK(!hostnameInDomain("googlebot.com.evil.net", "googlebot.com"));
    CHECK(hostnameInDomain("CRAWL-1.GOOGLEBOT.COM", "googlebot.com"));
}

static void testCheckGoodBotClaim() {
    loadDefaultConfig();   // varsayilan good_bot listesi
    std::string request = "GET / HTTP/1.1\r\nUser-Agent: Mozilla/5.0 Firefox/120.0\r\n\r\n";
    GoodBotCheck result = checkGoodBot(request, "127.0.0.1");
    CHECK(!result.claimed);
}

// ---------------------------------------------------------------------------
// http.hpp: jsonEscape
// ---------------------------------------------------------------------------
static void testJsonEscape() {
    CHECK_EQ(jsonEscape("abc"), std::string("abc"));
    CHECK_EQ(jsonEscape("a\"b"), std::string("a\\\"b"));
    CHECK_EQ(jsonEscape("a\\b"), std::string("a\\\\b"));
    CHECK_EQ(jsonEscape("a\nb"), std::string("a\\nb"));
    CHECK_EQ(jsonEscape("a\tb"), std::string("a\\tb"));
    CHECK_EQ(jsonEscape(std::string("a\x01" "b")), std::string("a\\u0001b"));
    // Gecerli UTF-8 (emoji dahil) oldugu gibi kalmali
    CHECK_EQ(jsonEscape("ğüş 🖕"), std::string("ğüş 🖕"));
}

// ---------------------------------------------------------------------------
// stats.cpp: zaman serisi
// ---------------------------------------------------------------------------
static void testTimeline() {
    Stats stats;

    // Ayni dilime iki kayit -> o dilimde 2
    recordOutcomeAt(stats, Outcome::Passed, 1000);
    recordOutcomeAt(stats, Outcome::Passed, 1005);   // ayni 10 sn'lik dilim (1000-1009)
    long long bucket1000 = 1000 / TIMELINE_BUCKET_SECONDS;
    CHECK_EQ(stats.timeline[bucket1000 % TIMELINE_BUCKETS].passed, 2);

    // 10 sn sonrasina kayit -> yeni dilim
    recordOutcomeAt(stats, Outcome::Fake, 1010);
    long long bucket1010 = 1010 / TIMELINE_BUCKET_SECONDS;
    CHECK(bucket1010 != bucket1000);
    CHECK_EQ(stats.timeline[bucket1010 % TIMELINE_BUCKETS].fake, 1);
    CHECK_EQ(stats.timeline[bucket1000 % TIMELINE_BUCKETS].passed, 2);   // eski dilim hala duruyor

    // 5 dakika (300 sn = 30 dilim) atlayinca aradaki dilimler sifir
    recordOutcomeAt(stats, Outcome::Blocked, 1010 + 300);
    long long midBucket = (1010 + 150) / TIMELINE_BUCKET_SECONDS;   // araya giren bir dilim
    const TimelineBucket& mid = stats.timeline[midBucket % TIMELINE_BUCKETS];
    CHECK_EQ(mid.passed, 0);
    CHECK_EQ(mid.challenge, 0);
    CHECK_EQ(mid.hardChallenge, 0);
    CHECK_EQ(mid.fake, 0);
    CHECK_EQ(mid.blocked, 0);
}

static void testStripRiskSuffix() {
    CHECK_EQ(stripRiskSuffix("header'lar +50"), std::string("header'lar"));
    CHECK_EQ(stripRiskSuffix("baska TLS parmak izi +50"), std::string("baska TLS parmak izi"));
    CHECK_EQ(stripRiskSuffix("honeypot"), std::string("honeypot"));   // sonek yok
}

// ---------------------------------------------------------------------------
// stats.cpp: buildStatsJson gecerli JSON uretiyor mu?
// Tam bir JSON ayristirici yazmiyoruz: tirnak/parantez dengesini sayarak
// basit bir yapisal kontrol yapiyoruz.
// ---------------------------------------------------------------------------
static bool jsonStructurallySane(const std::string& text) {
    int depth = 0;
    bool inString = false;
    bool escaped = false;
    for (char c : text) {
        if (inString) {
            if (escaped) { escaped = false; continue; }
            if (c == '\\') { escaped = true; continue; }
            if (c == '"') inString = false;
            continue;
        }
        if (c == '"') { inString = true; continue; }
        if (c == '{' || c == '[') depth++;
        if (c == '}' || c == ']') depth--;
        if (depth < 0) return false;
    }
    return !inString && depth == 0;
}

static void testBuildStatsJson() {
    Stats stats;
    recordFingerprint(stats, "abc123", "Tuhaf UA \"ile\" ve \\ ters egik cizgi");
    stats.recentEvents.push_front("olay \"tirnakli\" ve \\ ters egik cizgili");   // logEvent() cagirmadan (dosyaya yazmasin)
    recordOutcome(stats, Outcome::Fake);
    recordReason(stats, "header'lar +50");
    recordBadIp(stats, "1.2.3.4");

    std::string json = buildStatsJson(stats, 3, {{"5.6.7.8", 12}});

    CHECK(jsonStructurallySane(json));
    CHECK(json.find("\\\"ile\\\"") != std::string::npos);     // tirnak kacirilmis
    CHECK(json.find("\\\\") != std::string::npos);            // ters egik cizgi kacirilmis
    CHECK(json.find("\"activeConnections\":3") != std::string::npos);
    CHECK(json.find("\"ip\":\"5.6.7.8\"") != std::string::npos);
}

// ---------------------------------------------------------------------------
int main() {
    loadSecret("/tmp/botproxy_test_secret.key");

    testGetHeaderValue();
    testSetHeader();
    testMakeResponse();
    testToLower();

    testFnv1a();
    testGetPath();
    testIsHoneypotPath();
    testIsBlockedUserAgent();
    testHeaderSuspicionScore();
    testAddRiskDescribeRisk();

    testSignedToken();
    testConstantTimeEquals();

    testIpBans();

    testConfigLoading();

    testHostnameInDomain();
    testCheckGoodBotClaim();

    testJsonEscape();
    testTimeline();
    testStripRiskSuffix();
    testBuildStatsJson();

    std::cout << g_total << " test, " << g_failures << " hata" << std::endl;
    return g_failures == 0 ? 0 : 1;
}
