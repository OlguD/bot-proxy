#include "responses.hpp"
#include "botcheck.hpp"   // generateToken
#include "config.hpp"     // DIFFICULTY
#include "http.hpp"       // makeResponse

#include <fstream>
#include <sstream>

std::string buildForbiddenResponse() {
    return makeResponse(403, "Forbidden", "🖕");
}

std::string buildNotFoundResponse() {
    return makeResponse(404, "Not Found", "Not Found");
}

std::string buildFakeResponse() {
    return makeResponse(200, "OK", "Hello from server: " + generateToken());
}

std::string buildBadGatewayResponse() {
    return makeResponse(502, "Bad Gateway", "Backend'e ulasilamadi");
}

std::string buildChallengePage(const std::string& token, uint32_t difficulty) {
    std::string html =
        "<html><body>Kontrol ediliyor...<script>"
        "function fnv1a(s) {"
        "  let h = 2166136261;"
        "  for (let i = 0; i < s.length; i++) {"
        "    h ^= s.charCodeAt(i);"
        "    h = Math.imul(h, 16777619) >>> 0;"
        "  }"
        "  return h >>> 0;"
        "}"
        "const c = '" + token + "';"
        "let n = 0;"
        "while (fnv1a(c + n) % " + std::to_string(difficulty) + " !== 0) n++;"
        "document.cookie = 'pass=' + c + ':' + n + '; max-age=30';"
        "location.reload();"
        "</script></body></html>";
    return makeResponse(200, "OK", html, "text/html; charset=utf-8");
}

std::string buildJsonResponse(const std::string& json) {
    std::string response = makeResponse(200, "OK", json, "application/json; charset=utf-8");
    return setHeader(response, "Cache-Control", "no-store");
}

std::string buildBadRequestResponse(const std::string& message) {
    return makeResponse(400, "Bad Request", message);
}

std::string buildMethodNotAllowedResponse() {
    return makeResponse(405, "Method Not Allowed", "Method Not Allowed");
}

std::string buildDashboardResponse(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        return makeResponse(404, "Not Found", "dashboard dosyasi bulunamadi: " + path);
    }
    std::ostringstream buffer;
    buffer << file.rdbuf();
    return makeResponse(200, "OK", buffer.str(), "text/html; charset=utf-8");
}