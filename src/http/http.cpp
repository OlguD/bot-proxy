#include "http/http.hpp"
#include <algorithm>
#include <cctype>
#include <cstdio>

std::string toLower(std::string text) {
    std::transform(text.begin(), text.end(), text.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    return text;
}

// Header bolumunun bittigi yer ("\r\n\r\n"'nin basi). Yoksa mesajin sonu.
static size_t headerEnd(const std::string& message) {
    size_t end = message.find("\r\n\r\n");
    return end == std::string::npos ? message.size() : end;
}

// "name:" ile baslayan header satirinin basladigi konum. Yoksa npos.
static size_t findHeaderLine(const std::string& message, const std::string& name) {
    std::string head = toLower(message.substr(0, headerEnd(message)));
    size_t pos = head.find("\r\n" + toLower(name) + ":");
    return pos == std::string::npos ? pos : pos + 2;   // "\r\n"'yi atla
}

std::string getHeaderValue(const std::string& message, const std::string& name) {
    size_t line = findHeaderLine(message, name);
    if (line == std::string::npos) return "";

    size_t start = line + name.length() + 1;           // "name:" kismini atla
    size_t end = message.find("\r\n", start);
    std::string value = message.substr(start, end - start);

    // Bastaki ve sondaki bosluklari temizle
    size_t first = value.find_first_not_of(' ');
    size_t last = value.find_last_not_of(' ');
    if (first == std::string::npos) return "";
    return value.substr(first, last - first + 1);
}

std::string setHeader(const std::string& message, const std::string& name, const std::string& value) {
    std::string newLine = name + ": " + value;
    size_t line = findHeaderLine(message, name);

    if (line != std::string::npos) {                    // varsa satiri degistir
        size_t end = message.find("\r\n", line);
        return message.substr(0, line) + newLine + message.substr(end);
    }
    size_t end = headerEnd(message);                    // yoksa header'larin sonuna ekle
    return message.substr(0, end) + "\r\n" + newLine + message.substr(end);
}

std::string makeResponse(int status, const std::string& statusText, const std::string& body,
                         const std::string& contentType) {
    return "HTTP/1.1 " + std::to_string(status) + " " + statusText + "\r\n"
           "Content-Type: " + contentType + "\r\n"
           "Content-Length: " + std::to_string(body.length()) + "\r\n"
           "Connection: close\r\n"
           "\r\n" + body;
}

std::string getMethod(const std::string& request) {
    size_t end = request.find(' ');
    if (end == std::string::npos) return "";
    return request.substr(0, end);
}

std::string getBody(const std::string& request) {
    size_t end = request.find("\r\n\r\n");
    if (end == std::string::npos) return "";
    return request.substr(end + 4);
}

std::string jsonEscape(const std::string& text) {
    std::string out;
    for (unsigned char c : text) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out += (char)c;
                }
        }
    }
    return out;
}
