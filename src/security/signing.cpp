#include "security/signing.hpp"

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <fstream>
#include <iostream>
#include <sys/stat.h>

static std::string secret;   // ham anahtar (32 byte)

static std::string toHex(const unsigned char* data, size_t length) {
    static const char* hex = "0123456789abcdef";
    std::string out;
    for (size_t i = 0; i < length; i++) {
        out += hex[data[i] >> 4];
        out += hex[data[i] & 0x0f];
    }
    return out;
}

static std::string fromHex(const std::string& text) {
    std::string out;
    for (size_t i = 0; i + 1 < text.size(); i += 2) {
        out += (char)std::stoi(text.substr(i, 2), nullptr, 16);
    }
    return out;
}

std::string randomHex(int bytes) {
    unsigned char buffer[64];
    RAND_bytes(buffer, bytes);   // kriptografik olarak guvenli rastgelelik
    return toHex(buffer, bytes);
}

bool loadSecret(const char* path) {
    std::ifstream in(path);
    std::string hex;
    if (in >> hex && hex.size() == 64) {
        secret = fromHex(hex);
        std::cout << "Gizli anahtar yuklendi: " << path << std::endl;
        return true;
    }

    // Dosya yok: yeni anahtar uret ve kaydet
    hex = randomHex(32);
    std::ofstream out(path);
    if (!out) {
        std::cerr << "Gizli anahtar dosyasi yazilamadi: " << path << std::endl;
        return false;
    }
    out << hex << "\n";
    out.close();
    chmod(path, 0600);   // sadece sahibi okuyabilsin

    secret = fromHex(hex);
    std::cout << "Yeni gizli anahtar uretildi: " << path << std::endl;
    return true;
}

std::string hmacHex(const std::string& message) {
    unsigned char out[EVP_MAX_MD_SIZE];
    size_t length = 0;
    EVP_Q_mac(nullptr, "HMAC", nullptr, "SHA256", nullptr,
              secret.data(), secret.size(),
              (const unsigned char*)message.data(), message.size(),
              out, sizeof(out), &length);
    return toHex(out, length);
}

bool constantTimeEquals(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}