#include "security/tls.hpp"
#include <openssl/err.h>
#include <openssl/evp.h>
#include <cstdio>
#include <vector>
#include <algorithm>

// ---------------------------------------------------------------------------
// TLS parmak izi (JA3N)
//
// JA3 metni:  surum,sifreler,uzantilar,egriler,nokta_formatlari
// Ornek:      771,4865-4866-4867-49195,0-5-10-11-13-16-23-43-45-51,29-23-24,0
// Sonra bu metnin MD5 hash'i alinir. Uzantilari SIRALIYORUZ (JA3N), cunku
// Chrome her baglantida sirayi rastgele karistiriyor.
// ---------------------------------------------------------------------------

// GREASE: Chrome'un listelere bilerek koydugu anlamsiz degerler (0x0a0a, 0x1a1a ...).
// Her baglantida degisirler, parmak izini bozmasinlar diye atliyoruz.
static bool isGrease(unsigned value) {
    return (value & 0x0f0f) == 0x0a0a && (value >> 8) == (value & 0xff);
}

static std::string joinNumbers(const std::vector<unsigned>& values) {
    std::string out;
    for (unsigned v : values) {
        if (!out.empty()) out += "-";
        out += std::to_string(v);
    }
    return out;
}

static std::string md5Hex(const std::string& text) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int length = 0;
    EVP_Digest(text.data(), text.size(), digest, &length, EVP_md5(), nullptr);

    static const char* hex = "0123456789abcdef";
    std::string out;
    for (unsigned int i = 0; i < length; i++) {
        out += hex[digest[i] >> 4];
        out += hex[digest[i] & 0x0f];
    }
    return out;
}

// OpenSSL, ClientHello gelince (sertifikayi gondermeden once) bu fonksiyonu cagirir.
static int clientHelloCallback(SSL* ssl, int* alert, void* arg) {
    (void)alert;
    (void)arg;
    auto* output = static_cast<std::string*>(SSL_get_app_data(ssl));
    if (!output) return SSL_CLIENT_HELLO_SUCCESS;

    // 1) Surum
    unsigned version = SSL_client_hello_get0_legacy_version(ssl);

    // 2) Sifreleme yontemleri: her biri 2 byte
    std::vector<unsigned> ciphers;
    const unsigned char* data = nullptr;
    size_t length = SSL_client_hello_get0_ciphers(ssl, &data);
    for (size_t i = 0; i + 1 < length; i += 2) {
        unsigned v = (data[i] << 8) | data[i + 1];
        if (!isGrease(v)) ciphers.push_back(v);
    }

    // 3) Uzantilar (siralanmis)
    std::vector<unsigned> extensions;
    int* ids = nullptr;
    size_t count = 0;
    if (SSL_client_hello_get1_extensions_present(ssl, &ids, &count) == 1) {
        for (size_t i = 0; i < count; i++) {
            if (!isGrease(ids[i])) extensions.push_back(ids[i]);
        }
        OPENSSL_free(ids);
    }
    std::sort(extensions.begin(), extensions.end());

    // 4) Eliptik egriler: uzanti no 10. Ilk 2 byte liste uzunlugu, sonra 2'ser byte.
    std::vector<unsigned> groups;
    if (SSL_client_hello_get0_ext(ssl, 10, &data, &length) == 1 && length >= 2) {
        for (size_t i = 2; i + 1 < length; i += 2) {
            unsigned v = (data[i] << 8) | data[i + 1];
            if (!isGrease(v)) groups.push_back(v);
        }
    }

    // 5) Nokta formatlari: uzanti no 11. Ilk byte uzunluk, sonra 1'er byte.
    std::vector<unsigned> formats;
    if (SSL_client_hello_get0_ext(ssl, 11, &data, &length) == 1 && length >= 1) {
        for (size_t i = 1; i < length; i++) formats.push_back(data[i]);
    }

    std::string ja3 = std::to_string(version) + "," + joinNumbers(ciphers) + "," +
                      joinNumbers(extensions) + "," + joinNumbers(groups) + "," +
                      joinNumbers(formats);
    *output = md5Hex(ja3);
    return SSL_CLIENT_HELLO_SUCCESS;
}

void captureFingerprint(SSL* ssl, std::string* output) {
    SSL_set_app_data(ssl, output);
}

SSL_CTX* createTlsContext(const char* certFile, const char* keyFile) {
    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) {
        ERR_print_errors_fp(stderr);
        return nullptr;
    }

    // ClientHello geldiginde parmak izini hesaplasin
    SSL_CTX_set_client_hello_cb(ctx, clientHelloCallback, nullptr);

    // Eski ve guvensiz surumleri kabul etme
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

    if (SSL_CTX_use_certificate_chain_file(ctx, certFile) <= 0) {
        std::fprintf(stderr, "Sertifika yuklenemedi: %s\n", certFile);
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return nullptr;
    }
    if (SSL_CTX_use_PrivateKey_file(ctx, keyFile, SSL_FILETYPE_PEM) <= 0) {
        std::fprintf(stderr, "Anahtar yuklenemedi: %s\n", keyFile);
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return nullptr;
    }
    if (!SSL_CTX_check_private_key(ctx)) {
        std::fprintf(stderr, "Sertifika ile anahtar birbirine uymuyor\n");
        SSL_CTX_free(ctx);
        return nullptr;
    }
    return ctx;
}