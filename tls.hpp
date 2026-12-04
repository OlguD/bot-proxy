#pragma once
// HTTPS: OpenSSL ile TLS baglamini hazirlar.

#include <openssl/ssl.h>
#include <string>

// Sertifika ve anahtari yukleyip sunucu icin bir TLS baglami (SSL_CTX) olusturur.
// Butun baglantilar bu tek baglami paylasir. Hata olursa nullptr dondurur.
SSL_CTX* createTlsContext(const char* certFile, const char* keyFile);

// TLS el sikismasi sirasinda istemcinin parmak izini (JA3N) hesaplayip
// 'output' string'ine yazacak sekilde baglantiyi hazirlar. SSL_accept'ten ONCE cagrilmali.
void captureFingerprint(SSL* ssl, std::string* output);