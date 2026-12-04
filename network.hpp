#pragma once
// Socket islemleri: sunucu acmak, istek okumak, yanit gondermek, backend'e iletmek.

#include <string>
#include <openssl/ssl.h>

// Bir istemci baglantisi. ssl bos (nullptr) ise duz HTTP, doluysa HTTPS.
// Okuma/yazma fonksiyonlari ikisini de ayni sekilde idare eder;
// kodun geri kalani baglantinin sifreli olup olmadigini bilmek zorunda degil.
struct Connection {
    int fd = -1;
    SSL* ssl = nullptr;
    std::string fingerprint;   // TLS parmak izi (HTTPS degilse bos)
};

// Verilen portu dinleyen bir sunucu socket'i acar. Hata olursa -1 dondurur.
int createServerSocket(int port);

// Yeni bir baglanti kabul eder, istemcinin IP'sini clientIp'ye yazar.
// Hata olursa -1 dondurur.
int acceptClient(int serverSocket, std::string& clientIp);

// HTTPS baglantisinda TLS el sikismasini yapar. Basarisizsa false dondurur.
bool tlsHandshake(Connection& conn, SSL_CTX* ctx);

// Istemciden TAM bir HTTP istegi okur: tum header'lar ve Content-Length kadar govde.
// Hata, zaman asimi ya da sinir asimi olursa "" dondurur.
std::string receiveRequest(Connection& conn);

// Yaniti gonderir ve baglantiyi kapatir.
void sendAndClose(Connection& conn, const std::string& response);

// Baglantiyi (varsa TLS ile birlikte) kapatir.
void closeConnection(Connection& conn);

// Istegi backend'e iletir, yanitini dondurur. Hata olursa "" dondurur.
std::string forwardToBackend(const std::string& request, const std::string& clientIp);