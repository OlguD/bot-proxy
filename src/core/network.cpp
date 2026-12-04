#include "core/network.hpp"
#include "core/config.hpp"
#include "http/http.hpp"
#include "security/tls.hpp"

#include <cstdio>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <openssl/ssl.h>

// recv'nin en fazla 'seconds' saniye beklemesini saglar.
// Sure dolarsa recv -1 dondurur; sonsuza kadar takilip kalmayiz.
static void setReceiveTimeout(int sock, int seconds) {
    timeval tv{};
    tv.tv_sec = seconds;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}

// send tek seferde her seyi gondermeyebilir; hepsi gidene kadar dener.
static void sendAll(int sock, const std::string& data) {
    size_t sent = 0;
    while (sent < data.size()) {
        ssize_t n = send(sock, data.data() + sent, data.size() - sent, 0);
        if (n <= 0) return;
        sent += n;
    }
}

// Baglantidan okur: HTTPS ise OpenSSL uzerinden, degilse dogrudan socket'ten.
static int connRecv(Connection& conn, char* buffer, int size) {
    if (conn.ssl) return SSL_read(conn.ssl, buffer, size);
    return recv(conn.fd, buffer, size, 0);
}

static void connSendAll(Connection& conn, const std::string& data) {
    if (!conn.ssl) {
        sendAll(conn.fd, data);
        return;
    }
    size_t sent = 0;
    while (sent < data.size()) {
        int n = SSL_write(conn.ssl, data.data() + sent, (int)(data.size() - sent));
        if (n <= 0) return;
        sent += n;
    }
}

int createServerSocket(int port) {
    int serverSocket = socket(AF_INET, SOCK_STREAM, 0);
    if (serverSocket < 0) {
        perror("socket");
        return -1;
    }

    int opt = 1;
    if (setsockopt(serverSocket, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) == -1) {
        perror("setsockopt");
        return -1;
    }

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = INADDR_ANY;
    address.sin_port = htons(port);

    if (bind(serverSocket, (struct sockaddr*)&address, sizeof(address)) == -1) {
        perror("bind");
        return -1;
    }

    if (listen(serverSocket, 5) == -1) {
        perror("listen");
        return -1;
    }

    return serverSocket;
}

int acceptClient(int serverSocket, std::string& clientIp) {
    sockaddr_in clientAddress{};
    socklen_t length = sizeof(clientAddress);

    int clientSocket = accept(serverSocket, (struct sockaddr*)&clientAddress, &length);
    if (clientSocket < 0) {
        perror("accept");
        return -1;
    }

    char ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &clientAddress.sin_addr, ip, sizeof(ip));
    clientIp = ip;

    setReceiveTimeout(clientSocket, config().clientTimeoutSec);
    return clientSocket;
}

std::string receiveRequest(Connection& conn) {
    std::string data;
    char buffer[4096];

    // 1) Header'lar bitene kadar ("\r\n\r\n" gorene kadar) oku
    size_t headerEnd;
    while ((headerEnd = data.find("\r\n\r\n")) == std::string::npos) {
        if (data.size() > config().maxHeaderSize) return "";      // header'lar cok buyuk
        int n = connRecv(conn, buffer, sizeof(buffer));
        if (n <= 0) return "";                             // kapandi, hata ya da zaman asimi
        data.append(buffer, n);
    }

    // 2) Govdenin boyutunu Content-Length'ten ogren
    size_t bodyStart = headerEnd + 4;
    size_t contentLength = 0;
    std::string lengthText = getHeaderValue(data, "Content-Length");
    if (!lengthText.empty()) {
        try {
            contentLength = std::stoul(lengthText);
        } catch (...) {
            return "";                                     // sayi degil: bozuk istek
        }
    }
    if (contentLength > config().maxBodySize) return "";

    // 3) Govdenin tamami gelene kadar oku
    while (data.size() < bodyStart + contentLength) {
        int n = connRecv(conn, buffer, sizeof(buffer));
        if (n <= 0) return "";
        data.append(buffer, n);
    }

    return data.substr(0, bodyStart + contentLength);
}

bool tlsHandshake(Connection& conn, SSL_CTX* ctx) {
    conn.ssl = SSL_new(ctx);
    SSL_set_fd(conn.ssl, conn.fd);
    captureFingerprint(conn.ssl, &conn.fingerprint);   // el sikisma sirasinda doldurulacak
    if (SSL_accept(conn.ssl) <= 0) {   // el sikisma: sertifika gonderilir, anahtarlar belirlenir
        return false;                  // (duz HTTP ile gelen, eski TLS, zaman asimi...)
    }
    return true;
}

void closeConnection(Connection& conn) {
    if (conn.ssl) {
        SSL_shutdown(conn.ssl);        // karsi tarafa "sifreli oturum bitti" bildirimi
        SSL_free(conn.ssl);
        conn.ssl = nullptr;
    }
    if (conn.fd >= 0) {
        close(conn.fd);
        conn.fd = -1;
    }
}

void sendAndClose(Connection& conn, const std::string& response) {
    connSendAll(conn, response);
    closeConnection(conn);
}

std::string forwardToBackend(const std::string& request, const std::string& clientIp) {
    int backendSocket = socket(AF_INET, SOCK_STREAM, 0);
    if (backendSocket < 0) {
        perror("backend socket");
        return "";
    }
    setReceiveTimeout(backendSocket, config().backendTimeoutSec);

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(config().backendPort);
    inet_pton(AF_INET, config().backendIp.c_str(), &address.sin_addr);

    if (connect(backendSocket, (struct sockaddr*)&address, sizeof(address)) < 0) {
        perror("backend connect");
        close(backendSocket);
        return "";
    }

    // Backend'e: "yanittan sonra baglantiyi kapat" (boylece bitisi anlariz)
    // ve "gercek istemci su IP" (yoksa backend her istegi 127.0.0.1'den sanir)
    std::string prepared = setHeader(request, "Connection", "close");
    prepared = setHeader(prepared, "X-Forwarded-For", clientIp);
    prepared = setHeader(prepared, "X-Forwarded-Proto", config().tlsEnabled ? "https" : "http");
    sendAll(backendSocket, prepared);

    std::string response;
    char buffer[4096];
    while (true) {
        int n = recv(backendSocket, buffer, sizeof(buffer), 0);
        if (n <= 0) break;   // 0: backend kapatti, <0: hata ya da zaman asimi
        response.append(buffer, n);
    }

    close(backendSocket);
    return response;
}