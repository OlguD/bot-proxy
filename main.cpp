#include "config.hpp"
#include "network.hpp"
#include "handler.hpp"
#include "tls.hpp"
#include "signing.hpp"

#include <iostream>
#include <thread>
#include <csignal>
#include <unistd.h>

int main() {
    // Istemci baglantiyi biz yazarken kapatirsa isletim sistemi programa SIGPIPE
    // gonderir ve varsayilan davranis programi OLDURMEKTIR. Yok sayiyoruz; o zaman
    // send/SSL_write sadece hata dondurur ve o thread sessizce biter.
    std::signal(SIGPIPE, SIG_IGN);

    // Tum thread'lerin ortak verisi. main hic bitmedigi icin
    // thread'ler calistigi surece bu nesne yasamaya devam ediyor.
    static ProxyState state;

    if (!loadSecret(SECRET_FILE)) return 1;

    if (TLS_ENABLED) {
        state.tls = createTlsContext(CERT_FILE, KEY_FILE);
        if (!state.tls) return 1;
    }

    int serverSocket = createServerSocket(PROXY_PORT);
    if (serverSocket < 0) return 1;

    std::string scheme = TLS_ENABLED ? "https" : "http";
    std::cout << "Proxy " << scheme << "://localhost:" << PROXY_PORT
              << " -> backend " << BACKEND_PORT << std::endl;
    std::cout << "Istatistikler: " << scheme << "://localhost:" << PROXY_PORT << "/__stats" << std::endl;

    while (true) {
        std::string clientIp;
        int clientSocket = acceptClient(serverSocket, clientIp);
        if (clientSocket < 0) continue;

        // Cok fazla esz. baglanti: yenisini hemen kapat (thread acma)
        if (state.activeConnections >= MAX_CONNECTIONS) {
            close(clientSocket);
            continue;
        }

        state.activeConnections++;
        // Her baglanti icin yeni bir thread. detach: "bitince kendi temizlensin, bekleme"
        std::thread(handleClient, clientSocket, clientIp, std::ref(state)).detach();
    }

    return 0;
}