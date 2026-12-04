#include "core/config.hpp"
#include "core/network.hpp"
#include "core/handler.hpp"
#include "security/tls.hpp"
#include "security/signing.hpp"
#include "storage/redis_store.hpp"

#include <iostream>
#include <thread>
#include <csignal>
#include <unistd.h>

int main(int argc, char* argv[]) {
    // Istemci baglantiyi biz yazarken kapatirsa isletim sistemi programa SIGPIPE
    // gonderir ve varsayilan davranis programi OLDURMEKTIR. Yok sayiyoruz; o zaman
    // send/SSL_write sadece hata dondurur ve o thread sessizce biter.
    std::signal(SIGPIPE, SIG_IGN);

    // Tum thread'lerin ortak verisi. main hic bitmedigi icin
    // thread'ler calistigi surece bu nesne yasamaya devam ediyor.
    static ProxyState state;

    // Ayar dosyasi: ./proxy [dosya]  (varsayilan: proxy.conf)
    std::string configPath = argc > 1 ? argv[1] : "proxy.conf";
    std::string error;
    if (loadConfigFile(configPath, error)) {
        std::cout << "Ayarlar yuklendi: " << configPath << std::endl;
    } else {
        std::cout << "⚠️  " << error << " -> varsayilan ayarlar kullaniliyor" << std::endl;
    }
    useLatestConfig();
    watchConfigFile(configPath);

    if (config().redisEnabled) {
        if (redisConnect(config().redisHost, config().redisPort)) {
            std::cout << "Redis: " << config().redisHost << ":" << config().redisPort << std::endl;
        } else {
            std::cout << "⚠️  Redis'e baglanilamadi, yasaklar bellekte tutulacak "
                         "(5 saniyede bir yeniden denenecek)" << std::endl;
        }
    }

    if (!loadSecret(config().secretFile.c_str())) return 1;

    if (config().tlsEnabled) {
        state.tls = createTlsContext(config().certFile.c_str(), config().keyFile.c_str());
        if (!state.tls) return 1;
    }

    int serverSocket = createServerSocket(config().proxyPort);
    if (serverSocket < 0) return 1;

    std::string scheme = config().tlsEnabled ? "https" : "http";
    std::cout << "Proxy " << scheme << "://localhost:" << config().proxyPort
              << " -> backend " << config().backendPort << std::endl;
    std::cout << "Istatistikler: " << scheme << "://localhost:" << config().proxyPort << "/__stats" << std::endl;

    while (true) {
        std::string clientIp;
        int clientSocket = acceptClient(serverSocket, clientIp);
        if (clientSocket < 0) continue;

        useLatestConfig();   // max_connections degismis olabilir

        // Cok fazla esz. baglanti: yenisini hemen kapat (thread acma)
        if (state.activeConnections >= config().maxConnections) {
            close(clientSocket);
            continue;
        }

        state.activeConnections++;
        // Her baglanti icin yeni bir thread. detach: "bitince kendi temizlensin, bekleme"
        std::thread(handleClient, clientSocket, clientIp, std::ref(state)).detach();
    }

    return 0;
}