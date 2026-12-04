// Test backend'i: 3000 portunda calisir, her istege
// "Hello from server: <sayi>" doner ve sayaci artirir.
// Proxy'nin arkasindaki "gercek site"nin yerine gecer.

#include <string>
#include <iostream>
#include <cstdio>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

const int PORT = 3000;

int main() {
    int serverSocket = socket(AF_INET, SOCK_STREAM, 0);
    if (serverSocket < 0) {
        perror("socket");
        return 1;
    }

    int opt = 1;
    if (setsockopt(serverSocket, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) == -1) {
        perror("setsockopt");
        return 1;
    }

    sockaddr_in serverAddress{};
    serverAddress.sin_family = AF_INET;
    serverAddress.sin_addr.s_addr = INADDR_ANY;
    serverAddress.sin_port = htons(PORT);

    if (bind(serverSocket, (struct sockaddr*)&serverAddress, sizeof(serverAddress)) == -1) {
        perror("bind");
        return 1;
    }

    if (listen(serverSocket, 5) == -1) {
        perror("listen");
        return 1;
    }

    std::cout << "Backend " << PORT << " portunda" << std::endl;

    int requestCount = 0;
    char buffer[1024];

    while (true) {
        int clientSocket = accept(serverSocket, nullptr, nullptr);
        if (clientSocket < 0) {
            perror("accept");
            continue;
        }

        int bytesReceived = recv(clientSocket, buffer, sizeof(buffer), 0);
        if (bytesReceived <= 0) {
            close(clientSocket);
            continue;
        }

        std::string request(buffer, bytesReceived);
        std::cout << "Received: " << request << std::endl;

        requestCount++;
        std::string response =
            "HTTP/1.1 200 OK\r\n"
            "\r\n"
            "Hello from server: " + std::to_string(requestCount);

        send(clientSocket, response.c_str(), response.length(), 0);
        close(clientSocket);
    }

    return 0;
}
