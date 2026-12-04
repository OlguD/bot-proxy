#pragma once
// Proxy'nin kendi urettigi yanitlar (backend'den gelmeyenler).

#include <string>
#include <cstdint>

std::string buildForbiddenResponse();                       // 403 + orta parmak
std::string buildNotFoundResponse();                        // 404, normal gorunumlu
std::string buildFakeResponse();                            // bota sahte veri
std::string buildBadGatewayResponse();                      // 502, backend'e ulasilamadi
std::string buildChallengePage(const std::string& token, uint32_t difficulty);   // proof-of-work sayfasi