#pragma once
// Proxy'nin kendi urettigi yanitlar (backend'den gelmeyenler).

#include <string>
#include <cstdint>

std::string buildForbiddenResponse();                       // 403 + orta parmak
std::string buildNotFoundResponse();                        // 404, normal gorunumlu
std::string buildFakeResponse();                            // bota sahte veri
std::string buildBadGatewayResponse();                      // 502, backend'e ulasilamadi
std::string buildChallengePage(const std::string& token, uint32_t difficulty);   // proof-of-work sayfasi

// Panel icin: JSON govde, Content-Type ve Cache-Control: no-store ile.
std::string buildJsonResponse(const std::string& json);

std::string buildBadRequestResponse(const std::string& message);   // 400
std::string buildMethodNotAllowedResponse();                       // 405

// dashboard_file'i diskten HER ISTEKTE okur (yeniden derleme gerekmesin).
// Dosya yoksa 404 ve anlasilir bir mesaj dondurur.
std::string buildDashboardResponse(const std::string& path);