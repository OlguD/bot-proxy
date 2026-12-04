#pragma once
// Gizli anahtar ve HMAC imzalari.

#include <string>

// Gizli anahtari dosyadan yukler. Dosya yoksa rastgele 32 byte'lik yeni bir anahtar
// uretip dosyaya yazar. Basarisiz olursa false dondurur.
// Ayni anahtari kullanan proxy'ler birbirinin token'larini tanir.
bool loadSecret(const char* path);

// HMAC-SHA256(gizli anahtar, mesaj) -> hex string
std::string hmacHex(const std::string& message);

// Iki string'i SABIT SUREDE karsilastirir. Imza kontrolunde == kullanmiyoruz,
// cunku == ilk farkli karakterde durur ve bu sure farki imzayi tahmin etmeye yarar.
bool constantTimeEquals(const std::string& a, const std::string& b);

// Rastgele hex string (n byte -> 2n karakter)
std::string randomHex(int bytes);