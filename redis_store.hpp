#pragma once
// Redis baglantisi: IP yasaklari ve sayaclar burada tutulur, boylece
// proxy yeniden baslasa da kaybolmaz ve birden fazla proxy ayni bilgiyi paylasir.
//
// DIKKAT: Bu fonksiyonlar thread-safe DEGIL. Hepsi state.mutex kilitliyken
// (decide() icinden) cagriliyor; kilit Redis baglantisini da koruyor.
//
// Her fonksiyon Redis'e ulasamazsa "bos" (std::nullopt / false) dondurur;
// cagiran taraf o zaman bellekteki yedege doner.

#include <string>
#include <optional>
#include <utility>
#include <vector>

// Acilista bir kez cagrilir. Baglanamazsa false dondurur (proxy yine de calisir).
bool redisConnect(const std::string& host, int port);

// Su an Redis kullanilabilir mi? (istatistik sayfasi icin)
bool redisIsConnected();

// Anahtar var mi?
std::optional<bool> redisExists(const std::string& key);

// Anahtari 'seconds' saniye sonra kendiliginden silinecek sekilde yazar.
bool redisSetWithExpiry(const std::string& key, int seconds);

// Sayaci 1 artirir. Ilk artista 'seconds' sonra silinecek sekilde ayarlar.
// Yeni degeri dondurur.
std::optional<long long> redisIncrementWithExpiry(const std::string& key, int seconds);

// Sayacin degeri (yoksa 0).
std::optional<long long> redisGetNumber(const std::string& key);

// 'pattern'e uyan anahtarlari (KEYS degil, SCAN ile) ve TTL'lerini dondurur.
// En fazla 'limit' kayit. Redis'e ulasilamazsa bos deger dondurur.
std::optional<std::vector<std::pair<std::string, long long>>> redisListWithTtl(
    const std::string& pattern, int limit);

// Bir anahtari siler.
bool redisDelete(const std::string& key);