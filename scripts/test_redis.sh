#!/usr/bin/env bash
# Redis testi: yasaklar Redis'te mi, iki proxy yasaklari paylasiyor mu?
#
# Once: Redis, backend ve proxy (8443) calisiyor olmali.
# Script kendisi 8444'te ikinci bir proxy (B) baslatir ve sonunda kapatir.
# Kullanim: ./test_redis.sh

cd "$(dirname "$0")/.."   # proxy.conf ve ./proxy kokte; script'in nereden cagrildigina bakmaz

A="https://localhost:8443"
B="https://localhost:8444"
IP="127.0.0.1"
PREFIX="botproxy:"

BROWSER=(
    -A "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0"
    -H "Accept-Language: tr-TR,tr;q=0.9"
    -H "Accept-Encoding: gzip, deflate"
    -H "Sec-Fetch-Mode: navigate"
)

title() { echo; echo "== $1"; }

# Yanitin ne oldugunu kisaca soyler
what() {
    local body="$1"
    if [[ "$body" == *"Kontrol ediliyor"* ]]; then echo "bulmaca sayfasi (normal)"
    elif [[ "$body" == *"Not Found"* ]];     then echo "404 Not Found"
    elif [[ "$body" == Hello* ]];            then echo "$body  (yasakliysa bu SAHTE veri)"
    elif [[ -z "$body" ]];                   then echo "YANIT YOK"
    else echo "${body:0:50}"
    fi
}

clear_ip() { redis-cli del "${PREFIX}ban:$IP" "${PREFIX}chal:$IP" > /dev/null; }

# ---------------------------------------------------------------------------
title "0) Hazirlik"
if [[ "$(redis-cli ping 2>/dev/null)" != "PONG" ]]; then
    echo "   Redis calismiyor. Once: brew services start redis"
    exit 1
fi
echo "   Redis: calisiyor"
if ! curl -s -o /dev/null "$A/__stats"; then
    echo "   Proxy A ($A) calismiyor. Once: make run"
    exit 1
fi
echo "   Proxy A: calisiyor"
clear_ip
echo "   Bu IP'nin eski yasaklari temizlendi"

# ---------------------------------------------------------------------------
title "1) Honeypot -> yasak Redis'e yaziliyor mu?"
echo "   A: /.env          -> $(what "$(curl -s "${BROWSER[@]}" "$A/.env")")"
ttl=$(redis-cli ttl "${PREFIX}ban:$IP")
if [[ "$ttl" -gt 0 ]]; then
    echo "   Redis: ${PREFIX}ban:$IP var, $ttl sn sonra kendiliginden silinecek  ✅"
else
    echo "   Redis: ${PREFIX}ban:$IP YOK  ❌  (proxy.conf'ta redis_enabled = true mu?)"
fi
echo "   A: /              -> $(what "$(curl -s "${BROWSER[@]}" "$A/")")"

# ---------------------------------------------------------------------------
title "2) Ikinci proxy (B, 8444) ayni yasagi goruyor mu?"
sed 's/^proxy_port .*/proxy_port = 8444/' proxy.conf > /tmp/proxy_b.conf
./proxy /tmp/proxy_b.conf > /tmp/proxy_b.log 2>&1 &
B_PID=$!
sleep 1
echo "   B: /  (A'da yasaklanmistik)  -> $(what "$(curl -s "${BROWSER[@]}" "$B/")")"

clear_ip
echo "   (yasak Redis'ten silindi)"
echo "   B: /              -> $(what "$(curl -s "${BROWSER[@]}" "$B/")")"
echo "   A: /              -> $(what "$(curl -s "${BROWSER[@]}" "$A/")")"

# ---------------------------------------------------------------------------
title "3) Ters yon: B'de tuzaga dus, A'da kontrol et"
echo "   B: /wp-login.php  -> $(what "$(curl -s "${BROWSER[@]}" "$B/wp-login.php")")"
echo "   A: /              -> $(what "$(curl -s "${BROWSER[@]}" "$A/")")"

kill "$B_PID" 2>/dev/null
wait "$B_PID" 2>/dev/null
clear_ip

# ---------------------------------------------------------------------------
title "4) Redis'teki anahtarlar (bulmaca sayaci)"
curl -s "${BROWSER[@]}" "$A/" > /dev/null
curl -s "${BROWSER[@]}" "$A/" > /dev/null
curl -s "${BROWSER[@]}" "$A/" > /dev/null
echo "   3 bulmaca istendi."
echo "   ${PREFIX}chal:$IP = $(redis-cli get "${PREFIX}chal:$IP")  (TTL $(redis-cli ttl "${PREFIX}chal:$IP") sn)"
clear_ip

echo
echo "Bitti. IP'nin yasaklari temizlendi."
echo "Redis cokerse ne olur? -> README'deki adimlar ya da sohbetteki manuel test."