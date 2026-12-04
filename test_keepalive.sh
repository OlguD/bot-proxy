#!/usr/bin/env bash
# Keep-alive ve buyuk istek testi. Once: python3 backend_keepalive.py
# Kullanim: ./test_keepalive.sh [url]

URL="${1:-http://localhost:8080}"
BROWSER=(
    -A "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0"
    -H "Accept-Language: tr-TR,tr;q=0.9"
    -H "Accept-Encoding: gzip, deflate"
    -H "Sec-Fetch-Mode: navigate"
)

page=$(curl -s "${BROWSER[@]}" "$URL/")
c=$(echo "$page" | grep -o "const c = '[0-9]*'" | grep -o "[0-9]\+")
d=$(echo "$page" | grep -o "% [0-9]* !==" | grep -o "[0-9]\+")
[ -z "$c" ] && { echo "HATA: bulmaca alinamadi: $page"; exit 1; }
a=$(python3 - "$c" "$d" <<'PY'
import sys
c, d = sys.argv[1], int(sys.argv[2])
def f(s):
    h = 2166136261
    for b in s.encode():
        h ^= b; h = (h * 16777619) & 0xFFFFFFFF
    return h
n = 0
while f(c + str(n)) % d: n += 1
print(n)
PY
)
T="pass=$c:$a"

run() {   # run <aciklama> <curl argumanlari...>
    local label="$1"; shift
    local start end out
    start=$(date +%s%N)
    out=$(curl -s -m 15 "${BROWSER[@]}" -b "$T" "$@"; echo " [kod $?]")
    end=$(date +%s%N)
    printf "   %-32s %5d ms   %s\n" "$label" $(( (end - start) / 1000000 )) "$out"
}

echo "1) Keep-alive backend'e GET (eskiden takiliyordu)"
run "GET /" "$URL/"

echo "2) Buyuk cookie (1024 byte sinirini asar)"
run "GET / + 3000 byte cookie" -H "Cookie: $T; big=$(head -c 3000 /dev/zero | tr '\0' 'x')" "$URL/"

echo "3) POST istekleri (govde tamamen iletilmeli)"
run "POST 100 byte"    -X POST --data-binary "$(head -c 100   /dev/zero | tr '\0' 'a')" "$URL/api/bet"
run "POST 50.000 byte" -X POST --data-binary "$(head -c 50000 /dev/zero | tr '\0' 'a')" "$URL/api/bet"

echo
echo "Backend terminaline bak: her istegin yaninda 'gercek IP' yazmali."
