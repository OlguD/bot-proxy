#!/usr/bin/env bash
# Davranis analizi testi.
# Senaryo A: bot bulmacayi cozer, sayfa acmadan dogrudan /api/odds'a gider.
# Senaryo B: gercek kullanici gibi once sayfayi acar, sonra /api/odds'a gider.
# Kullanim: ./test_behavior.sh [url]

URL="${1:-http://localhost:8080}"

# Gercek tarayici gibi gorunen header'lar (header kontrolune takilmamak icin)
HEADERS=(
    -A "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0"
    -H "Accept-Language: tr-TR,tr;q=0.9"
    -H "Accept-Encoding: gzip, deflate"
    -H "Sec-Fetch-Mode: navigate"
)

# Bulmaca alir, cozer ve "bulmaca:cevap" seklinde cookie degerini yazdirir
get_token() {
    local page challenge difficulty answer
    page=$(curl -s "${HEADERS[@]}" "$URL/")
    challenge=$(echo "$page" | grep -o "const c = '[0-9]*'" | grep -o "[0-9]\+")
    difficulty=$(echo "$page" | grep -o "% [0-9]* !==" | grep -o "[0-9]\+")
    if [ -z "$challenge" ]; then
        echo "HATA: bulmaca alinamadi. Gelen yanit: $page" >&2
        return 1
    fi
    answer=$(python3 - "$challenge" "$difficulty" <<'EOF'
import sys
c, d = sys.argv[1], int(sys.argv[2])
def fnv1a(s):
    h = 2166136261
    for b in s.encode():
        h ^= b
        h = (h * 16777619) & 0xFFFFFFFF
    return h
n = 0
while fnv1a(c + str(n)) % d != 0:
    n += 1
print(n)
EOF
)
    echo "$challenge:$answer"
}

request() {   # request <token> <yol>
    local body code text
    body=$(curl -s -w "\n%{http_code}" "${HEADERS[@]}" -b "pass=$1" "$URL$2")
    code=$(echo "$body" | tail -n 1)
    text=$(echo "$body" | sed '$d' | head -c 50)
    echo "   $2  ->  HTTP $code  $text"
}

echo "A) Bot: sayfa acmadan dogrudan API"
token=$(get_token) || exit 1
request "$token" "/api/odds"
request "$token" "/"
request "$token" "/api/odds"
echo "   (beklenen: hepsi sahte veri, cunku token API ile basladi)"

echo
echo "B) Insan: once sayfa, sonra API"
token=$(get_token) || exit 1
request "$token" "/"
request "$token" "/api/odds"
request "$token" "/api/odds"
echo "   (beklenen: hepsi gercek veri, sayac 1, 2, 3 diye artar)"
