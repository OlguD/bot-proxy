#!/usr/bin/env bash
# Proxy'nin tum katmanlarini sirayla dener, sonunda istatistikleri gosterir.
# Kullanim: ./test_all.sh [url]
#
# DIKKAT: Son adim (honeypot) kendi IP'ni BAN_DURATION suresince yasaklar.
# Testten sonra normal kullanim icin ya bekle ya da proxy'yi yeniden baslat.

URL="${1:-http://localhost:8080}"

# Gercek tarayici gibi gorunen header'lar
BROWSER=(
    -A "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0"
    -H "Accept-Language: tr-TR,tr;q=0.9"
    -H "Accept-Encoding: gzip, deflate"
    -H "Sec-Fetch-Mode: navigate"
)

# Bulmaca alir, cozer, "bulmaca:cevap" yazdirir
get_token() {
    local page challenge difficulty
    page=$(curl -s "${BROWSER[@]}" "$URL/")
    challenge=$(echo "$page" | grep -o "const c = '[0-9]*'" | grep -o "[0-9]\+")
    difficulty=$(echo "$page" | grep -o "% [0-9]* !==" | grep -o "[0-9]\+")
    if [ -z "$challenge" ]; then
        echo "HATA: bulmaca alinamadi. Gelen yanit: $page" >&2
        return 1
    fi
    local answer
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

# show <aciklama> <curl argumanlari...>
show() {
    local label="$1"; shift
    local body code text
    body=$(curl -s -w "\n%{http_code}" "$@")
    code=$(echo "$body" | tail -n 1)
    text=$(echo "$body" | sed '$d' | head -c 45)
    printf "   %-28s HTTP %s  %s\n" "$label" "$code" "$text"
}

title() { echo; echo "== $1"; }

# ---------------------------------------------------------------------------
title "1) Normal kullanici: once sayfa, sonra API  (beklenen: gercek veri)"
t=$(get_token) || exit 1
show "/"          "${BROWSER[@]}" -b "pass=$t" "$URL/"
show "/api/odds"  "${BROWSER[@]}" -b "pass=$t" "$URL/api/odds"

title "2) Bot: sayfa acmadan dogrudan API  (beklenen: sahte veri)"
t=$(get_token) || exit 1
show "/api/odds"  "${BROWSER[@]}" -b "pass=$t" "$URL/api/odds"
show "/"          "${BROWSER[@]}" -b "pass=$t" "$URL/"

title "3) Bot: ayni token ile cok hizli  (beklenen: 5 gercek, sonra sahte)"
t=$(get_token) || exit 1
for i in 1 2 3 4 5 6 7; do
    show "istek $i" "${BROWSER[@]}" -b "pass=$t" "$URL/"
done

title "4) Kara listedeki araclar  (beklenen: 403)"
show "python-requests" -A "python-requests/2.31" "$URL/"
show "Wget"            -A "Wget/1.21"            "$URL/"
show "curl"                                      "$URL/"

title "5) Supheli header'lar  (beklenen: ilki sahte veri [risk 70], ikincisi zor bulmaca [risk 50])"
show "Chrome kiligi, header yok" -A "Mozilla/5.0 Chrome/120" "$URL/"
show "Bilinmeyen arac"           -A "MyScraper/1.0"          "$URL/"

title "6) Sahte / gecersiz cookie  (beklenen: bulmaca sayfasi)"
show "uydurma token"  "${BROWSER[@]}" -b "pass=123456:1" "$URL/"

title "7) Cookie baska bir araca aktarildi  (beklenen: curl'de gercek; Python'da zor bulmaca, risk 70'i gecerse sahte veri)"
t=$(get_token) || exit 1
show "curl ile (bulmacayi cozen)" "${BROWSER[@]}" -b "pass=$t" "$URL/"
py=$(python3 -c '
import sys, ssl, urllib.request
url, token = sys.argv[1], sys.argv[2]
ctx = ssl._create_unverified_context()   # sadece test icin: sertifika kontrolu yok
req = urllib.request.Request(url, headers={
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0",
    "Accept-Language": "tr-TR,tr;q=0.9",
    "Accept-Encoding": "identity",
    "Sec-Fetch-Mode": "navigate",
    "Cookie": "pass=" + token,
})
with urllib.request.urlopen(req, context=ctx) as r:
    print("HTTP", r.status, "", r.read()[:45].decode(errors="replace"))
' "$URL/" "$t" 2>&1 | tail -1)
printf "   %-28s %s\n" "ayni cookie, Python ile" "$py"

title "8) Honeypot  (beklenen: 404, sonra her sey sahte)"
show "/.env"            "${BROWSER[@]}" "$URL/.env"
show "/ (artik yasakli)" "${BROWSER[@]}" "$URL/"

# ---------------------------------------------------------------------------
title "Istatistikler ($URL/__stats)"
curl -s "$URL/__stats" \
    | sed 's#</tr>#\n#g; s#<h3>#\n\n#g; s#<p>#\n#g; s#<table>#\n#g' \
    | sed 's/<[^>]*>/  /g' \
    | grep -v "^ *$" \
    | grep -v "font-family" \
    | sed 's/^ */   /'

echo
echo "Not: IP'n su an yasakli. Normal kullanim icin proxy'yi yeniden baslat."