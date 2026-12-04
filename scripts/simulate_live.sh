#!/usr/bin/env bash
# Dashboard'u canli izlemek icin trafik uretici.
#
# Farkli loopback IP'lerinden (127.0.0.2 .. 127.0.0.15) gercekci bir trafik
# karisimi gonderir: normal kullanicilar, API-once bot, kara listedeki
# araclar, supheli header'lar, sahte Googlebot, uydurma cookie, honeypot,
# bulmaca-spam (ban tetikler), token/TLS parmak izi calinmasi, hiz limiti asimi.
#
# Kullanim: ./simulate_live.sh [url] [sure_saniye]
#   ./simulate_live.sh https://localhost:8443 1800
#
# Once: backend, Redis ve proxy calisiyor olmali. Ayrica once (bir kerelik,
# her reboot'ta tekrar gerekir):
#   sudo ifconfig lo0 alias 127.0.0.2 up   (... 127.0.0.15'e kadar)

set -u

URL="${1:-https://localhost:8443}"
DURATION="${2:-1800}"   # saniye

NORMAL_IPS=(127.0.0.10 127.0.0.11 127.0.0.12 127.0.0.13)
BOT_IPS=(127.0.0.2 127.0.0.3 127.0.0.4 127.0.0.5 127.0.0.6 127.0.0.7 127.0.0.8 127.0.0.9)

BROWSER_UA="Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0"
BROWSER_HDRS=(-H "Accept-Language: tr-TR,tr;q=0.9" -H "Accept-Encoding: gzip, deflate" -H "Sec-Fetch-Mode: navigate")

log() { printf "[%s] %s\n" "$(date '+%H:%M:%S')" "$1"; }
rand_pick() { local arr=("$@"); echo "${arr[$((RANDOM % ${#arr[@]}))]}"; }

# Bulmaca sayfasindan challenge+difficulty cikarir, FNV-1a ile cozer, token basar.
solve_puzzle() {
    local ip="$1" page challenge difficulty answer
    page=$(curl -sk --interface "$ip" -A "$BROWSER_UA" "${BROWSER_HDRS[@]}" "$URL/")
    challenge=$(echo "$page" | sed -n "s/.*const c = '\([^']*\)'.*/\1/p")
    difficulty=$(echo "$page" | grep -o "% [0-9]* !==" | grep -o "[0-9]\+")
    [ -z "$challenge" ] && return 1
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

# ---------------------------------------------------------------------------
scenario_normal_user() {
    local ip; ip=$(rand_pick "${NORMAL_IPS[@]}")
    local t; t=$(solve_puzzle "$ip") || { log "normal ($ip): bulmaca alinamadi"; return; }
    curl -sk --interface "$ip" -A "$BROWSER_UA" "${BROWSER_HDRS[@]}" -b "pass=$t" "$URL/" -o /dev/null
    curl -sk --interface "$ip" -A "$BROWSER_UA" "${BROWSER_HDRS[@]}" -b "pass=$t" "$URL/api/odds" -o /dev/null
    log "normal kullanici ($ip): sayfa + api -> gercek veri"
}

scenario_bot_api_first() {
    local ip; ip=$(rand_pick "${BOT_IPS[@]}")
    local t; t=$(solve_puzzle "$ip") || { log "api-once ($ip): bulmaca alinamadi"; return; }
    curl -sk --interface "$ip" -A "$BROWSER_UA" "${BROWSER_HDRS[@]}" -b "pass=$t" "$URL/api/odds" -o /dev/null
    log "bot ($ip): sayfa acmadan /api/odds -> sahte veri"
}

scenario_blocked_tool() {
    local ip ua
    ip=$(rand_pick "${BOT_IPS[@]}")
    ua=$(rand_pick "python-requests/2.31" "Wget/1.21" "curl/8.4.0" "Go-http-client/1.1" "Scrapy/2.11")
    curl -sk --interface "$ip" -A "$ua" "$URL/" -o /dev/null
    log "kara liste ($ip, $ua) -> 403"
}

scenario_suspicious_headers() {
    local ip ua
    ip=$(rand_pick "${BOT_IPS[@]}")
    ua=$(rand_pick "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0" "MyScraper/1.0" "Java/17.0.2" "okhttp/4.9.0")
    curl -sk --interface "$ip" -A "$ua" "$URL/" -o /dev/null
    log "supheli header ($ip, $ua) -> zor bulmaca / sahte veri"
}

scenario_fake_googlebot() {
    local ip; ip=$(rand_pick "${BOT_IPS[@]}")
    curl -sk --interface "$ip" -A "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)" "$URL/" -o /dev/null
    log "sahte Googlebot ($ip) -> ters DNS dogrulanamadi, sahte veri"
}

scenario_forged_cookie() {
    local ip; ip=$(rand_pick "${BOT_IPS[@]}")
    curl -sk --interface "$ip" -A "$BROWSER_UA" "${BROWSER_HDRS[@]}" -b "pass=deadbeef1234:1" "$URL/" -o /dev/null
    log "uydurma cookie ($ip) -> bulmaca sayfasi"
}

scenario_honeypot() {
    local ip path
    ip=$(rand_pick "${BOT_IPS[@]}")
    path=$(rand_pick "/.env" "/wp-login.php" "/.git/config" "/admin-backup")
    curl -sk --interface "$ip" -A "$BROWSER_UA" "$URL$path" -o /dev/null
    log "honeypot ($ip, $path) -> 404 + IP yasaklandi"
}

scenario_puzzle_spam() {
    local ip; ip=$(rand_pick "${BOT_IPS[@]}")
    for i in 1 2 3 4 5 6 7 8 9 10 11; do
        curl -sk --interface "$ip" -A "MassScanner/3.0" "$URL/" -o /dev/null
    done
    log "bulmaca spam ($ip) -> cok fazla istek, IP yasaklandi"
}

scenario_stolen_token() {
    local ip; ip=$(rand_pick "${BOT_IPS[@]}")
    local t; t=$(solve_puzzle "$ip") || { log "token calma ($ip): bulmaca alinamadi"; return; }
    curl -sk --interface "$ip" -A "$BROWSER_UA" "${BROWSER_HDRS[@]}" -b "pass=$t" "$URL/" -o /dev/null
    python3 -c "
import sys, ssl, urllib.request
ctx = ssl._create_unverified_context()
req = urllib.request.Request('$URL/', headers={
    'User-Agent': '$BROWSER_UA',
    'Accept-Language': 'tr-TR,tr;q=0.9',
    'Cookie': 'pass=$t',
})
try:
    urllib.request.urlopen(req, context=ctx, timeout=5).read()
except Exception:
    pass
" 2>/dev/null
    log "token calma ($ip): ayni cookie curl -> python ile -> farkli TLS parmak izi"
}

scenario_rate_abuse() {
    local ip; ip=$(rand_pick "${BOT_IPS[@]}")
    local t; t=$(solve_puzzle "$ip") || { log "hiz limiti ($ip): bulmaca alinamadi"; return; }
    for i in 1 2 3 4 5 6 7 8; do
        curl -sk --interface "$ip" -A "$BROWSER_UA" "${BROWSER_HDRS[@]}" -b "pass=$t" "$URL/" -o /dev/null
    done
    log "hiz limiti asimi ($ip): ayni token ile 8 istek -> sonrakiler sahte veri"
}

SCENARIOS=(
    scenario_normal_user scenario_normal_user scenario_normal_user
    scenario_bot_api_first
    scenario_blocked_tool
    scenario_suspicious_headers
    scenario_fake_googlebot
    scenario_forged_cookie
    scenario_honeypot
    scenario_puzzle_spam
    scenario_stolen_token
    scenario_rate_abuse
)

# ---------------------------------------------------------------------------
log "Simulasyon basladi: $URL, $DURATION saniye. Dashboard: $URL/__dashboard"
end=$(( $(date +%s) + DURATION ))
while [ "$(date +%s)" -lt "$end" ]; do
    fn=$(rand_pick "${SCENARIOS[@]}")
    "$fn"
    sleep "0.$((RANDOM % 9 + 1))$((RANDOM % 9))"
done
log "Simulasyon bitti."
