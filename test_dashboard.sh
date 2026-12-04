#!/usr/bin/env bash
# Dashboard testi: /__dashboard, /__stats.json, /__api/unban.
#
# Once: backend, Redis ve proxy (8443) calisiyor olmali.
# Kullanim: ./test_dashboard.sh [url]

URL="${1:-https://localhost:8443}"
IP="127.0.0.1"
PREFIX="botproxy:"

title() { echo; echo "== $1"; }

clear_ip() { redis-cli del "${PREFIX}ban:$IP" "${PREFIX}chal:$IP" > /dev/null; }

clear_ip

# ---------------------------------------------------------------------------
title "1) GET /__dashboard  (beklenen: 200, text/html, <canvas iceriyor)"
response=$(curl -sk -D - -o /tmp/botproxy_dashboard.html "$URL/__dashboard")
code=$(echo "$response" | head -n 1 | grep -o '[0-9][0-9][0-9]')
content_type=$(echo "$response" | grep -i '^Content-Type:' | tr -d '\r')
has_canvas=$(grep -c '<canvas' /tmp/botproxy_dashboard.html)
echo "   HTTP $code, $content_type, <canvas gecti mi: $has_canvas"

# ---------------------------------------------------------------------------
title "2) GET /__stats.json  (beklenen: 200, gecerli JSON, timeline.passed uzunlugu 180)"
curl -sk -o /tmp/botproxy_stats.json "$URL/__stats.json"
if python3 -m json.tool < /tmp/botproxy_stats.json > /dev/null 2>&1; then
    echo "   JSON gecerli  ✅"
else
    echo "   JSON GECERSIZ  ❌"
fi
timeline_len=$(python3 -c "import json; print(len(json.load(open('/tmp/botproxy_stats.json'))['timeline']['passed']))")
echo "   timeline.passed uzunlugu: $timeline_len (beklenen 180)"

# ---------------------------------------------------------------------------
title "3) Kendini yasakla, /__stats.json'daki bans listesinde gor"
curl -sk -o /dev/null "$URL/.env"
curl -sk -o /tmp/botproxy_stats.json "$URL/__stats.json"
has_ban=$(python3 -c "
import json
data = json.load(open('/tmp/botproxy_stats.json'))
print('127.0.0.1' in [b['ip'] for b in data['bans']])
")
echo "   bans listesinde 127.0.0.1 var mi: $has_ban"

# ---------------------------------------------------------------------------
title "4) POST /__api/unban, header'siz  (beklenen: 403)"
code=$(curl -sk -o /dev/null -w "%{http_code}" -X POST "$URL/__api/unban" --data "ip=$IP")
echo "   HTTP $code"

title "5) POST /__api/unban, header'li ama ip=abc  (beklenen: 400)"
code=$(curl -sk -o /dev/null -w "%{http_code}" -X POST "$URL/__api/unban" \
    -H "X-BotProxy-Admin: 1" --data "ip=abc")
echo "   HTTP $code"

title "6) GET /__api/unban  (beklenen: 405)"
code=$(curl -sk -o /dev/null -w "%{http_code}" "$URL/__api/unban")
echo "   HTTP $code"

title "7) POST /__api/unban, header'li ve ip=127.0.0.1  (beklenen: 200, {\"ok\":true}, yasak kalkar)"
body=$(curl -sk -X POST "$URL/__api/unban" -H "X-BotProxy-Admin: 1" --data "ip=$IP")
echo "   yanit: $body"
after=$(curl -sk "$URL/" -A "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0" \
    -H "Accept-Language: tr-TR,tr;q=0.9" -H "Accept-Encoding: gzip, deflate" -H "Sec-Fetch-Mode: navigate")
if [[ "$after" == *"Kontrol ediliyor"* ]]; then
    echo "   yasak kalkti, bulmaca sayfasi geldi  ✅"
else
    echo "   beklenmeyen yanit: ${after:0:60}"
fi

# ---------------------------------------------------------------------------
title "8) XSS: User-Agent'ta <script> ve tirnak, /__stats.json yine gecerli JSON mu?"
XSS_UA='XSS"><script>alert(1)</script>'
curl -sk -o /dev/null "$URL/" -A "$XSS_UA"
curl -sk -o /tmp/botproxy_stats.json "$URL/__stats.json"
if python3 -m json.tool < /tmp/botproxy_stats.json > /dev/null 2>&1; then
    echo "   JSON hala gecerli  ✅"
else
    echo "   JSON BOZULDU  ❌"
fi
found=$(python3 -c "
import json
data = json.load(open('/tmp/botproxy_stats.json'))
ua_list = [fp['userAgent'] for fp in data['fingerprints']]
print(any('<script>' in ua for ua in ua_list))
")
echo "   payload JSON icinde (kacirilmis halde) bulundu mu: $found"

# ---------------------------------------------------------------------------
clear_ip
rm -f /tmp/botproxy_dashboard.html /tmp/botproxy_stats.json
echo
echo "Bitti. IP'nin yasaklari temizlendi."
