# Gercekci test backend'i: Laravel/Nest gibi baglantiyi ACIK tutar (keep-alive).
# GET  -> "Hello from server: <sayi>"
# POST -> gelen govdenin kac byte oldugunu soyler
# Kullanim: python3 backend_keepalive.py
import http.server

count = 0

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"          # keep-alive: yanittan sonra baglantiyi kapatma

    def reply(self, text):
        body = text.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        global count
        count += 1
        print(f"GET  {self.path}  gercek IP: {self.headers.get('X-Forwarded-For')}")
        self.reply(f"Hello from server: {count}")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        data = self.rfile.read(length)
        print(f"POST {self.path}  {len(data)} byte  gercek IP: {self.headers.get('X-Forwarded-For')}")
        self.reply(f"POST aldim: {len(data)} byte")

    def log_message(self, *args):
        pass

print("Keep-alive backend 3000 portunda")
http.server.ThreadingHTTPServer(("127.0.0.1", 3000), Handler).serve_forever()
