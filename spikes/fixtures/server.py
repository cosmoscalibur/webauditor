"""Fixture server for the browser spikes. Usage: server.py PORT"""
import sys, time, json, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG = []

class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def reply(self, code, body=b"", ctype="text/html", headers=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        LOG.append({"method": self.command, "path": self.path, "ua": self.headers.get("User-Agent"),
                    "accept_language": self.headers.get("Accept-Language"),
                    "sec_ch_ua": self.headers.get("Sec-CH-UA")})
        p = self.path.split("?")[0]
        if p == "/__log":
            return self.reply(200, json.dumps(LOG).encode(), "application/json")
        if p == "/__reset":
            LOG.clear()
            return self.reply(200, b"ok")
        if p == "/ok":
            return self.reply(200, b"<html><body><h1>ok</h1></body></html>")
        if p == "/missing":
            return self.reply(404, b"<html><body>not found</body></html>")
        if p == "/forbidden":
            return self.reply(403, b"<html><body>forbidden</body></html>")
        if p == "/rate":
            return self.reply(429, b"slow down", headers={"Retry-After": "1"})
        if p == "/redir":
            return self.reply(302, b"", headers={"Location": "/redir2"})
        if p == "/redir2":
            return self.reply(301, b"", headers={"Location": "/ok"})
        if p == "/headblock":
            return self.reply(405 if self.command == "HEAD" else 200, b"<html>ok</html>")
        if p == "/slow":
            time.sleep(1.5)
            return self.reply(200, b"<html><body>slow</body></html>")
        if p == "/res":
            body = (b'<html><head><link rel="stylesheet" href="/a.css"><script src="/a.js"></script></head>'
                    b'<body><img src="/a.png"><a href="/ok">x</a></body></html>')
            return self.reply(200, body)
        if p == "/a.css":
            return self.reply(200, b"body{color:red}", "text/css")
        if p == "/a.js":
            return self.reply(200, b"window.__a=1;", "application/javascript")
        if p == "/a.png":
            return self.reply(200, b"\x89PNG\r\n\x1a\n", "image/png")
        if p == "/csp":
            body = (b'<html><body><script>window.__x=1</script>'
                    b'<img src="http://127.0.0.1:1/blocked.png"></body></html>')
            return self.reply(200, body, headers={"Content-Security-Policy": "script-src 'self'; img-src 'self'"})
        if p == "/ua":
            return self.reply(200, b"<html><body><script>document.title=navigator.userAgent</script></body></html>")
        return self.reply(404, b"nf")

if __name__ == "__main__":
    port = int(sys.argv[1])
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
