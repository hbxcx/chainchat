#!/usr/bin/env python3
"""ChainChat TLS reverse proxy: adds https in front of a node that only serves http.

The node itself has no TLS, so client traffic over http is plaintext. Run this
proxy in front of the node and point clients at https://<host>:8443; the node
binary is untouched.

Usage:
    python3 tools/tls_proxy.py --listen 8443 --target 127.0.0.1:8088 \
        --cert ~/chainchat-tls/cert.pem --key ~/chainchat-tls/key.pem

Certificate:
    bash tools/tls_proxy.sh ~/chainchat-tls 192.168.1.8
    A self-signed certificate must be installed and fully trusted on the phone
    before iOS accepts it. With a real domain, use Let's Encrypt (acme.sh/caddy).
"""
from __future__ import annotations

import argparse
import http.client
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOP_HEADERS = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
               "te", "trailers", "transfer-encoding", "upgrade", "host"}


class Proxy(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    target_host = "127.0.0.1"
    target_port = 8088

    def log_message(self, fmt, *args):
        sys.stderr.write("[tls] %s %s\n" % (self.address_string(), fmt % args))

    def _proxy(self):
        body = b""
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            body = self.rfile.read(length)
        headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP_HEADERS}
        conn = http.client.HTTPConnection(self.target_host, self.target_port, timeout=60)
        try:
            conn.request(self.command, self.path, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            self.send_response(resp.status)
            for k, v in resp.getheaders():
                if k.lower() not in HOP_HEADERS and k.lower() != "content-length":
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)
        finally:
            conn.close()

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = _proxy


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", type=int, default=8443)
    ap.add_argument("--target", default="127.0.0.1:8088")
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    a = ap.parse_args()
    host, _, port = a.target.rpartition(":")
    Proxy.target_host, Proxy.target_port = host or "127.0.0.1", int(port)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(a.cert, a.key)
    srv = ThreadingHTTPServer(("0.0.0.0", a.listen), Proxy)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    print(f"[tls] https://0.0.0.0:{a.listen} -> http://{Proxy.target_host}:{Proxy.target_port}")
    srv.serve_forever()


if __name__ == "__main__":
    main()
