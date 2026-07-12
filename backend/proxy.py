"""
SHIELD — HTTP/HTTPS Proxy Server

HOW TO USE:
1. Run: python backend/proxy.py
2. Firefox → Settings → Network Settings → Manual Proxy
   HTTP Proxy: localhost   Port: 8080
   ✅ Also use this proxy for HTTPS
3. Browse any website — traffic appears on SHIELD dashboard live

To stop: Ctrl+C in this terminal
To disable proxy: Firefox → Network Settings → No proxy
"""

import socket
import threading
import urllib.parse
import requests
from datetime import datetime

PROXY_PORT = 8080
SHIELD_API = "http://localhost:5000/api/analyze"

SKIP_HOSTS = [
    "telemetry.", "safebrowsing", "doubleclick", "adservice",
    "clients4.google", "clients2.google", "ocsp.", "crl.",
    "update.googleapis", "incoming.telemetry", "push.services.mozilla",
    "firefox.settings", "normandy.cdn", "accounts.firefox",
]

def log(msg):
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}")

def should_skip(host):
    return any(s in host.lower() for s in SKIP_HOSTS)

def send_to_shield(method, url, body, src_ip):
    try:
        requests.post(SHIELD_API, json={
            "method":  method,
            "url":     url,
            "body":    body[:1000],
            "headers": "",
            "src_ip":  src_ip or "browser-proxy",
        }, timeout=1)
    except Exception:
        pass

def shield_async(method, url, body, src_ip="browser-proxy"):
    t = threading.Thread(
        target=send_to_shield,
        args=(method, url, body, src_ip),
        daemon=True
    )
    t.start()

def recv_line(sock):
    line = b""
    while True:
        c = sock.recv(1)
        if not c or c == b"\n":
            break
        line += c
    return line.replace(b"\r", b"").decode("utf-8", errors="ignore")

def recv_headers(sock):
    headers = {}
    while True:
        line = recv_line(sock)
        if not line:
            break
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return headers

def tunnel_https(client, host, port, client_ip):
    """CONNECT tunnel for HTTPS — pipe bytes, log the connection."""
    url = f"https://{host}:{port}/"
    if not should_skip(host):
        shield_async("CONNECT", url, "", client_ip)
        log(f"HTTPS  {host}:{port} from {client_ip}")
    try:
        client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        server = socket.create_connection((host, port), timeout=10)

        def pipe(src, dst):
            try:
                while True:
                    data = src.recv(8192)
                    if not data:
                        break
                    dst.sendall(data)
            except:
                pass

        t1 = threading.Thread(target=pipe, args=(client, server), daemon=True)
        t2 = threading.Thread(target=pipe, args=(server, client), daemon=True)
        t1.start(); t2.start()
        t1.join(); t2.join()
    except Exception as e:
        log(f"Tunnel error: {e}")
    finally:
        try: client.close()
        except: pass

def handle_http(client, method, full_url, headers, body, client_ip):
    """Plain HTTP — decode URL, log to SHIELD, proxy to real server."""
    decoded = urllib.parse.unquote(full_url)

    try:
        parsed = urllib.parse.urlparse(full_url)
        host   = parsed.hostname
        port   = parsed.port or 80
        path   = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
    except Exception:
        client.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        return

    if not host:
        client.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        return

    if not should_skip(host):
        shield_async(method, decoded, body, client_ip)
        log(f"HTTP   {method} {decoded[:80]} from {client_ip}")

    try:
        server = socket.create_connection((host, port), timeout=10)
        req  = f"{method} {path} HTTP/1.0\r\n"
        req += f"Host: {host}\r\n"
        for k, v in headers.items():
            if k.lower() not in ("proxy-connection", "connection", "host"):
                req += f"{k}: {v}\r\n"
        req += "Connection: close\r\n\r\n"
        if body:
            req += body
        server.sendall(req.encode("utf-8", errors="ignore"))

        response = b""
        server.settimeout(8)
        try:
            while True:
                chunk = server.recv(8192)
                if not chunk:
                    break
                response += chunk
        except:
            pass
        server.close()
        if response:
            client.sendall(response)
        else:
            client.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
    except Exception as e:
        log(f"HTTP error: {e}")
        try: client.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
        except: pass
    finally:
        try: client.close()
        except: pass

def handle_client(client, client_ip):
    try:
        first_line = recv_line(client)
        if not first_line:
            return

        parts = first_line.split(" ")
        if len(parts) < 2:
            return

        method = parts[0].upper()
        target = parts[1]
        headers = recv_headers(client)

        body = ""
        cl = int(headers.get("content-length", 0))
        if cl > 0:
            body = client.recv(cl).decode("utf-8", errors="ignore")

        if method == "CONNECT":
            if ":" in target:
                host, port_str = target.rsplit(":", 1)
                port = int(port_str)
            else:
                host, port = target, 443
            tunnel_https(client, host, port, client_ip)
        else:
            if not target.startswith("http"):
                host = headers.get("host", "")
                target = f"http://{host}{target}"
            handle_http(client, method, target, headers, body, client_ip)

    except Exception as e:
        log(f"Client error: {e}")
    finally:
        try: client.close()
        except: pass

def run():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("", PROXY_PORT))
    server.listen(200)

    print(f"""
╔══════════════════════════════════════════════════════╗
║          🛡️  SHIELD PROXY — Port {PROXY_PORT}              ║
╠══════════════════════════════════════════════════════╣
║  Firefox → Settings → Network Settings               ║
║  Manual Proxy: localhost : 8080                      ║
║  ✅ Also use this proxy for HTTPS                    ║
║                                                      ║
║  Browse any website → traffic appears on             ║
║  SHIELD dashboard at localhost:5000                  ║
║                                                      ║
║  HTTP  = full URL logged + analyzed                  ║
║  HTTPS = connection logged (content encrypted)       ║
╚══════════════════════════════════════════════════════╝
""")

    while True:
        try:
            client_sock, addr = server.accept()
            client_ip = addr[0]
            t = threading.Thread(
                target=handle_client,
                args=(client_sock, client_ip),
                daemon=True
            )
            t.start()
        except KeyboardInterrupt:
            print("\n[SHIELD] Proxy stopped.")
            break

if __name__ == "__main__":
    run()
