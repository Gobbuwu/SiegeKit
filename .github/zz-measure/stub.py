#!/usr/bin/env python3
"""Measurement stub (error-handling audit 2026-11-29); never merged.

stub.py stall PORT LOG   accept, read, never answer (a stalled registry proxy)
stub.py target PORT LOG  answer GET/HEAD / with a small page; stall every other path
stub.py slow PORT LOG      answer / at once, every other path with 404 after 2 s
stub.py mixed PORT LOG [CERT KEY]  answer / with 200, every 5th other request
                         with 500, the rest with 404; TLS when CERT and KEY are given
Every accepted connection and request line is logged with a timestamp.
"""
import socket, ssl, sys, threading, time

mode, port, log = sys.argv[1], int(sys.argv[2]), sys.argv[3]
lock = threading.Lock()
held = []
counts = {"n": 0}

def note(msg):
    with lock, open(log, "a") as f:
        f.write(f"{time.time():.3f} {msg}\n")

def handle(c, addr):
    note(f"accept {addr[1]}")
    data = b""
    c.settimeout(None)
    try:
        while b"\r\n\r\n" not in data:
            chunk = c.recv(4096)
            if not chunk:
                return
            data += chunk
    except OSError:
        return
    line = data.split(b"\r\n", 1)[0].decode("latin-1")
    note(f"request {line}")
    parts = line.split()
    if mode in ("target", "mixed", "slow") and len(parts) >= 2 and parts[1] == "/" and parts[0] in ("GET", "HEAD"):
        body = b"<!doctype html><title>stub</title><p>stub start page</p>"
        head = f"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
        c.sendall(head + (body if parts[0] == "GET" else b""))
        c.close()
        return
    if mode == "slow":
        time.sleep(2)
        body = b"not here"
        try:
            c.sendall(f"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)
        except OSError as e:
            note(f"send-fail 404 {e} {line}")
            return
        c.close()
        note(f"answered 404 {line}")
        return
    if mode == "mixed":
        with lock:
            counts["n"] += 1
            n = counts["n"]
        status = "500 Internal Server Error" if n % 5 == 0 else "404 Not Found"
        body = b"stub"
        try:
            c.sendall(f"HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)
        except OSError as e:
            note(f"send-fail {status[:3]} {e} {line}")
            return
        c.close()
        note(f"answered {status[:3]} {line}")
        return
    held.append(c)  # never answered, never closed
    note(f"stalled {line}")

s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port))
s.listen(256)
note(f"listening {mode} {port}")
ctx = None
if len(sys.argv) > 5:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(sys.argv[4], sys.argv[5])

def serve(c, addr):
    if ctx is not None:
        try:
            c = ctx.wrap_socket(c, server_side=True)
        except (ssl.SSLError, OSError) as e:
            note(f"tls-fail {e}")
            return
    handle(c, addr)

while True:
    c, addr = s.accept()
    threading.Thread(target=serve, args=(c, addr), daemon=True).start()
