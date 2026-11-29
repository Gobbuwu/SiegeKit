#!/usr/bin/env python3
"""Measurement stub (error-handling audit 2026-11-29); never merged.

stub.py stall PORT LOG   accept, read, never answer (a stalled registry proxy)
stub.py target PORT LOG  answer GET/HEAD / with a small page; stall every other path
Every accepted connection and request line is logged with a timestamp.
"""
import socket, sys, threading, time

mode, port, log = sys.argv[1], int(sys.argv[2]), sys.argv[3]
lock = threading.Lock()
held = []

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
    if mode == "target" and len(parts) >= 2 and parts[1] == "/" and parts[0] in ("GET", "HEAD"):
        body = b"<!doctype html><title>stub</title><p>stub start page</p>"
        head = f"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
        c.sendall(head + (body if parts[0] == "GET" else b""))
        c.close()
        return
    held.append(c)  # never answered, never closed
    note(f"stalled {line}")

s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port))
s.listen(256)
note(f"listening {mode} {port}")
while True:
    c, addr = s.accept()
    threading.Thread(target=handle, args=(c, addr), daemon=True).start()
