#!/usr/bin/env python3
"""The gateway's ordinary upstream web page (prototype).

The original Azazel exposed ssh and http upstream; an attacker who is
detected keeps talking to the same port and Edge's redirect hands the new
connection to the decoy instead. This is the "ordinary" side: a plain page
on port 80/8080, socket-activated, with no network of its own
(PrivateNetwork) and nothing recorded. It says nothing about the node.
"""
import os
import socket
import threading

PAGE = (b"<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Gateway</title></head>"
        b"<body><h1>Gateway</h1><p>This service is available to authorised users only.</p></body></html>")
RESPONSE = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: "
            + str(len(PAGE)).encode() + b"\r\nConnection: close\r\nServer: httpd\r\n\r\n" + PAGE)


def serve(conn: socket.socket) -> None:
    try:
        conn.settimeout(5)
        conn.recv(4096)
        conn.sendall(RESPONSE)
    except OSError:
        pass
    finally:
        conn.close()


def listen(sock: socket.socket) -> None:
    while True:
        conn, _ = sock.accept()
        threading.Thread(target=serve, args=(conn,), daemon=True).start()


def main() -> int:
    if os.environ.get("LISTEN_PID") != str(os.getpid()):
        return 2
    count = int(os.environ.get("LISTEN_FDS", "0"))
    socks = [socket.socket(fileno=3 + i) for i in range(count)]
    for s in socks[1:]:
        threading.Thread(target=listen, args=(s,), daemon=True).start()
    if socks:
        listen(socks[0])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
