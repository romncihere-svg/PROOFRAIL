"""Controlled dual-stack TCP endpoint for the Kind egress-policy CI test."""

import socket
import threading


def serve(family: int, address: tuple[str, int]) -> None:
    server = socket.socket(family, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    server.bind(address)
    server.listen(32)
    while True:
        connection, _ = server.accept()
        try:
            connection.recv(1024)
            connection.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
            )
        except OSError:
            pass
        finally:
            connection.close()


threading.Thread(
    target=serve,
    args=(socket.AF_INET, ("0.0.0.0", 443)),
    daemon=True,
).start()
threading.Thread(
    target=serve,
    args=(socket.AF_INET6, ("::", 443)),
    daemon=True,
).start()
threading.Event().wait()
