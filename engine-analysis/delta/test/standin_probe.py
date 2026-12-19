"""Python's TLS as the engine's, against the stand-in of the test's shim (test/driver.c runs it).

Usage: standin_probe.py PORT ROOT.pem [PATH EXPECTED]
Connects to the stand-in on the loopback, naming the key service, and trusts ROOT.pem alone — the root as it lies in
the engine's bundle after the shim put it there. Exit 0 when the handshake stands (the stand-in's certificate is
trusted). Without PATH that is all that is asked of it: what follows is no request, so that the stand-in asks no real
service. With PATH and EXPECTED, it asks for PATH and exits 0 when the body is exactly EXPECTED (the answer a build
brings, given again: nothing is asked of any real service for it).
"""
import socket
import ssl
import sys


def main():
    if len(sys.argv) not in (3, 5):
        sys.stderr.write(__doc__)
        return 2
    port, root = int(sys.argv[1]), open(sys.argv[2]).read()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cadata=root)
    s = socket.create_connection(("127.0.0.1", port), timeout=20)
    try:
        t = ctx.wrap_socket(s, server_hostname="api.platoboost.me")
    except (ssl.SSLError, OSError) as x:
        print("the handshake did not stand: %r" % (x,))
        return 1
    t.settimeout(10)
    if len(sys.argv) == 3:
        t.sendall(b"\x00\x01\x02\x03\r\n\r\n")                  # no HTTP: the stand-in closes the connection, and asks nothing
        try:
            while t.recv(4096):
                pass
        except (ssl.SSLError, OSError):
            pass
        t.close()
        return 0
    path, expected = sys.argv[3], sys.argv[4].encode()
    t.sendall(("GET %s HTTP/1.1\r\nHost: api.platoboost.me\r\nConnection: close\r\n\r\n" % path).encode())
    data = b""
    try:
        while b"\r\n\r\n" not in data and len(data) < 65536:
            part = t.recv(4096)
            if not part:
                break
            data += part
    except (ssl.SSLError, OSError):
        pass
    head, _, body = data.partition(b"\r\n\r\n")
    length = None
    for h in head.split(b"\r\n")[1:]:
        k, _, v = h.partition(b":")
        if k.strip().lower() == b"content-length":
            length = int(v.strip())
    if length is not None:
        try:
            while len(body) < length:
                part = t.recv(4096)
                if not part:
                    break
                body += part
        except (ssl.SSLError, OSError):
            pass
        body = body[:length]
    t.close()
    if not data.startswith(b"HTTP/1.1 200"):
        print("the answer's first line: %r" % data.split(b"\r\n")[0][:60], file=sys.stderr)
        return 1
    return 0 if body == expected else 1


if __name__ == "__main__":
    sys.exit(main())
