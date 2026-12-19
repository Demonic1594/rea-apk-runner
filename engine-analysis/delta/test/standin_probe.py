"""Python's TLS as the engine's, against the stand-in of the test's shim (test/driver.c runs it).

Usage: standin_probe.py PORT ROOT.pem
Connects to the stand-in on the loopback, naming the key service, and trusts ROOT.pem alone — the root as it lies in
the engine's bundle after the shim put it there. Exit 0 when the handshake stands (the stand-in's certificate is
trusted), which is all that is asked of it: what follows is no request, so that the stand-in asks no real service.
"""
import socket
import ssl
import sys


def main():
    if len(sys.argv) != 3:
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
    t.sendall(b"\x00\x01\x02\x03\r\n\r\n")                      # no HTTP: the stand-in closes the connection, and asks nothing
    t.settimeout(5)
    try:
        while t.recv(4096):
            pass
    except (ssl.SSLError, OSError):
        pass
    t.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
