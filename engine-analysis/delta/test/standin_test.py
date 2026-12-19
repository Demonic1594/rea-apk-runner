#!/usr/bin/env python3
"""The test of the stand-in on a desktop (test/standin_server.c is its other half).

Python's TLS plays the engine (a client that trusts the stand-in's root alone) and the real service (a server of the
test's own, with a root of its own that the stand-in is given as "the engine's bundle"). It is checked that:
  - the engine trusts the stand-in's answer, and a client that trusts another root does not;
  - the first request of a kind reaches the real service as it came (method, path, headers, body — in chunks too), and
    its answer is kept whole, whatever its framing (a length, or chunks with a trailer);
  - every later request of that kind is answered from the recording, with the real service gone, and after a restart,
    from the file and from what a build brings;
  - a connection for another server's name, or with no name, or with no hello, is not answered;
  - the lead rule: Cloudflare's addresses on port 443 and no others; the shim's own addresses;
  - a connection that is not the key service's is passed on byte for byte (the stand-in's relay).

Usage: standin_test.py <standin_server binary> <certs.h of the test> <work dir>     (needs the cryptography package)
Exit 0 when every check holds. Nothing of a key is written: the test's key is a string of its own.
"""
import datetime
import http.client
import json
import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

OK = FAIL = 0
ROOT_PEM = ""
CURRENT = []                                                    # the stand-in under test (Server)
SERVERS = []                                                    # every stand-in the test started: they are ended with it
BIG = bytes(i % 251 for i in range(1 << 20))


def check(ok, what):
    global OK, FAIL
    if ok:
        OK += 1
        print("ok   " + what)
    else:
        FAIL += 1
        print("FAIL " + what)
        if CURRENT:
            for line in CURRENT[0].lines[-4:]:
                print("       " + line[:200])


CURRENT = []


def pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def key_pem(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def make_pair(name, ca_name, more=()):
    """A root and a leaf for `name` (and `more` names) signed by it: the leaf's PEM and key's PEM for a server, the root as a certificate"""
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    who = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, ca_name)])
    ca = (x509.CertificateBuilder().subject_name(who).issuer_name(who).public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True).sign(ca_key, hashes.SHA256()))
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])).issuer_name(who)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in (name,) + tuple(more)]), critical=False)
            .sign(ca_key, hashes.SHA256()))
    return pem(leaf) + key_pem(key), ca


STATE = {"check": 0, "config": 0, "big": 0, "keptx": 0, "hosted": 0, "query": 0, "hits": 0, "seen": []}


class Upstream(BaseHTTPRequestHandler):
    """The real service as the test makes it: it counts what it is asked, and answers in the framings TLS servers use"""
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n > 0 else b""

    def _send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _facts(self):
        return {"te": self.headers.get("Transfer-Encoding"), "cl": self.headers.get("Content-Length"), "conn": self.headers.get("Connection")}

    def do_POST(self):
        STATE["hits"] += 1
        body = self._body()
        path = self.path.split("?")[0]
        if path == "/v1/check":
            STATE["check"] += 1
            STATE["seen"].append((self.path, dict(self.headers.items()), body))
            self._send(200, json.dumps({"ok": True, "n": STATE["check"], **self._facts()}).encode(), "application/json")
        elif path == "/v1/echo":
            self._send(200, b"ECHO:" + body, "application/octet-stream")
        else:
            self._send(404, b"no such path", "text/plain")

    def do_GET(self):
        STATE["hits"] += 1
        path = self.path.split("?")[0]
        if path == "/v1/config":                                 # in chunks, with a trailer after the last chunk
            STATE["config"] += 1
            payload = json.dumps({"config": True, "n": STATE["config"]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Connection", "close")
            self.end_headers()
            for part in (payload[:5], payload[5:17], payload[17:]):
                self.wfile.write(b"%x\r\n" % len(part) + part + b"\r\n")
            self.wfile.write(b"0\r\nX-Trailer: yes\r\n\r\n")
            self.close_connection = True
        elif path == "/v1/big":
            STATE["big"] += 1
            self._send(200, BIG + bytes([STATE["big"]]), "application/octet-stream")
        elif path == "/v1/keptx":
            STATE["keptx"] += 1
            self._send(200, json.dumps({"k": STATE["keptx"]}).encode(), "application/json")
        elif path == "/v1/hosted":                              # says which host it was asked of: each name keeps its own answer
            STATE["hosted"] += 1
            self._send(200, json.dumps({"host": self.headers.get("Host"), "n": STATE["hosted"]}).encode(), "application/json")
        elif path == "/v1/query":                               # asked with a query: the path alone is kept with the answer
            STATE["query"] += 1
            self._send(200, json.dumps({"q": STATE["query"]}).encode(), "application/json")
        else:
            self._send(404, b"no such path", "text/plain")


class Engine(http.client.HTTPConnection):
    """The engine: it connects to the stand-in's port and names the key service"""

    def __init__(self, port, sni="api.platoboost.me", trust=None):
        super().__init__("127.0.0.1", port, timeout=30)
        self.sni = sni
        self.trust = trust

    def connect(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cadata=self.trust if self.trust is not None else ROOT_PEM)
        sock = socket.create_connection(("127.0.0.1", self.port), self.timeout)
        self.sock = ctx.wrap_socket(sock, server_hostname=self.sni)


class Server:
    """The stand-in under test, its output read line by line"""

    def __init__(self, binary, *args):
        self.lines = []
        self.p = subprocess.Popen([binary] + [str(a) for a in args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=1, text=True)

        def read():
            for line in self.p.stdout:
                self.lines.append(line.rstrip("\n"))

        threading.Thread(target=read, daemon=True).start()
        CURRENT[:] = [self]                                     # the stand-in under test: its last lines are told of a failed check
        SERVERS.append(self)                                    # ended with the test, however it ends
        self.port = None
        for _ in range(300):
            for line in list(self.lines):
                if line.startswith("READY "):
                    self.port = int(line.split()[1])
            if self.port or self.p.poll() is not None:
                break
            time.sleep(0.05)

    def wait(self, part, timeout=10):
        end = time.time() + timeout
        while time.time() < end:
            for line in list(self.lines):
                if part in line:
                    return line
            time.sleep(0.02)
        return None

    def count(self, part):
        return sum(1 for line in self.lines if part in line)

    def stop(self):
        if self.p.poll() is None:
            self.p.kill()
        self.p.wait()


def ask(e, method, path, body=None, headers=None):
    h = {"Host": "api.platoboost.me"}                           # as the engine's HTTP library sends it: the name it connects to
    h.update(headers or {})
    e.request(method, path, body=body, headers=h)
    r = e.getresponse()
    data = r.read()
    return r.status, dict(r.getheaders()), data


def echo_server():
    """A plain TCP server that sends back what it is given, until the other side closes"""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)

    def serve():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            while True:
                d = c.recv(65536)
                if not d:
                    break
                c.sendall(d)
            c.close()

    threading.Thread(target=serve, daemon=True).start()
    return srv, srv.getsockname()[1]


def main():
    global ROOT_PEM
    try:
        return run()
    finally:
        for s in list(SERVERS):
            s.stop()


def run():
    global ROOT_PEM
    if len(sys.argv) != 4:
        sys.stderr.write(__doc__)
        return 2
    binary, certs_h, work = sys.argv[1], sys.argv[2], os.path.abspath(sys.argv[3])
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    src = os.path.dirname(os.path.abspath(__file__))

    # ---- the real service of the test, and "the engine's bundle": its root, then the stand-in's in the place of one
    upstream_pem = os.path.join(work, "upstream.pem")
    server_pem, upstream_ca = make_pair("api.platoboost.me", "The test's upstream root", ("pb.0e.nz", "api.platoboost.cc"))
    with open(upstream_pem, "wb") as f:
        f.write(server_pem)
    up = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    upctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    upctx.load_cert_chain(upstream_pem)
    up.socket = upctx.wrap_socket(up.socket, server_side=True)
    threading.Thread(target=up.serve_forever, daemon=True).start()
    up_port = up.server_address[1]

    # ---- the stand-in's certificates, as a build makes them
    certs = os.path.join(work, "certs.h")
    subprocess.run([sys.executable, os.path.join(src, "..", "certs.py"), certs], check=True, stdout=subprocess.DEVNULL)

    # ---- the stand-in with no roots of the engine's: the real service is not to be asked then
    rootfile = os.path.join(work, "root.pem")
    rec = os.path.join(work, "standin-records")
    portfile = os.path.join(work, "port")
    empty = os.path.join(work, "empty.pem")
    open(empty, "wb").close()
    server = Server(binary, "serve", empty, up_port, rec, portfile, rootfile)
    if server.port is None:
        print("FAIL the stand-in did not start: %s" % " | ".join(server.lines))
        return 1
    with open(rootfile) as f:
        ROOT_PEM = f.read()
    check(server.wait("listening on the loopback") is not None, "the stand-in listens on the loopback (port %d)" % server.port)
    check(server.wait("0 taken from its bundle") is not None, "with no roots given, the log says there are none")
    e = Engine(server.port)
    status, head, data = ask(e, "POST", "/v1/check", body=b"{}")
    check(status == 502 and STATE["hits"] == 0 and server.wait("the real service is not asked: the engine's roots are not known here") is not None,
          "with no roots known, the real service is not asked, and the engine is told 502")
    server.stop()

    # ---- the stand-in with the engine's roots (the upstream's root among them, and the stand-in's own as a swapped-in one)
    bundle = os.path.join(work, "bundle.pem")
    with open(bundle, "wb") as f:
        f.write(b"## Bundle of CA Root Certificates of the test\n\nSome Root\n=====\n" + pem(upstream_ca) + b"\nAnother Root\n==========\n" + ROOT_PEM.encode())
    server = Server(binary, "serve", bundle, up_port, rec, portfile, rootfile)
    if server.port is None:
        print("FAIL the stand-in did not start again: %s" % " | ".join(server.lines))
        return 1
    check(server.wait("2 taken from its bundle") is not None, "the real service is to be verified with the 2 roots of the engine's bundle")
    e = Engine(server.port)
    status, head, data = ask(e, "POST", "/v1/check", body=b'{"key":"TEST-KEY-OF-THE-TEST"}', headers={"X-Test": "42", "Content-Type": "application/json"})
    got = json.loads(data.decode()) if status == 200 else {}
    check(status == 200 and got.get("ok") is True and got.get("n") == 1, "the first POST /v1/check reaches the real service and its answer comes back (status %d)" % status)
    check(e.sock is not None and e.sock.version() == "TLSv1.2", "the engine's TLS and the stand-in agreed on %s" % (e.sock.version() if e.sock else "nothing"))
    seen = STATE["seen"][0] if STATE["seen"] else None
    check(seen is not None and seen[0] == "/v1/check", "the real service saw the path as the engine sent it (%r)" % (seen[0] if seen else None))
    check(seen is not None and seen[2] == b'{"key":"TEST-KEY-OF-THE-TEST"}', "the real service saw the body as the engine sent it (%d byte(s))" % (len(seen[2]) if seen else -1))
    check(seen is not None and seen[1].get("X-Test") == "42" and seen[1].get("Content-Type") == "application/json", "the real service saw the engine's headers")
    check(seen is not None and seen[1].get("Host") == "api.platoboost.me", "the real service saw the engine's Host")
    check(got.get("conn") == "close" and got.get("te") is None and got.get("cl") is not None, "the stand-in asks the real service with the connection closed after the answer (%r)" % got)
    check(server.wait("passed on to the real service, and kept") is not None, "the log says: passed on, and kept")

    # the same connection again (the engine keeps it): answered from the recording
    status, head, data = ask(e, "POST", "/v1/check", body=b'{"key":"ANOTHER-KEY-ENTIRELY"}')
    got = json.loads(data.decode()) if status == 200 else {}
    check(status == 200 and got.get("n") == 1 and STATE["check"] == 1, "the second POST /v1/check, on the same connection, is answered from the recording (the real service was asked %d time(s))" % STATE["check"])

    # another connection, a query: the same path without it, so the recording answers
    e2 = Engine(server.port)
    status, head, data = ask(e2, "POST", "/v1/check?x=2&y=3", body=b"{}")
    got = json.loads(data.decode()) if status == 200 else {}
    check(status == 200 and got.get("n") == 1 and STATE["check"] == 1, "POST /v1/check with a query is answered from the recording too")
    check(server.wait("with a query") is not None and all("x=2" not in line for line in server.lines), "the log says there was a query, and does not hold it")

    # each name keeps its own answer to the same request
    other = Engine(server.port, sni="pb.0e.nz")
    status, head, data = ask(e2, "GET", "/v1/hosted")
    status_b, head_b, data_b = ask(other, "GET", "/v1/hosted", headers={"Host": "pb.0e.nz"})
    got, got_b = (json.loads(data.decode()) if status == 200 else {}), (json.loads(data_b.decode()) if status_b == 200 else {})
    check(got == {"host": "api.platoboost.me", "n": 1} and got_b == {"host": "pb.0e.nz", "n": 2} and STATE["hosted"] == 2,
          "the same path asked of two names reaches the real service for each (%s, %s)" % (got.get("host"), got_b.get("host")))
    status, head, data = ask(e2, "GET", "/v1/hosted")
    status_b, head_b, data_b = ask(other, "GET", "/v1/hosted", headers={"Host": "pb.0e.nz"})
    check(status == 200 and json.loads(data)["host"] == "api.platoboost.me" and status_b == 200 and json.loads(data_b)["host"] == "pb.0e.nz" and STATE["hosted"] == 2,
          "and each name is answered afterwards from its own recording (the real service was asked %d time(s))" % STATE["hosted"])

    # a request with a query of a key's shape: the answer is kept, the query is not
    status, head, data = ask(e2, "GET", "/v1/query?identifier=IDENTIFIER-OF-THE-TEST&key=KEY-OF-THE-TEST")
    check(status == 200 and STATE["query"] == 1, "a request with a query reaches the real service and its answer is kept")
    status, head, data = ask(e2, "GET", "/v1/query?identifier=ANOTHER&key=ANOTHER")
    check(status == 200 and json.loads(data)["q"] == 1 and STATE["query"] == 1, "the same path with another query is answered from the recording")
    kept_file = open(rec, "rb").read() if os.path.exists(rec) else b""
    check(b"IDENTIFIER-OF-THE-TEST" not in kept_file and b"KEY-OF-THE-TEST" not in kept_file and b"/v1/query" in kept_file and kept_file[:9] == b"STANDIN02",
          "the recordings file holds the path and the answer, and neither the query nor anything of it")

    # an answer in chunks, with a trailer: kept with its framing, and given back whole
    status, head, data = ask(e2, "GET", "/v1/config")
    got = json.loads(data.decode()) if status == 200 else {}
    check(status == 200 and got == {"config": True, "n": 1} and STATE["config"] == 1, "GET /v1/config (an answer in chunks, with a trailer) reaches the real service and comes back whole")
    status, head, data = ask(e2, "GET", "/v1/config")
    got = json.loads(data.decode()) if status == 200 else {}
    check(status == 200 and got == {"config": True, "n": 1} and STATE["config"] == 1, "the second GET /v1/config is answered from the recording, chunks and all")

    # a request in chunks: the real service gets the bytes with their length
    e3 = Engine(server.port)
    e3.request("POST", "/v1/echo", body=iter([b"ab", b"cde", b"f"]), encode_chunked=True, headers={"Content-Type": "application/octet-stream", "Host": "api.platoboost.me"})
    r = e3.getresponse()
    data = r.read()
    check(r.status == 200 and data == b"ECHO:abcdef", "a request in chunks reaches the real service with the same bytes (%r)" % data[:40])
    status, head, data = ask(e3, "POST", "/v1/echo", body=b"zz")
    check(status == 200 and data == b"ECHO:abcdef", "POST /v1/echo again is answered from the recording, whatever the body now")

    # a large body, and a large answer
    e4 = Engine(server.port)
    big_body = bytes((i * 7) % 256 for i in range(300000))
    status, head, data = ask(e4, "POST", "/v1/echo2", body=big_body, headers={"Content-Type": "application/octet-stream"})
    check(status == 404, "a large body is read whole (the real service answered 404 for a path it does not know)")
    status, head, data = ask(e4, "GET", "/v1/big")
    check(status == 200 and data == BIG + b"\x01" and STATE["big"] == 1, "a large answer (1 MiB) comes back whole from the real service")
    status, head, data = ask(e4, "GET", "/v1/big")
    check(status == 200 and data == BIG + b"\x01" and STATE["big"] == 1, "the large answer is given back whole from the recording")

    # Expect: 100-continue, and an answer that is not kept (404)
    hits = STATE["hits"]
    status, head, data = ask(e4, "POST", "/v1/nothing", body=b"x" * 100, headers={"Expect": "100-continue"})
    check(status == 404 and STATE["hits"] == hits + 1, "with Expect: 100-continue the request goes on to the real service (404, as it answers)")
    status, head, data = ask(e4, "POST", "/v1/nothing", body=b"x")
    check(status == 404 and STATE["hits"] == hits + 2, "an answer that is not a success is not kept: the real service is asked again")

    # at once: several connections, all answered
    results = []

    def one():
        try:
            c = Engine(server.port)
            s, _, d = ask(c, "POST", "/v1/check", body=b"{}")
            results.append(s == 200 and json.loads(d.decode()).get("n") == 1)
            c.close()
        except Exception as x:  # noqa: BLE001
            results.append(False)

    threads = [threading.Thread(target=one) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    check(all(results) and len(results) == 8, "eight connections at once are all answered from the recording (%d of 8)" % sum(1 for r in results if r))

    # an answer the engine refused the licence after is not kept (the shim says so when the engine takes its licence for refused)
    time.sleep(1.5)                                             # what was kept before lies outside the second the test's signal asks for
    status, head, data = ask(e4, "GET", "/v1/keptx")
    k1 = json.loads(data.decode()).get("k") if status == 200 else None
    hits = STATE["hits"]
    os.kill(server.p.pid, signal.SIGUSR1)
    time.sleep(0.2)
    status, head, data = ask(e4, "GET", "/v1/keptx")
    k2 = json.loads(data.decode()).get("k") if status == 200 else None
    check(k1 == 1 and k2 == 2 and STATE["hits"] == hits + 1 and server.wait("are not kept: the engine refused the licence after them") is not None,
          "an answer kept just before the engine refuses the licence is not kept: the real service is asked again (%s, %s)" % (k1, k2))

    # who is trusted: the stand-in's root alone
    other = Engine(server.port, trust=pem(upstream_ca).decode())
    refused = False
    try:
        ask(other, "GET", "/v1/config")
    except (ssl.SSLError, OSError):
        refused = True
    check(refused, "a client that trusts another root than the stand-in's refuses the stand-in's certificate")
    check(server.wait("the other side sent a fatal alert (bad certificate)") is not None or server.wait("the other side sent a fatal alert") is not None,
          "the stand-in saw the refusal")

    # not the key service: another name, no name, no hello
    other = Engine(server.port, sni="other.example")
    closed = False
    try:
        ask(other, "GET", "/")
    except (ssl.SSLError, OSError, http.client.HTTPException):
        closed = True
    check(closed and server.wait("for other.example: not a name the stand-in answers for") is not None, "a connection for another server's name is not answered")
    answered = [line for line in server.lines if line.endswith("): the stand-in answers")]
    check(answered and all(("for api.platoboost.me " in line) or ("for pb.0e.nz " in line) for line in answered),
          "only connections for the key service's names were answered by the stand-in (%d connection(s))" % len(answered))

    class NoName(Engine):
        def connect(self):
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.load_verify_locations(cadata=ROOT_PEM)
            sock = socket.create_connection(("127.0.0.1", self.port), self.timeout)
            self.sock = ctx.wrap_socket(sock)

    try:
        ask(NoName(server.port), "GET", "/")
        closed = False
    except (ssl.SSLError, OSError, http.client.HTTPException):
        closed = True
    check(closed and server.wait("for no name: not a name the stand-in answers for") is not None, "a connection that names no server is not answered")

    s = socket.create_connection(("127.0.0.1", server.port), timeout=10)
    s.sendall(b"NOT A HELLO\r\n\r\n")
    s.settimeout(10)
    try:
        back = s.recv(100)
    except OSError:
        back = b""
    s.close()
    check(back == b"" and server.wait("no client's hello") is not None, "a connection with no TLS hello is closed")

    # the real service gone: the recordings answer
    up.shutdown()
    up.server_close()
    time.sleep(0.2)
    e5 = Engine(server.port)
    status, head, data = ask(e5, "POST", "/v1/check", body=b"{}")
    got = json.loads(data.decode()) if status == 200 else {}
    check(status == 200 and got.get("n") == 1, "with the real service gone, the request is answered from the recording")
    status, head, data = ask(e5, "GET", "/v1/config")
    check(status == 200 and data == json.dumps({"config": True, "n": 1}).encode(), "and the answer that came in chunks is given back whole")
    status, head, data = ask(e5, "POST", "/v1/nothing", body=b"x")
    check(status == 502, "a request with no recording gets a 502 when the real service is gone")
    for _ in range(50):
        if os.path.exists(rec):
            break
        time.sleep(0.1)
    check(os.path.exists(rec) and open(rec, "rb").read(9) == b"STANDIN02", "the recordings reach their file")
    server.stop()

    # ---- again, from the file: the real service still gone
    server = Server(binary, "serve", bundle, up_port, rec, portfile, rootfile)
    if server.port is None:
        print("FAIL the stand-in did not start a third time: %s" % " | ".join(server.lines))
        return 1
    check(server.wait("recording(s) read from") is not None, "the recordings are read from their file at the start")
    e6 = Engine(server.port)
    status, head, data = ask(e6, "POST", "/v1/check", body=b"{}")
    got = json.loads(data.decode()) if status == 200 else {}
    check(status == 200 and got.get("n") == 1, "after a restart, the request is answered from the file's recording")
    server.stop()

    # ---- a file of the first form (no host, the path with its query): read as any host, and written again without the query
    v2 = open(rec, "rb").read()
    at = 13
    recs = []
    for _ in range(int.from_bytes(v2[9:13], "big")):
        hl = int.from_bytes(v2[at:at + 2], "big")
        at += 2 + hl
        m = int.from_bytes(v2[at:at + 2], "big")
        method = v2[at + 2:at + 2 + m]
        at += 2 + m
        pl = int.from_bytes(v2[at:at + 2], "big")
        path = v2[at + 2:at + 2 + pl]
        at += 2 + pl
        al = int.from_bytes(v2[at:at + 4], "big")
        at += 4
        answer = v2[at:at + al]
        at += al
        recs.append((method, path, answer))
    u16 = lambda n: n.to_bytes(2, "big")                        # noqa: E731
    query = b"?key=KEY-OF-THE-FIRST-FORM&identifier=IDENT-OF-IT"
    first = b"STANDIN01" + (len(recs)).to_bytes(4, "big") + b"".join(u16(len(m)) + m + u16(len(p) + len(query)) + p + query + len(a).to_bytes(4, "big") + a for m, p, a in recs)
    open(rec, "wb").write(first)
    server = Server(binary, "serve", bundle, up_port, rec, portfile, rootfile)
    if server.port is None:
        print("FAIL the stand-in did not start for the first form: %s" % " | ".join(server.lines))
        return 1
    check(server.wait("of the first form: written again, without the queries") is not None, "a file of the first form is read, and written again without the queries")
    again = open(rec, "rb").read()
    check(again[:9] == b"STANDIN02" and b"KEY-OF-THE-FIRST-FORM" not in again and b"IDENT-OF-IT" not in again, "and the file holds neither the query nor anything of it now")
    e8 = Engine(server.port)
    status, head, data = ask(e8, "GET", "/v1/query?identifier=X&key=Y", headers={"Host": "pb.0e.nz"})
    check(status == 200 and json.loads(data)["q"] == 1, "a recording of the first form answers for any query, and for any name")
    server.stop()

    # ---- and from what a build brings, with no file
    brought = os.path.join(work, "brought")
    shutil.copy(rec, brought)
    os.remove(rec)
    server = Server(binary, "serve", bundle, up_port, rec, portfile, rootfile, brought)
    if server.port is None:
        print("FAIL the stand-in did not start a fourth time: %s" % " | ".join(server.lines))
        return 1
    line = server.wait("the build brings ")
    check(line is not None and not line.endswith("brings 0 recording(s)"), "the build's recordings are read at the start (%s)" % (line.split("stand-in: ")[-1] if line else "nothing in the log"))
    e7 = Engine(server.port)
    status, head, data = ask(e7, "GET", "/v1/config")
    check(status == 200 and data == json.dumps({"config": True, "n": 1}).encode(), "with no file, a build's recordings answer")
    status, head, data = ask(e7, "POST", "/v1/check", body=b"{}")
    got = json.loads(data.decode()) if status == 200 else {}
    check(status == 200 and got.get("n") == 1, "and the other one too")
    server.stop()

    # ---- the lead rule
    p = subprocess.run([binary, "leads", "104.21.55.44:443", "172.67.144.133:443", "104.24.20.71:443", "[2606:4700::6815:1f2c]:443", "8.8.8.8:443", "1.1.1.1:443",
                        "162.4.84.237:443", "104.21.55.44:80", "127.0.0.1:443", "[2606:4700::6815:1f2c]:80", "141.101.64.1:443", "198.41.200.1:443"],
                       stdout=subprocess.PIPE, text=True)
    got = dict(line.rsplit(" ", 1) for line in p.stdout.split("\n") if " " in line)
    check(all(got.get(a) == "1" for a in ("104.21.55.44:443", "172.67.144.133:443", "104.24.20.71:443", "[2606:4700::6815:1f2c]:443", "141.101.64.1:443", "198.41.200.1:443")),
          "the key service's addresses (Cloudflare's ranges) are led on port 443: %s" % p.stdout.replace("\n", " "))
    check(all(got.get(a) == "0" for a in ("8.8.8.8:443", "1.1.1.1:443", "162.4.84.237:443", "104.21.55.44:80", "127.0.0.1:443", "[2606:4700::6815:1f2c]:80")),
          "other addresses, other ports, and the loopback are not led")

    # ---- the relay: a connection that is not the key service's, passed on byte for byte
    esrv, eport = echo_server()
    p = subprocess.run([binary, "relay", str(eport)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    esrv.close()
    check("RELAY OK" in p.stdout, "a led connection for another server's name is passed on to where it was going, byte for byte: %s" % p.stdout.strip().split("\n")[-1])
    check("passed on untouched" in p.stdout, "the log says it was passed on")
    check("for other.example: not a name the stand-in answers for" in p.stdout, "and that the stand-in read the server's name out of the hello (other.example)")
    check("HELLO OK" in p.stdout, "a hello of the same make for the key service's name is answered: a server's hello comes back (%s)" % [l for l in p.stdout.split("\n") if l.startswith("HELLO")][-1:])

    print("%d ok, %d failed" % (OK, FAIL))
    return 0 if not FAIL else 1


if __name__ == "__main__":
    sys.exit(main())
