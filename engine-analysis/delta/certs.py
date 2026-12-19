#!/usr/bin/env python3
"""Make the certificates of a build's stand-in, as a C header.

The stand-in is the shim's own small server for the engine's key service (standin.c): the engine's connections to
that service are led to it, and it answers. For the engine to trust it, one of the roots in the engine's own
embedded bundle is replaced by a root made for the build; the stand-in's certificate for the service's names is
signed by that root. A root is made for each build here (nothing of it is kept anywhere else): the header holds a
private key, and is made in the work directory, never committed and never printed.

Usage: certs.py OUT.h [NAME ...]        (NAME: more names for the leaf's certificate)

Needs the `cryptography` package (as tools/assetcrypt.py does).
"""
import datetime
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

# The key service's names: the four the engine was seen asking for (its trace, 19 Dec), their domains whole (a name of
# one label under each), and the domains of the service under the other endings it holds. A connection of the engine's for
# a name not among them is not answered by the stand-in: it is passed on, and said of in the log, so that the list grows.
DEFAULT_NAMES = [
    "api.platoboost.me", "pb.0e.nz", "api.platoboost.cc", "api.platoboost.app", "api.platoboost.com",
    "*.platoboost.me", "*.platoboost.cc", "*.platoboost.app", "*.platoboost.com", "*.platoboost.net", "*.platoboost.io", "*.0e.nz",
    "platoboost.me", "platoboost.cc", "platoboost.app", "platoboost.com", "platoboost.net", "platoboost.io", "0e.nz",
]
YEARS = 30


def c_bytes(name, data):
    rows = []
    for i in range(0, len(data), 16):
        rows.append("    " + ", ".join("0x%02x" % b for b in data[i:i + 16]) + ",")
    return "#define %s_LEN %d\nstatic const unsigned char %s[] = {\n%s\n};\n" % (name, len(data), name, "\n".join(rows))


def main():
    if len(sys.argv) < 2:
        sys.stderr.write(__doc__)
        return 2
    out = sys.argv[1]
    names = list(dict.fromkeys(DEFAULT_NAMES + sys.argv[2:]))
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "REA stand-in root")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365 * YEARS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
                                     encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "key service (the build's stand-in)")]))
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365 * YEARS))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
                                     encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    ca_der = ca_cert.public_bytes(serialization.Encoding.DER)
    leaf_der = leaf_cert.public_bytes(serialization.Encoding.DER)
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    d = leaf_key.private_numbers().private_value.to_bytes(32, "big")
    text = ["/* Made by certs.py: the certificates of this build's stand-in. It holds a private key: never commit it, never print it. */", ""]
    text.append(c_bytes("STANDIN_CA_DER", ca_der))
    text.append(c_bytes("STANDIN_LEAF_DER", leaf_der))
    text.append(c_bytes("STANDIN_KEY_D", d))
    text.append("/* the names the leaf is for: the stand-in answers a connection of the engine's only for one of them */")
    text.append("static const char *const STANDIN_NAMES[] = {\n" + "".join('    "%s",\n' % n for n in names) + "};\n")
    text.append("static const char STANDIN_CA_PEM[] =\n" + "\n".join('    "%s\\n"' % line.replace("\\", "\\\\").replace('"', '\\"') for line in ca_pem.splitlines()) + ";\n")
    with open(out, "w") as f:
        f.write("\n".join(text) + "\n")
    # What is said of it is its shape only.
    print("the stand-in's certificates: a root (%d bytes) and a leaf (%d bytes) for %d name(s), %d years" % (len(ca_der), len(leaf_der), len(names), YEARS))
    return 0


if __name__ == "__main__":
    sys.exit(main())
