#!/usr/bin/env python3
"""Seal a file, or open one that is sealed, with the key in the environment variable ASSET_KEY (32 bytes, base64).

A repository everyone can read keeps only sealed copies of what is not for everyone: the files its workflows
take from the release `targets`, and what they publish.  The key is a secret of the repository's Actions, and
is kept by the owner elsewhere.  The file is streamed, so any size goes: ChaCha20 with a random nonce, then
HMAC-SHA256 over the whole; the layout is "KENC1", the nonce (16 bytes), the cipher text, the tag (32 bytes).

Usage: assetcrypt.py encrypt IN OUT | decrypt IN OUT | keygen
"""
import base64
import hashlib
import hmac
import os
import sys

MAGIC = b"KENC1"
CHUNK = 1 << 20


def keys():
    k = base64.b64decode(os.environ.get("ASSET_KEY", "").strip() or "AA")
    if len(k) != 32:
        sys.exit("ASSET_KEY is not set, or is not 32 bytes in base64")
    return hashlib.sha256(b"enc" + k).digest(), hashlib.sha256(b"mac" + k).digest()


def encrypt(src, dst):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
    ek, mk = keys()
    nonce = os.urandom(16)
    enc = Cipher(algorithms.ChaCha20(ek, nonce), None).encryptor()
    mac = hmac.new(mk, MAGIC + nonce, hashlib.sha256)
    with open(src, "rb") as fin, open(dst + ".part", "wb") as fout:
        fout.write(MAGIC + nonce)
        while True:
            b = fin.read(CHUNK)
            if not b:
                break
            c = enc.update(b)
            fout.write(c)
            mac.update(c)
        fout.write(mac.digest())
    os.replace(dst + ".part", dst)


def decrypt(src, dst):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
    ek, mk = keys()
    size = os.path.getsize(src)
    if size < 5 + 16 + 32:
        sys.exit("%s is not a sealed file" % src)
    with open(src, "rb") as fin, open(dst + ".part", "wb") as fout:
        head = fin.read(21)
        if head[:5] != MAGIC:
            sys.exit("%s is not a sealed file" % src)
        nonce = head[5:]
        fin.seek(size - 32)
        tag = fin.read(32)
        fin.seek(21)
        dec = Cipher(algorithms.ChaCha20(ek, nonce), None).decryptor()
        mac = hmac.new(mk, MAGIC + nonce, hashlib.sha256)
        left = size - 32 - 21
        while left > 0:
            c = fin.read(min(CHUNK, left))
            if not c:
                break
            left -= len(c)
            mac.update(c)
            fout.write(dec.update(c))
    if left or not hmac.compare_digest(mac.digest(), tag):
        os.remove(dst + ".part")
        sys.exit("wrong key, or a damaged file: %s" % src)
    os.replace(dst + ".part", dst)


def main(argv):
    if len(argv) == 2 and argv[1] == "keygen":
        print(base64.b64encode(os.urandom(32)).decode())
        return 0
    if len(argv) != 4 or argv[1] not in ("encrypt", "decrypt"):
        print(__doc__)
        return 2
    (encrypt if argv[1] == "encrypt" else decrypt)(argv[2], argv[3])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
