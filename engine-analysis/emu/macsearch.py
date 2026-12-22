#!/usr/bin/env python3
"""macsearch.py: does a standard MAC or hash of the natural inputs give the capability block's 64 bytes (or its u64)?  Reads the
pieces of pid 6814's authorize capture on the phone; prints matches only."""
import re, json, hashlib, hmac, glob, struct, sys
PID = sys.argv[1] if len(sys.argv) > 1 else "6814"
def pieces(stem):
    P = []
    for idx in sorted(glob.glob(stem + "-*.idx")):
        d = dict(t.split("=", 1) for t in open(idx).read().split() if "=" in t)
        if "address" in d and "size" in d: P.append((int(d["address"], 16), int(d["size"], 16), idx[:-4] + ".bin"))
    P.sort(); return P
S = "capture-out/cap-%s-1-%s" % (PID, "%s")
P = pieces(S % "authorize")
def rd(a, n):
    out = b""
    while len(out) < n:
        for lo, size, f in P:
            if lo <= a + len(out) < lo + size:
                with open(f, "rb") as fh:
                    fh.seek(a + len(out) - lo); out += fh.read(min(n - len(out), size - (a + len(out) - lo)))
                break
        else: raise SystemExit("0x%x in no piece" % a)
    return out[:n]
def arr(handle):
    slot = struct.unpack("<Q", rd(handle, 8))[0]; obj = slot & 0xFFFFFFFF
    cls, lock, ln = struct.unpack("<III", rd(obj, 12)); return rd(obj + 12, ln)
cq = json.load(open(S % "authorize" + ".ctx.json")); base = int(cq["base"], 16)
lease, answer = arr(int(cq["regs"]["x2"], 16)), arr(int(cq["regs"]["x3"], 16))
lines = lease.split(b"\n"); dec = {n: bytes.fromhex(lines[i].decode()) for n, i in (("l2", 1), ("l3", 2), ("l6", 5), ("l7", 6))}
def eng(name, off, n):
    want = base + off
    for idx in sorted(glob.glob(S % name + "-data*.idx")):
        d = dict(t.split("=", 1) for t in open(idx).read().split() if "=" in t)
        a, sz = int(d["address"], 16), int(d["size"], 16)
        if a <= want and want + n <= a + sz:
            with open(idx[:-4] + ".bin", "rb") as f:
                f.seek(want - a); return f.read(n)
# the block as the BEGIN capture (18:45:43) has it: the renewal's (its lease is the one logged at 18:45:11-12)
capB = eng("begin", 0x26e7d40, 96)
if len(sys.argv) > 2 and sys.argv[2] == "emulator":
    # the block the emulator's accepted sign-in wrote (from --io-data's writes): fields known, with the sign-in's lease/answer
    fields = struct.pack("<QQQQ", 0x3277bfc2000, 0x6b29737a, 0x08f3a523056c13a07, 1)
    secret = struct.pack("<8Q", 0x7e3752c7439f2457, 0xbcddab3bf3796d21, 0xe2ca7d40cdfc79d8, 0x404b05cff8561ffe, 0x0cd09bfb1dec37bf, 0x335c6b4953bb4d9b, 0x37aa937b8068d283, 0x1df4f96701cfdcdf)
else:
    fields, secret = capB[:32], capB[32:96]
    # the renewal's lease and answer as logged
    for l in open("nokey.log", errors="replace"):
        m = re.match(r"^(\d{13}) \S+ authz: lease ([0-9a-f]+) \| signature ([0-9a-f]+)", l)
        if m and int(m.group(1)) // 1000 == struct.unpack("<Q", fields[8:16])[0] + 1:
            lease, answer = bytes.fromhex(m.group(2)), bytes.fromhex(m.group(3)); lines = lease.split(b"\n")
            dec = {n: bytes.fromhex(lines[i].decode()) for n, i in (("l2", 1), ("l3", 2), ("l6", 5), ("l7", 6))}
u64 = fields[16:24]
block160 = eng("authorize", 0x26e7c98, 160); K = block160[0x30:0x40]; N = eng("authorize", 0x26e7e00, 16)
keys = {"K": K, "K+N": K + N, "N": N, "block160": block160, "block[0:48]": block160[:48], "block[0x40:]": block160[0x40:], "block[0:0x30]": block160[:0x30], "l7": dec["l7"], "l2": dec["l2"], "l3": dec["l3"], "answer[64:]": answer[64:], "answer": answer, "answer[:64]": answer[:64], "K+answer": K + answer, "fields[:16]": fields[:16], "fields[16:]": fields[16:]}
msgs = {"fields": fields, "fields[:24]": fields[:24], "fields[:16]": fields[:16], "fields[16:]": fields[16:], "fields+lease": fields + lease, "lease": lease, "answer": answer, "answer[:64]": answer[:64], "lease+answer": lease + answer, "l2l3l6": dec["l2"] + dec["l3"] + dec["l6"], "l7": dec["l7"], "fields+l7": fields + dec["l7"], "fields+answer": fields + answer, "empty": b"", "N+fields": N + fields, "K+fields": K + fields, "N": N, "l2": dec["l2"], "l3": dec["l3"], "l6": dec["l6"], "answer[64:]+fields": answer[64:] + fields}
Hs = {"sha512": hashlib.sha512, "sha384": hashlib.sha384, "sha256": hashlib.sha256, "sha3-512": hashlib.sha3_512, "sha3-256": hashlib.sha3_256, "blake2b": hashlib.blake2b, "md5": hashlib.md5, "sha1": hashlib.sha1}
hits = tried = 0
for kn, k in keys.items():
    for mn, m in msgs.items():
        for hn, H in Hs.items():
            try: out = hmac.HMAC(k, H); out.update(m); out = out.digest()
            except Exception as ex: continue
            tried += 1
            for tn, t in (("secret", secret), ("u64", u64), ("secret[:32]", secret[:32]), ("secret[:16]", secret[:16]), ("secret[:8]", secret[:8])):
                if out[:len(t)] == t or out[-len(t):] == t:
                    print("MATCH: HMAC-%s(key=%s, msg=%s) gives %s%s" % (hn, kn, mn, tn, " (prefix)" if out[:len(t)] == t else " (suffix)")); hits += 1
        for hn, H in Hs.items():
            for cn, c in (("k+m", k + m), ("m+k", m + k), ("k", k), ("m", m)):
                out = H(c).digest(); tried += 1
                for tn, t in (("secret", secret), ("u64", u64), ("secret[:32]", secret[:32]), ("secret[:8]", secret[:8])):
                    if out[:len(t)] == t:
                        print("MATCH: %s(%s: %s, %s) gives %s" % (hn, cn, kn, mn, tn)); hits += 1
print("tried %d, matches %d (block: deadline %x time %d u64 %x count %x)" % (tried, hits, *struct.unpack("<QQQQ", fields)))
