#!/usr/bin/env python3
"""Emulator for the Kawaii 1.9.1 engine's natives, built from the memory dumps of device runs.

The engine (libzstd-jni-1.5.7-6.so) unpacks itself at load; its decrypted code was dumped in
several runs (NOTES.md). This maps those images at one base, rebases the absolute pointers they
carry (each image comes from a process with its own base), replaces the engine's table of
imported functions and its JNIEnv table with stubs written in Python, answers its raw system
calls from a small virtual file system, and then runs its natives the way the Java runtime calls
them: nativeBootstrap(env, clazz), nativeInstall(env, clazz), nativeAuthorizationValid(env, clazz),
nativeBeginExecution(env, clazz, source, name), nativeQueue(env, clazz, source, name, permit, sig),
nativeAuthorize(env, clazz, lease, sig).

Validation: nativeBootstrap must accept the original APK's signing block and refuse the repack's,
as it did on the device (builds 16 and 17).

Usage:
  emu.py [options] <native> [argument ...] [<native> [argument ...] ...]
  Natives run one after another in the same process (memory kept), as in the app.
    bootstrap            nativeBootstrap
    install              nativeInstall
    valid                nativeAuthorizationValid
    begin [SOURCE]       nativeBeginExecution(source, "lab.lua")
    queue [SOURCE]       nativeQueue(source, "lab.lua", empty permit, 64 zero bytes)
    authorize LEASE SIG  nativeAuthorize(lease, sig)   (hex)
  Options: --dumps DIR  --apk PATH (what .../base.apk opens as)  --cert kawaii|debug  --trace FILE
           --max-instructions N  --timeout SECONDS  --patch OFF:WORD ...  --quiet
"""
import argparse
import bisect
import ctypes
import mmap
import os
import hashlib
import random
import re
import struct
import sys
import time

from unicorn import (Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_BLOCK, UC_HOOK_INTR,
                     UC_HOOK_MEM_UNMAPPED, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_PROT_ALL, UC_MEM_READ_UNMAPPED, UC_MEM_WRITE_UNMAPPED, UC_MEM_FETCH_UNMAPPED, UcError)
ACCESS = {UC_MEM_READ_UNMAPPED: "read", UC_MEM_WRITE_UNMAPPED: "write", UC_MEM_FETCH_UNMAPPED: "fetch", 16: "read", 17: "write", 18: "fetch"}
from unicorn import arm64_const as A

PAGE = 0x1000
ENGINE_SIZE = 0x6265000
BASE = 0x7000000000                                  # where the engine is mapped in the emulator
OLD = {"b4": 0x75e48ea000, "b6": 0x75e1f79000, "l8891": 0x6ff4eec000}   # the base of the run each image came from
STACK, STACK_SIZE = 0x5000000000, 0x800000
HEAP, HEAP_SIZE = 0x4000000000, 0x10000000           # malloc, C strings
JHEAP, JHEAP_SIZE = 0x4100000000, 0x1000000          # Java objects
IMPORTS = 0x3000000000                               # one stub address per imported function (205)
JNI = 0x3000100000                                   # one stub address per JNIEnv function
VMF = 0x3000200000                                   # the JavaVM's functions
EXITS = 0x3000300000
EXIT_CALL, EXIT_CB = EXITS, EXITS + 0x100            # "a native returned", "a callback returned"
TLS, TLS_SIZE = 0x6000000000, 0x10000
VM = 0x3000400000                                    # JavaVM* (its one pointer: the function table at VMF)
APK_PATH = "/data/app/~~m6GEpMC6zn5nd0Mq7vn3Zg==/com.roblox.client-vE7q8R65dpjUwK_9zopppA==/base.apk"
LIB_PATH = "/data/app/~~m6GEpMC6zn5nd0Mq7vn3Zg==/com.roblox.client-vE7q8R65dpjUwK_9zopppA==/lib/arm64/libzstd-jni-1.5.7-6.so"
LIB_PATH = os.environ.get("EMU_LIB_PATH", LIB_PATH)        # what dladdr answers for the engine (its own path): with another path, the emulator shows which APK path the engine derives from it

REGS = [getattr(A, "UC_ARM64_REG_X%d" % i) for i in range(31)]
SP, LR, PC = A.UC_ARM64_REG_SP, A.UC_ARM64_REG_LR, A.UC_ARM64_REG_PC
QREGS = [getattr(A, "UC_ARM64_REG_Q%d" % i) for i in range(8)]
NATIVES = {                                          # export -> offset in 1.9.1
    "bootstrap": 0x12332fc, "install": 0x122e86c, "installcrashguard": 0x122e24c, "valid": 0x1232b8c,
    "suspend": 0x1232ba4, "revoke": 0x1232c3c, "unload": 0x1233098, "begin": 0x122f428, "queue": 0x122fbf0,
    "authorize": 0x1231a58, "beginauthorization": 0x12309b4,
}
# The dumps of build 4 carry a hook over the first instruction of most natives. A stub that is intact in
# them (nativeBeginAuthorization, nativeAuthorize, nativeUnload) starts with `str xN, [sp, #-0x10]!` where
# xN is the register that then receives the token, so the hooked ones are restored accordingly.
STUB_PUSH_REG = {"bootstrap": 16, "install": 10, "installcrashguard": 10, "begin": 15, "queue": 16, "suspend": 10, "revoke": 10}
# What differs between the engine of 1.9.1 and the one of 1.9.2 (offsets from the load address; from each
# library's program headers and dynamic section).  use_profile() picks one: NATIVES, ENGINE_SIZE and P.
PROFILE = {
    "1.9.1": {
        "size": 0x6265000, "natives": NATIVES,
        "rela": [(0x6262c90, 205 * 24)], "symtab": 0x603ceec, "strtab": 0x603f844,
        "hooked_image": True, "javavm": 0x243a3e8, "memcpy": 0x1356744,
        "vmcode": (0x2451000, 0x3820000), "code": (0x8000, 0x3828000),
        "data": ((0x2210000, 0x2456000), (0x6038000, 0x6265000)),
    },
    "1.9.2": {                                           # the natives by their dynamic symbols; the relocations and the tables from its file
        "size": 0x61bd000, "natives": {
            "bootstrap": 0x123420c, "install": 0x122f7dc, "installcrashguard": 0x122f1bc, "valid": 0x1233a90,
            "suspend": 0x1233aa8, "revoke": 0x1233b44, "unload": 0x1233fa8, "begin": 0x1230398, "queue": 0x1230b60,
            "authorize": 0x12329dc, "beginauthorization": 0x1231924,
        },
        "rela": [(0x61bb044, 0x2b8), (0x61bb2fc, 0x1350)], "symtab": 0x5f94eec, "strtab": 0x5f9785c,
        "hooked_image": False, "javavm": None, "memcpy": None,        # the JavaVM slot is looked for at run time
        "vmcode": (0x2459000, 0x37d7000), "code": (0x8000, 0x37d8000),
        "data": ((0x2218000, 0x2455000), (0x5f900000, 0x61bd000)),
    },
    # 1.9.3 (12 Dec 11): the same 442 dynamic symbols; every Kawaii native and JNI_OnLoad is 64 bytes further
    # (one more stub before them), the zstd exports 0x900 further. The packed code itself was made anew: of the
    # unpacked image only 0x10e000..0xfba000 is byte for byte what it was in 1.9.2.
    "1.9.3": {
        "size": 0x60f9000, "natives": {
            "bootstrap": 0x123424c, "install": 0x122f81c, "installcrashguard": 0x122f1fc, "valid": 0x1233ad0,
            "suspend": 0x1233ae8, "revoke": 0x1233b84, "unload": 0x1233fe8, "begin": 0x12303d8, "queue": 0x1230ba0,
            "authorize": 0x1232a1c, "beginauthorization": 0x1231964,
        },
        "rela": [(0x60f708c, 0x2b8), (0x60f7344, 0x1350)], "symtab": 0x5ed0eec, "strtab": 0x5ed385c,
        "hooked_image": False, "javavm": None, "memcpy": None,
        "vmcode": (0x2459000, 0x3793000), "code": (0x8000, 0x3794000),
        "data": ((0x2218000, 0x2456000), (0x5ecc0000, 0x60f9000)),
    },
    # 1.9.4 (14 Dec 14): the same 442 dynamic symbols; every Kawaii native and JNI_OnLoad is 0xC0 further (one
    # more stub before them), the dynamic tables 0x108e00 further, the image 0x108000 bigger. The packed code
    # was made anew. (Read from the file's dynamic section and dynsym, both intact on disk; the span from the
    # capture of pid 27395: the last mapping is rw at 0x5fd8000, 0x229000 long.)
    "1.9.4": {
        "size": 0x6201000, "natives": {
            "bootstrap": 0x123430c, "install": 0x122f8dc, "installcrashguard": 0x122f2bc, "valid": 0x1233b90,
            "suspend": 0x1233ba8, "revoke": 0x1233c44, "unload": 0x12340a8, "begin": 0x1230498, "queue": 0x1230c60,
            "authorize": 0x1232adc, "beginauthorization": 0x1231a24,
        },
        "rela": [(0x61ff124, 0x2b8), (0x61ff3dc, 0x1350)], "symtab": 0x5fd8eec, "strtab": 0x5fdb85c,
        "hooked_image": False, "javavm": None, "memcpy": None,
        "vmcode": (0x2459000, 0x37f4000), "code": (0x8000, 0x37f4000),
        "data": ((0x2218000, 0x2456000), (0x5fd4000, 0x6201000)),
    },
    # 2.0.1 (20 Dec 20): another engine (60,536,400 bytes in the file; 380 exports, 194 of them JNI natives: 148
    # zstd-jni, 46 Kawaii). The packer's layout as before: code with no file content (0x249c7e0 bytes, the licence
    # natives at 0x138....), data, the VM's code with no file content (0x1e06098 bytes), the file-backed blob, data.
    # Read from the file's dynamic section and program headers, and from the dump of the load
    # (engine-kawaii201-load.dmp: lookdump.py): the VM's code begins with 0x3000 zero bytes at 0x26fd000, the cave.
    # The licence natives are about twice 1.9.4's (nativeAuthorizationValid 24 -> 948 bytes); the 2.0.0 ones are
    # the same, 16 bytes lower. A native that is intact begins with `str xN, [sp, #-0x10]!` where xN is the
    # register that then receives the token: bootstrap 6, install 23, installcrashguard ?, valid 23, suspend 10,
    # revoke 6, unload 0, begin 27, queue 26, authorize 3, beginauthorization 13.
    "2.0.1": {
        "size": 0x7ec4000, "natives": {
            "bootstrap": 0x13896b4, "install": 0x1380eec, "installcrashguard": 0x1380804, "valid": 0x1388b9c,
            "suspend": 0x1388f50, "revoke": 0x1388fec, "unload": 0x1389450, "begin": 0x138225c, "queue": 0x1382a24,
            "authorize": 0x1386adc, "beginauthorization": 0x13842a0,
        },
        "rela": [(0x7ec0f5c, 0x228), (0x7ec1184, 0x21a8)], "symtab": 0x7c65858, "strtab": 0x7c6a028,
        "hooked_image": False, "javavm": None, "memcpy": None,
        "vmcode": (0x26fd000, 0x4504000), "code": (0x8000, 0x4504000),
        "data": ((0x24a0000, 0x26fb000), (0x7c60000, 0x7ec4000)),
        "seg": (0x2550000, 0x26fb000),      # the engine's writable data, where a session's segment goes (mini/window.c W_DATA_OFF..W_DATA_END)
    },
    # 2.0.2 (23 Dec 2026): the vendor's release of that day, against 2.0.1 another engine (63,131,248 bytes in the file): the same
    # 194 JNI exports by name, every licence native 0x3a90 further and made anew (nativeAuthorize's first five words differ: the
    # same shape, other registers and constants; nativeBootstrap 1568 -> 1632 bytes), the mappings 0x82f5000 far (2.0.1:
    # 0x7ec4000). Read from the file's dynamic section and program headers, and from the capture of pid 12872
    # (/sdcard/KawaiiDebug/capture-out/engine-12872: the rw- pieces 0x2564000 and 0x2565000..0x270e000, the VM's code from
    # 0x2711000 to the file-backed blob at 0x46bc000).
    "2.0.2": {
        "size": 0x82f5000, "natives": {
            "bootstrap": 0x138d138, "install": 0x138497c, "installcrashguard": 0x1384294, "valid": 0x138c62c,
            "suspend": 0x138c9e0, "revoke": 0x138ca7c, "unload": 0x138cee0, "begin": 0x1385cec, "queue": 0x13864b4,
            "authorize": 0x138a56c, "beginauthorization": 0x1387d30,
        },
        "rela": [(0x82f26ec, 0x228), (0x82f2914, 0x2238)], "symtab": 0x8095888, "strtab": 0x809a0e8,
        "hooked_image": False, "javavm": None, "memcpy": None,
        "vmcode": (0x2711000, 0x46bc000), "code": (0x8000, 0x46bc000),
        "data": ((0x24b0000, 0x270f000), (0x8090000, 0x82f5000)),
        "seg": (0x2564000, 0x270e000),
    },
    # 2.1.0 (26 Dec 2026): read from the file's dynamic section and program headers (SYMTAB/STRTAB/GNU_HASH off its
    # intact PT_DYNAMIC - the section headers are stripped, so nm/readelf --dyn-syms see nothing), and from the
    # capture of pid 24870 (/sdcard/KawaiiDebug/capture-out/engine-24870/maps.txt): the cave is the one rwxp page
    # pair in the whole file, engine+0x2766000..0x2768000 (every other mapping is r-xp, r--p or rw-p); the VM's
    # code is that whole anonymous r-xp run, engine+0x2766000 to the ---p gap at engine+0x4739000, 0x3000 bytes
    # before the file-backed blob resumes at engine+0x473c000. (The capstone decode-ratio scan of a live dump tried
    # earlier for this boundary gave two other, wrong candidates - a dense ISA makes "looks like real AArch64" an
    # unreliable signal; the permission map from an actual capture is what the 2.0.2 entry above already used.)
    "2.1.0": {
        "size": 0x8364000, "natives": {
            "bootstrap": 0x139659c, "install": 0x138b9cc, "installcrashguard": 0x138b2e4, "valid": 0x1394600,
            "suspend": 0x1395480, "revoke": 0x1395ec4, "unload": 0x1396344, "begin": 0x138cf10, "queue": 0x138df28,
            "authorize": 0x139194c, "beginauthorization": 0x138f9c4,
        },
        "rela": [(0x8361084, 0x228), (0x83612ac, 0x2088)], "symtab": 0x8101800, "strtab": 0x8105ee0,
        "hooked_image": False, "javavm": None, "memcpy": None,
        "vmcode": (0x2766000, 0x4739000), "code": (0x8000, 0x4739000),
        "data": ((0x2595000, 0x273e000), (0x8100000, 0x8364000)),
    },
}
P = PROFILE["1.9.1"]
SEG = (0x2550000, 0x26fb000)                 # the segment of a session: P["seg"] once a profile is chosen (the engines before 2.0.1 have none)


class Tamper:
    """--tamper N:OFFSET:BIT,...: in the N-th byte-array region Java hands the native (counted in the order the native
    asks for them, from 1), flip that bit of that byte. An experiment on a decision that depends on those bytes:
    the lease and its signature that nativeAuthorize is given. A negative offset counts from the end."""

    def __init__(self, spec):
        self.only = {}
        self.spec, self.fill, self.show, self.hexy, self.but, self.hashs, self.files, self.rands, self.absol, self.n, self.done = {}, {}, {}, {}, {}, {}, {}, {}, {}, 0, []
        self.count = {}                                     # how often each region was handed over so far (a spec ending in #K is for its K-th time only)
        for part in spec.split(","):
            if part.strip():
                only = int(part.split("#")[1], 0) if "#" in part else None          # N:...#K: the K-th hand-over of the region only
                part = part.split("#")[0]
                a, b, c = part.split(":")[:3]
                if only is not None:
                    self.only[(int(a), b, c)] = only
                if b == "fill":                               # N:fill:BYTE - the whole region made of that byte
                    self.fill[int(a)] = int(c, 0)
                elif b == "hex":                              # N:hex:HEXBYTES - the region made these bytes (padded with zeros)
                    self.hexy[int(a)] = bytes.fromhex(c)
                elif b == "hexrand":                           # N:hexrand:LO:HI:SEED - the bytes LO..HI become pseudo-random hex characters
                    self.rands.setdefault(int(a), []).append((int(c, 0), int(part.split(":")[3], 0), int(part.split(":")[4], 0), True))
                elif b == "rand":                              # N:rand:LO:HI:SEED - the bytes LO..HI become pseudo-random ones
                    self.rands.setdefault(int(a), []).append((int(c, 0), int(part.split(":")[3], 0), int(part.split(":")[4], 0), False))
                elif b == "file":                              # N:file:LO:HI:PATH - the bytes LO..HI become the file's first bytes
                    self.files.setdefault(int(a), []).append((int(c, 0), int(part.split(":")[3], 0), open(part.split(":", 4)[4], "rb").read()))
                elif b == "hash":                              # N:hash:LO:HI - the bytes LO..HI are not changed; the first 16 hex of their SHA-256 is said
                    self.hashs.setdefault(int(a), []).append((int(c, 0), int(part.split(":")[3], 0)))
                elif b in ("zerobut", "randbut"):              # N:zerobut:LO:HI - all bytes zero but LO..HI (kept); N:randbut:LO:HI:SEED - all bytes
                    self.but[int(a)] = (b, int(c, 0), int(part.split(":")[3], 0), int(part.split(":")[4], 0) if b == "randbut" else 0)   # pseudo-random ones)
                elif b == "abs":                               # N:abs:LO:HI:ADDR - the bytes LO..HI become what lies at the absolute (guest) address ADDR when the region is handed over (our cells)
                    self.absol.setdefault(int(a), []).append((int(c, 0), int(part.split(":")[3], 0), int(part.split(":")[4], 0)))
                elif b == "show":                              # N:show:0 - the region as text in the log
                    self.show[int(a)] = int(c, 0)
                else:
                    self.spec.setdefault(int(a), []).append((int(b, 0), int(c, 0)))

    def apply(self, data):
        self.n += 1
        self._apply(data, self.n)
        for lo_, hi_, addr_ in self.absol.get(self.n, []):  # N:abs:LO:HI:ADDR comes last, over whatever the other kinds made of the region
            data[lo_:hi_] = bytes(READ_MEM(addr_, hi_ - lo_))
            self.done.append("tamper: byte-array region %d: the bytes %d..%d are what lies at 0x%x (sha256 %s..)" % (self.n, lo_, hi_, addr_, hashlib.sha256(bytes(data[lo_:hi_])).hexdigest()[:16]))

    def _apply(self, data, n_hand):
        self.count[n_hand] = self.count.get(n_hand, 0) + 1
        if any(k[0] == self.n and v != self.count[self.n] for k, v in getattr(self, "only", {}).items()):
            self.done.append("tamper: byte-array region %d: left as it is (the changes asked for are for its other hand-overs)" % self.n)
            return
        if self.n in self.show:
            t = bytes(data[:self.show[self.n]])
            self.done.append("tamper: byte-array region %d (%d byte(s)): as text %r" % (self.n, len(data), t.decode("latin1")[:self.show[self.n]]))
            self.done.append("tamper: byte-array region %d: as hex %s" % (self.n, t.hex()))
            return
        if self.n in self.fill:
            data[:] = bytes([self.fill[self.n]]) * len(data)
            self.done.append("tamper: byte-array region %d (%d byte(s)) filled with 0x%02x" % (self.n, len(data), self.fill[self.n]))
            return
        for lo_, hi_, seed_, hex_ in self.rands.get(self.n, []):
            new = random.Random(seed_).randbytes(hi_ - lo_)
            if hex_:
                new = bytes(b"0123456789abcdef"[b & 15] for b in new)
            data[lo_:hi_] = new
            self.done.append("tamper: byte-array region %d: the bytes %d..%d are pseudo-random (%shex, seed %d)" % (self.n, lo_, hi_, "" if hex_ else "not ", seed_))
        for lo_, hi_, fb_ in self.files.get(self.n, []):
            data[lo_:hi_] = fb_[:hi_ - lo_]
            self.done.append("tamper: byte-array region %d: the bytes %d..%d are a file's (%d byte(s) put)" % (self.n, lo_, hi_, min(hi_ - lo_, len(fb_))))
        for lo_, hi_ in self.hashs.get(self.n, []):
            self.done.append("tamper: byte-array region %d: the bytes %d..%d: sha256 %s.. (%d byte(s))" % (self.n, lo_, hi_, hashlib.sha256(bytes(data[lo_:hi_])).hexdigest()[:16], min(hi_, len(data)) - lo_))
        if self.n in self.but:
            kind, lo, hi, seed = self.but[self.n]
            new = bytearray(len(data))
            if kind == "randbut":
                random_ = random.Random(seed)
                new[:] = random_.randbytes(len(data))
            new[lo:hi] = data[lo:hi]
            data[:] = bytes(new)
            self.done.append("tamper: byte-array region %d (%d byte(s)): %s outside the bytes %d..%d, which are kept" % (self.n, len(data), "zeros" if kind == "zerobut" else "random bytes", lo, hi))
            return
        if self.n in self.hexy:
            data[:] = self.hexy[self.n][:len(data)].ljust(len(data), b"\x00")
            self.done.append("tamper: byte-array region %d (%d byte(s)) made the %d byte(s) given" % (self.n, len(data), min(len(data), len(self.hexy[self.n]))))
            return
        for off, bit in self.spec.get(self.n, []):
            data[off % len(data)] ^= 1 << bit
            self.done.append("tamper: byte-array region %d (%d byte(s)): byte %d, bit %d flipped" % (self.n, len(data), off, bit))


TAMPER = None
READ_MEM = None                                          # set by ctx.py: uc.mem_read, for the "abs" kind


def use_tamper(spec):
    """--tamper: the byte-array regions Java hands the native are changed on the way"""
    global TAMPER
    TAMPER = Tamper(spec) if spec else None


def use_profile(name):
    """the constants of one engine version: NATIVES, ENGINE_SIZE and P (the callers read them as this module's globals)"""
    global NATIVES, ENGINE_SIZE, P, SEG
    P = PROFILE[name]
    NATIVES = P["natives"]
    ENGINE_SIZE = P["size"]
    SEG = P.get("seg", (0x2550000, 0x26fb000))


def image_extent(dumps):
    """how far the engine's image reaches: the end of its last mapping (dump-b4/zstd.<offset>.<perms>.<size>.bin)"""
    end = 0
    d = os.path.join(dumps, "dump-b4")
    if os.path.isdir(d):
        for f in os.listdir(d):
            q = f.split(".")
            if f.startswith("zstd.") and f.endswith(".bin") and len(q) >= 5:
                try:
                    end = max(end, int(q[1], 16) + int(q[3], 16))
                except ValueError:
                    pass
    return (end + PAGE - 1) & ~(PAGE - 1)


JNI_NAMES = {4: "GetVersion", 6: "FindClass", 15: "ExceptionOccurred", 16: "ExceptionDescribe", 17: "ExceptionClear",
             19: "PushLocalFrame", 20: "PopLocalFrame", 21: "NewGlobalRef", 22: "DeleteGlobalRef", 23: "DeleteLocalRef",
             31: "GetObjectClass", 32: "IsInstanceOf", 33: "GetMethodID", 34: "CallObjectMethod", 35: "CallObjectMethodV",
             36: "CallObjectMethodA", 38: "CallBooleanMethodV", 39: "CallBooleanMethodA", 49: "CallIntMethodV",
             52: "CallLongMethodV", 62: "CallVoidMethodV", 64: "CallNonvirtualObjectMethod", 94: "GetFieldID", 95: "GetObjectField",
             100: "GetIntField", 113: "GetStaticMethodID", 114: "CallStaticObjectMethod", 115: "CallStaticObjectMethodV",
             116: "CallStaticObjectMethodA", 117: "CallStaticBooleanMethod", 118: "CallStaticBooleanMethodV",
             119: "CallStaticBooleanMethodA", 144: "GetStaticFieldID", 145: "GetStaticObjectField", 150: "GetStaticIntField",
             163: "NewString", 164: "GetStringLength", 165: "GetStringChars", 166: "ReleaseStringChars", 167: "NewStringUTF",
             168: "GetStringUTFLength", 169: "GetStringUTFChars", 170: "ReleaseStringUTFChars", 171: "GetArrayLength",
             172: "NewObjectArray", 173: "GetObjectArrayElement", 174: "SetObjectArrayElement", 175: "NewBooleanArray",
             176: "NewByteArray", 184: "GetByteArrayElements", 192: "ReleaseByteArrayElements", 200: "GetByteArrayRegion",
             208: "SetByteArrayRegion", 219: "GetJavaVM", 220: "GetStringRegion", 221: "GetStringUTFRegion", 228: "ExceptionCheck",
             229: "NewDirectByteBuffer", 230: "GetDirectBufferAddress", 231: "GetDirectBufferCapacity", 232: "GetObjectRefType"}


def log(*a):
    print(*a, file=sys.stderr, flush=True)


def elog(msg):
    """a line for the operator that --no-io cannot silence (it sends stderr to /dev/null): EMU_DEBUG_FILE, a file appended to"""
    if os.environ.get("EMU_DEBUG_FILE"):
        with open(os.environ["EMU_DEBUG_FILE"], "a") as f_:
            f_.write(msg + "\n")


class Stop(Exception):
    pass


def s64(v):
    return v - (1 << 64) if v >= (1 << 63) else v


class CallLog(list):
    """the calls (imports, system calls, Java calls) in their order, each with the instruction count it was made at
    (callsat: two runs whose calls differ tell between which two calls their paths part)"""
    def __init__(self, owner):
        list.__init__(self)
        self.owner = owner
        self.at = []

    def append(self, item):
        list.append(self, item)
        self.at.append(self.owner.icount)

class Emu:
    def __init__(self, o):
        self.o = o
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.trace = None
        self.trace_on = False
        self.icount = 0
        self.nblocks = 0                                  # the blocks run so far (the count ctx.py reports)
        self.blocklog = []
        self.heap = HEAP
        self.jheap = JHEAP
        self.jobj = {}
        self.next_handle = 0x110000
        self.cptr = {}
        self.imports = {}
        self.calls = CallLog(self)
        self.max_calls = int(getattr(self.o, "max_calls", 0) or 0)   # --max-calls: a run that turns on a call (a loop with an import or a system call in it) ends here
        self.last_calls = []                                        # the last 40 calls with where they came from (pc relative to the engine)
        self.newstrings = []
        self.lines = []                        # the engine's log lines
        self.fds = {}
        self.next_fd = 100
        self.once = {}
        self.tlsvals = {}
        self.cb = []
        self.chain = []
        self.stopped = None
        self.mmnext = 0x70000000000
        self.unknown = set()
        self.lazy = []                        # (start, end, file): memory saved in pieces, mapped and filled a window at a time when first touched
        self.lazybuf = {}                     # window start -> (its memory, the host address of it, its size): one memory under every address
        self.zerorange = []                   # (start, end) of the mappings a capture looked at: a page of them it did not write was not in memory
        self.envtable = 0                     # the JNIEnv's table of this emulator: a captured JNIEnv gets it, so its calls are answered here
        self.realobj = bool(getattr(o, "real_objects", False))   # a capture: the objects are the phone's, in the saved memory
        self.gotstubs = []                   # (offset of an import's slot, the stub put there): to put back over a captured data piece
        self.got_slots = []                  # (offset of the slot, the name, the stub): with --real-got a slot may hold an address the engine's image did not have yet
        self.import_real = {}                # the address an import had on the phone -> (its name, its stub here)
        self.jnicalls = []
        self.thread_routines = []             # (start routine, argument) of every pthread_create the engine makes
        self.lazyloaded = []
        self.faked = []
        self.lastblocks = []
        self.work = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.kawaii_cert = open(os.path.join(self.work, "kawaii-signer.der"), "rb").read()
        self.debug_cert = bytes.fromhex(open(os.path.join(self.work, "debug-signer.hex")).read().strip())
        self.cert = self.kawaii_cert if o.cert == "kawaii" else self.debug_cert
        if getattr(o, "cert_file", None):        # another certificate Android may report (e.g. the key a build of ours is signed with)
            self.cert = open(o.cert_file, "rb").read()
        self.android = {"package": "com.roblox.client", "sdk": int(getattr(o, "sdk", None) or 37), "uid": int(getattr(o, "uid", None) or 10526)}
        self.android_id = getattr(o, "android_id", None) or "0" * 16     # what Settings.Secure.getString(., "android_id") answers
        self.build = dict(getattr(o, "build", {})) or {                 # android.os.Build's fields as the phone has them (the fingerprint
            "BRAND": "samsung", "MANUFACTURER": "samsung", "PRODUCT": "SCG32_jp_kdi", "DEVICE": "SCG32", "MODEL": "SCG32",   # is in its saved memory)
            "FINGERPRINT": "samsung/SCG32_jp_kdi/SCG32:17/CP2A.260605.016/SCG32KDU1DZIF_QDI1DZIF:user/release-keys",
            "ID": "CP2A.260605.016", "DISPLAY": "CP2A.260605.016", "TAGS": "release-keys", "TYPE": "user"}
        self.setup()

    # ------------------------------------------------------------ memory
    def map(self, base, size):
        start = base & ~(PAGE - 1)
        end = (base + size + PAGE - 1) & ~(PAGE - 1)
        if end <= start:
            return
        try:
            self.uc.mem_map(start, end - start)
        except UcError:
            # mapped by an earlier piece (images overlap): map page by page what is still missing
            for a in range(start, end, PAGE):
                try:
                    self.uc.mem_map(a, PAGE)
                except UcError:
                    pass

    def rd(self, a, n):
        return bytes(self.uc.mem_read(a, n))

    def wr(self, a, data):
        self.uc.mem_write(a, bytes(data))

    def u64(self, a):
        return struct.unpack("<Q", self.rd(a, 8))[0]

    def w64(self, a, v):
        self.wr(a, struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF))

    def u32(self, a):
        return struct.unpack("<I", self.rd(a, 4))[0]

    def cstr(self, a, maxn=1 << 20):
        if a == 0:
            return None
        out = bytearray()
        while len(out) < maxn:
            c = self.rd(a + len(out), 1)
            if c == b"\0":
                break
            out += c
        return bytes(out)

    def alloc(self, n):
        n = max(16, (n + 15) & ~15)
        p = self.heap
        self.heap += n
        if self.heap > HEAP + HEAP_SIZE:
            raise Stop("the emulator's heap is exhausted")
        return p

    def put(self, data):
        p = self.alloc(len(data) + 1)
        self.wr(p, bytes(data) + b"\0")
        return p

    def cstr_ptr(self, s):
        if isinstance(s, str):
            s = s.encode()
        if s not in self.cptr:
            self.cptr[s] = self.put(s)
        return self.cptr[s]

    def reg(self, i):
        return self.uc.reg_read(REGS[i])

    def setreg(self, i, v):
        self.uc.reg_write(REGS[i], v & 0xFFFFFFFFFFFFFFFF)

    def ret(self, v, lr=None):
        self.setreg(0, v)
        self.uc.reg_write(PC, self.uc.reg_read(LR) if lr is None else lr)

    def time(self):
        """the wall clock in seconds; with --wall-ns the exact nanoseconds (the engine's own stored reading of a capture),
        the clocks moving on at the same rate as before: half a nanosecond an instruction"""
        if getattr(self.o, "wall_ns", None) is not None:
            return (self.o.wall_ns + self.icount // 2) // 1000000000
        return int(self.o.clock) + self.icount // 2000000000

    # ------------------------------------------------------------ images
    def pieces(self):
        out = []

        def dump(d, img, prefix=""):
            if not os.path.isdir(d):
                return
            for f in sorted(os.listdir(d)):
                p = f.split(".")
                if f.endswith(".bin") and len(p) >= 4 and f.startswith(prefix):
                    try:
                        out.append((img, int(p[1], 16), int(p[3], 16), os.path.join(d, f), None))
                    except ValueError:
                        pass
        dump(os.path.join(self.o.dumps, "dump-b4"), "b4")
        dump(os.path.join(self.o.dumps, "dump-b6"), "b6", "zstdmid.")
        live = os.path.join(self.o.dumps, "run7-build12", "engine-live-8891")
        if os.path.exists(live + ".bin"):
            data = open(live + ".bin", "rb").read()
            for l in open(live + ".idx"):
                q = l.split()
                if len(q) >= 4 and q[0].startswith("+0x") and "data@" in q[3]:
                    out.append(("l8891", int(q[0][3:], 16), int(q[1], 16), None, data[int(q[3].split("@")[1], 16):][:int(q[1], 16)]))
        return out

    def setup(self):
        uc = self.uc
        ps = self.pieces()
        self.npieces = len(ps)
        for p in ps:
            self.map(BASE + p[1], p[2])
        # Later images win where they overlap: the clean protected segment over the hooked copy.
        order = {"b4": 0, "l8891": 1, "b6": 2}
        for img, off, size, path, data in sorted(ps, key=lambda p: order[p[0]]):
            raw = data if data is not None else open(path, "rb").read()
            old = OLD[img]
            n = size & ~7
            buf = bytearray(raw)
            lo, hi = old, old + ENGINE_SIZE
            for i, w in enumerate(struct.unpack_from("<%dQ" % (n // 8), raw, 0)):
                if lo <= w < hi:                               # a pointer into the engine at the base of its run
                    struct.pack_into("<Q", buf, i * 8, BASE + (w - old))
            self.wr(BASE + off, bytes(buf))
        if P["hooked_image"]:                 # the dumps of 1.9.1 carry hooks over the natives: their first instructions come back
            for name, r in STUB_PUSH_REG.items():
                self.wr(BASE + NATIVES[name], struct.pack("<I", 0xF81F0FE0 | r))
            self.wr(BASE + NATIVES["valid"], struct.pack("<I", 0x145C6BDA))
            self.wr(BASE + 0x1233168, struct.pack("<I", 0xA9BD7BFD))     # JNI_OnLoad: stp x29, x30, [sp, #-0x30]!
            self.apply_rwdiff()
        for base, size in ((STACK, STACK_SIZE), (HEAP, HEAP_SIZE), (JHEAP, JHEAP_SIZE), (IMPORTS, 0x10000), (JNI, 0x10000),
                           (VMF, 0x2000), (EXITS, 0x1000), (TLS, TLS_SIZE), (VM, 0x1000)):
            self.map(base, size)
        self.w64(TLS + 0x28, 0x5A5A5A5A5A5A5A5A)                  # bionic keeps the stack guard in TLS slot 5
        uc.reg_write(A.UC_ARM64_REG_TPIDR_EL0, TLS)
        try:
            uc.reg_write(A.UC_ARM64_REG_CPACR_EL1, 0x300000)      # floating point and SIMD on
        except Exception as e:
            log("emu: cannot enable SIMD: %s" % e)
        # The table of imported functions: one stub per relocation (from the engine's own dynamic table).
        symtab, strtab = P["symtab"], P["strtab"]
        i = 0
        for rela, relasz in P["rela"]:        # every relocation of the engine's own dynamic table: one stub per import
            for k in range(relasz // 24):
                r_off, r_info, _ = struct.unpack("<QQq", self.rd(BASE + rela + k * 24, 24))
                if not (r_info >> 32):
                    continue                  # not against a symbol (the engine resolves its own addresses)
                if i >= 0x1000:
                    raise Stop("more than 4096 imports")
                name = self.cstr(BASE + strtab + self.u32(BASE + symtab + (r_info >> 32) * 24)).decode()
                self.imports[IMPORTS + i * 8] = name
                self.import_real.setdefault(self.u64(BASE + r_off), (name, IMPORTS + i * 8))
                self.got_slots.append((r_off, name, IMPORTS + i * 8, r_info & 0xffffffff))
                if not getattr(self.o, "real_got", False):      # --real-got: the slots keep the addresses the phone's libraries had; a call
                    self.gotstubs.append((r_off, IMPORTS + i * 8))   # through one fetches where the import lives on the phone, and on_unmapped
                    self.w64(BASE + r_off, IMPORTS + i * 8)          # sends it on to the stub (as for an address the engine kept in a cell)
                i += 1
        uc.hook_add(UC_HOOK_CODE, self.on_import, begin=IMPORTS, end=IMPORTS + 0xFFFF)
        # JNIEnv: a pointer to a table of stub addresses
        self.env = self.alloc(8)
        table = self.alloc(233 * 8)
        for i in range(233):
            self.w64(table + i * 8, JNI + i * 8)
        self.w64(self.env, table)
        self.envtable = table
        uc.hook_add(UC_HOOK_CODE, self.on_jni, begin=JNI, end=VMF + 0x1FFF)
        if P["javavm"] is not None:
            self.w64(BASE + P["javavm"], VM)                   # JNI_OnLoad keeps the JavaVM* here
        self.w64(VM, VMF)
        self.w64(VMF + 4 * 8, VMF + 0x1000 + 4 * 8)              # AttachCurrentThread
        self.w64(VMF + 6 * 8, VMF + 0x1000 + 6 * 8)              # GetEnv
        self.errno_ptr = self.alloc(16)
        uc.hook_add(UC_HOOK_CODE, self.on_exit, begin=EXITS, end=EXITS + 0xFFF)
        uc.hook_add(UC_HOOK_INTR, self.on_intr)
        if getattr(self.o, "count_blocks", True):             # a Python call on every block: only where the count is read (ctx.py --no-block-count)
            uc.hook_add(UC_HOOK_BLOCK, self.on_block)
        uc.hook_add(UC_HOOK_MEM_UNMAPPED, self.on_unmapped)

    def apply_rwdiff(self):
        p = os.path.join(self.o.dumps, "run11-build17", "trace-14334.rwdiff.txt")
        if not os.path.exists(p):
            return
        n = 0
        for l in open(p):
            m = re.match(r"\+0x([0-9a-f]+): 0x[0-9a-f]+ -> 0x([0-9a-f]+)", l)
            if m:
                self.w64(BASE + int(m.group(1), 16), int(m.group(2), 16))
                n += 1
        self.rwdiff_words = n

    def patch(self, off, word):
        self.wr(BASE + off, struct.pack("<I", word))

    # ------------------------------------------------------------ running
    def call(self, name, *args, trace=False):
        self.calls = CallLog(self)
        self.newstrings = []
        self.lines = []
        self.icount = 0
        self.nblocks = 0
        self.cb = []
        self.chain = []
        self.stopped = None
        self.trace_on = trace
        self.blocklog = []
        self.uc.reg_write(SP, STACK + STACK_SIZE - 0x4000)
        self.uc.reg_write(LR, EXIT_CALL)
        for i, a in enumerate(args):
            self.setreg(i, a)
        pc = BASE + NATIVES[name]
        self.uc.reg_write(PC, pc)
        t0 = time.time()
        try:
            self.uc.emu_start(pc, 0, timeout=self.o.timeout * 1000000, count=self.o.max_instructions)
        except UcError as e:
            self.stopped = self.stopped or ("error %s at engine+0x%x" % (e, self.uc.reg_read(PC) - BASE))
        self.last_time = time.time() - t0
        if self.stopped is None:
            self.stopped = "instruction limit" if self.icount >= self.o.max_instructions else "returned"
        return self.reg(0)

    def on_exit(self, uc, address, size, ud):
        if address == EXIT_CB:                       # a callback the emulator started has returned
            lr, rv = self.cb.pop()
            if self.chain:
                fn, cargs = self.chain.pop(0)
                self.cb.append((lr, rv))
                uc.reg_write(LR, EXIT_CB)
                for i, v in enumerate(cargs):
                    self.setreg(i, v)
                uc.reg_write(PC, fn)
                return
            self.ret(rv, lr)
            return
        if address != EXIT_CALL:
            self.stopped = "stopped at 0x%x" % address
        uc.emu_stop()

    def on_traceblock(self, uc, address, size, ud):
        self.trace_n += 1
        if self.trace_n <= 30000000:
            if getattr(self, "trace_regs", False):        # --blocks-from N:FILE:regs: every register too (two runs compared block by block)
                self.trace_fh.write("%x %d %d %s %x\n" % (address - BASE, size, self.icount, " ".join("%x" % self.reg(i) for i in range(31)),
                                                            uc.reg_read(A.UC_ARM64_REG_NZCV) & 0xf0000000))
            else:
                self.trace_fh.write("%x %d\n" % (address - BASE, size))

    def on_block(self, uc, address, size, ud):
        self.icount += size // 4
        self.nblocks += 1
        self.lastblocks.append(address)
        if len(self.lastblocks) > 60:
            self.lastblocks.pop(0)
        if self.trace_on:
            off = address - BASE
            if 0 <= off < ENGINE_SIZE:
                self.blocklog.append(off)
                self.trace.write("b 0x%x %d\n" % (off, size))

    def on_unmapped(self, uc, access, address, size, value, ud):
        pc = uc.reg_read(PC) - BASE
        if access == UC_MEM_FETCH_UNMAPPED and address not in self.import_real and getattr(self.o, "real_got", False):
            # --real-got: a slot that was resolved after the engine's image was taken (the data pieces are a moment newer than
            # the image: 21 Dec 2026, the slot of memset was filled between the two, and the call landed in a lazily mapped page,
            # in a one-instruction loop). The slot that holds this address names the import.
            for r_off_, name_, stub_, _t_ in self.got_slots:
                if self.u64(BASE + r_off_) == address:
                    self.import_real[address] = (name_, stub_)
                    log("emu: the slot E+0x%x was resolved after the image: %s lives at 0x%x on the phone" % (r_off_, name_, address))
                    break
        if access == UC_MEM_FETCH_UNMAPPED and address in self.import_real:
            # a jump straight to where an import of the engine lives on the phone (a cell the engine filled itself):
            # three instructions there that go on to this emulator's stub for it
            name, stub = self.import_real[address]
            self.install_trampoline(address, stub)
            self.calls.append((name + " (straight)", (address,)))
            return True
        off = address - BASE
        if 0 <= off < ENGINE_SIZE:                   # a hole between the dumped mappings: zero memory
            a = address & ~(PAGE - 1)
            uc.mem_map(a, ((address + size + PAGE - 1) & ~(PAGE - 1)) - a)
            return True
        if getattr(self, "session_poison", None) and self.POISON <= (address & 0x0000FFFFFFFFFFFF) < self.POISON + 0x100000:
            # --session-pointers poison: a word of the engine's data that was a pointer in the capture (the hook leaves those to the
            # process; here it is an address nothing maps): named, and the page answered with zeros
            self.poison_touches.append((pc, address & 0x0000FFFFFFFFFFFF, access, size))
            try:
                uc.mem_map(address & ~(PAGE - 1), PAGE)
            except UcError:
                pass
            return True
        if self.lazy and self.lazy_load(address, access):
            return True
        plain = address & 0x0000FFFFFFFFFFFF
        if self.zerorange:                    # a page of a mapping the capture looked at but did not write: it was not in memory
            i = bisect.bisect_right(self.zerorange, (plain, 1 << 64)) - 1
            if i >= 0 and self.zerorange[i][0] <= plain < self.zerorange[i][1]:
                lo, hi = self.zerorange[i]
                a = max(lo, plain & ~0xFFFF)
                self.map(a | (address & ~0x0000FFFFFFFFFFFF), min(hi, a + 0x10000) - a)
                self.faked.append((pc, address, size))
                return True
        if self.o.fake_heap and address >= 0x10000 and access in (16, 17, 19, UC_MEM_READ_UNMAPPED, UC_MEM_WRITE_UNMAPPED):
            # memory the dumps do not hold (the Java heap, the native heap of the real process): zero pages on demand
            a = (address - 0x2000) & ~(PAGE - 1)
            try:
                uc.mem_map(a, 0x5000)
            except UcError:
                pass
            self.faked.append((pc, address, size))
            return True
        if self.o.debug:
            self.explain(pc, access, address)
        pc = uc.reg_read(PC) - BASE
        self.stopped = "unmapped %s at 0x%x (size %d, value 0x%x) from engine+0x%x" % (
            ACCESS.get(access, str(access)), address, size, value & 0xFFFFFFFFFFFFFFFF, pc)
        return False

    def install_trampoline(self, address, stub):
        """three instructions at the address an import has on the phone (ldr x16, +8 ; br x16 ; the stub's address): a call
        through the slot goes on to this emulator's stub for the function. The page is mapped when nothing is there yet; the
        trampoline is remembered, and put back when a lazily mapped window covers its page"""
        plain = address & 0x0000FFFFFFFFFFFF
        try:
            self.uc.mem_map(plain & ~(PAGE - 1), PAGE, UC_PROT_ALL)
        except UcError:
            pass
        if not hasattr(self, "trampolines"):
            self.trampolines = []              # (address, the 16 bytes)
        t = struct.pack("<IIQ", 0x58000050, 0xD61F0200, stub)
        self.wr(plain, t)
        if not any(a == plain for a, _ in self.trampolines):
            self.trampolines.append((plain, t))
        else:
            self.trampolines = [(a, t if a == plain else b) for a, b in self.trampolines]

    def resolve_imports_again(self):
        """after the capture's pieces lie over the engine's image (the slots are then as they were at the call), --real-got:
        every import's address on the phone gets its trampoline now. (21 Dec 2026: the slot of memset was filled between the
        engine's image and the pieces, and a zero page the emulator had mapped for a read took the call: the zero word was
        executed, an exception the hook took for a system call, over and over.) Returns how many"""
        n = 0
        for r_off, name, stub, rtype in self.got_slots:
            real = self.u64(BASE + r_off)
            if not real or BASE <= (real & 0x0000FFFFFFFFFFFF) < BASE + ENGINE_SIZE:
                continue                       # nothing yet, or a place inside the engine (its own PLT): not a library's
            self.import_real.setdefault(real, (name, stub))
            self.install_trampoline(real, stub)
            n += 1
        return n

    def lazy_load(self, address, access):
        """a touch of memory that was saved in pieces (the Java heap): the window of 1 MiB around it is filled from its piece.
        A pointer may carry a tag in its top byte (Java references do: 0xb4...): the processor ignores it, so the window is the
        same memory under the plain address and under the tagged one"""
        tag = address & ~0x0000FFFFFFFFFFFF
        plain = address & 0x0000FFFFFFFFFFFF
        for start, end, path, foff in self.lazy:
            if not (start <= plain < end):
                continue
            a = max(start, plain & ~0xFFFFF)
            b = min(end, (plain & ~0xFFFFF) + 0x100000)
            if a not in self.lazybuf:
                with open(path, "rb") as f:              # the piece's bytes begin at foff in its file (a saved piece: 0)
                    f.seek(foff + a - start)
                    data = f.read(b - a)
                if len(data) < b - a:                    # a file shorter than its mapping (the bss beyond it): what there is, then zeros
                    data = data + bytes(b - a - len(data))
                rc_ = getattr(self.o, "reloc", None)     # ctx.py --engine-base: the words of the saved memory that point into the engine follow it
                if rc_:
                    import numpy
                    cut_ = len(data) - len(data) % 8
                    arr_ = numpy.frombuffer(data[:cut_], dtype="<u8").copy()
                    m_ = (arr_ >= numpy.uint64(rc_[0])) & (arr_ < numpy.uint64(rc_[1]))
                    if m_.any():
                        arr_[m_] += numpy.uint64(rc_[2] & 0xffffffffffffffff)
                        data = arr_.tobytes() + data[cut_:]
                buf = mmap.mmap(-1, b - a)
                buf[:len(data)] = data
                self.lazybuf[a] = (buf, ctypes.addressof(ctypes.c_char.from_buffer(buf)), b - a)
            buf, ptr, n = self.lazybuf[a]
            tramps = [t for t in getattr(self, "trampolines", []) if a <= t[0] < b]     # the window covers pages this emulator gave an import's trampoline
            pages = sorted(set(t[0] & ~0xFFF for t in tramps))
            for pg in pages:                          # a window cannot be mapped over a mapped page: the page goes, the window comes, the trampolines return
                try:
                    self.uc.mem_unmap(pg, 0x1000)
                except UcError as ex:
                    log("emu: the trampoline page 0x%x could not be unmapped for the window 0x%x: %s" % (pg, a, ex))
            for base in ((a,) if not tag else (a, tag | a)):    # under its plain address, and under the tag the access carried
                if not any(r[0] <= base < r[1] for r in self.uc.mem_regions()):
                    try:
                        self.uc.mem_map_ptr(base, n, UC_PROT_ALL, ptr)
                    except UcError as ex:
                        log("emu: the window 0x%x +0x%x of %s could not be mapped: %s" % (base, n, os.path.basename(path), ex))
                        return False
            for t_address, t_bytes in tramps:
                self.wr(t_address, t_bytes)
            self.lazyloaded.append((a, n, os.path.basename(path)))
            return True
        return False

    def ensure(self, address):
        """memory for an address this emulator must write before anything touched it: from the pieces, or zeros"""
        plain = address & 0x0000FFFFFFFFFFFF
        if not any(r[0] <= plain < r[1] for r in self.uc.mem_regions()):
            if not (self.lazy and self.lazy_load(plain, 17)):
                self.map(plain & ~0xFFF, 0x1000)
        return True

    def explain(self, pc, access, address):
        """the instruction that touched unmapped memory, the instructions before it, and the registers"""
        try:
            from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
            md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
        except ImportError:
            return
        for a in range(pc - 0x30, pc + 0x14, 4):          # one word at a time: junk words must not stop the listing
            w = self.rd(BASE + a, 4)
            ins = list(md.disasm_lite(w, a))
            log("emu:   %s+0x%07x  %s" % (">>" if a == pc else "  ", a, ("%s %s" % (ins[0][2], ins[0][3])) if ins else "(not an instruction) %s" % w.hex()))
        log("emu:   " + " ".join("x%d=0x%x" % (i, self.reg(i)) for i in range(29)))
        log("emu:   accesses before this one: " + " | ".join("%s 0x%x" % c for c in self.calls[-6:] if not isinstance(c[1], str)))

    # ------------------------------------------------------------ the engine asks the C library
    def on_import(self, uc, address, size, ud):
        name = self.imports.get(address)
        if name is None:
            self.stopped = "call to unknown stub 0x%x" % address
            uc.emu_stop()
            return
        args = [self.reg(i) for i in range(8)]
        self.calls.append((name, args[:6]))
        sp_ = getattr(self, "session_pending", None)          # --session-at-malloc: the session goes in at the native's K-th call of malloc
        if sp_ is not None and name == "malloc":
            sp_["n"] += 1
            if sp_["n"] >= sp_["k"]:
                self.session_pending = None
                self.session_put(sp_)
        if self.note_call(uc.reg_read(LR) - BASE):
            return
        try:
            rv = self.libc(name, args)
        except Stop as e:
            self.stopped = str(e)
            uc.emu_stop()
            return
        if rv is None:                               # the function diverted control (a callback)
            return
        self.ret(rv, uc.reg_read(LR))

    def libc(self, name, a):
        h = LIBC.get(name)
        if h is None:
            if name not in self.unknown:
                self.unknown.add(name)
                log("emu: %s() is not emulated - returns 0" % name)
            return 0
        return h(self, a)

    def call_guest(self, fn, args, retval=0, chain=None):
        """start a callback inside the engine; when it returns, the emulated function goes back to its own
        caller with retval (after the further callbacks in `chain`)"""
        self.cb.append((self.uc.reg_read(LR), retval))
        self.chain = list(chain or [])
        self.uc.reg_write(LR, EXIT_CB)
        for i, v in enumerate(args):
            self.setreg(i, v)
        self.uc.reg_write(PC, fn)
        return None

    def va_from(self, va, n=12):
        """the integer variable arguments behind an aarch64 va_list: {stack, gr_top, vr_top, gr_offs, vr_offs}"""
        stack, gr_top, gr_offs = self.u64(va), self.u64(va + 8), struct.unpack("<i", self.rd(va + 24, 4))[0]
        vals = []
        for _ in range(n):
            if gr_offs < 0:
                vals.append(self.u64(gr_top + gr_offs))
                gr_offs += 8
            else:
                vals.append(self.u64(stack))
                stack += 8
        self.w64(va, stack)
        self.wr(va + 24, struct.pack("<i", gr_offs))
        return vals

    def format(self, fmt, vals):
        """printf-style, as far as the engine's diagnostics need it"""
        out = bytearray()
        i = n = 0
        while i < len(fmt):
            c = fmt[i]
            if c != 0x25:
                out.append(c)
                i += 1
                continue
            j = i + 1
            while j < len(fmt) and fmt[j] in b"-+ #0123456789.":
                j += 1
            if j >= len(fmt):
                break
            conv = fmt[j:j + 1]
            spec = fmt[i:j + 1]
            v = vals[n] if n < len(vals) else 0
            n += 1
            try:
                if conv == b"%":
                    out.append(37)
                    n -= 1
                elif conv in b"di":
                    out += str(s64(v)).encode()
                elif conv in b"uxXo":
                    out += (("%x" % v) if conv == b"x" else ("%X" % v) if conv == b"X" else ("%o" % v) if conv == b"o" else str(v)).encode()
                elif conv == b"p":
                    out += ("0x%x" % v).encode()
                elif conv == b"c":
                    out += bytes([v & 0xFF])
                elif conv in b"fFeEgG":
                    d = struct.unpack("<d", struct.pack("<Q", v))[0]
                    out += (("%.2f" % d) if conv in b"fF" else str(d)).encode()
                elif conv == b"s":
                    s = self.cstr(v) if v else b"(null)"
                    out += (s or b"")[:400]
                else:
                    out += spec
            except Exception:
                out += spec
            i = j + 1
        return bytes(out)

    def note_call(self, where):
        """every call through the table of imports and every system call goes through here: the place it came from is kept
        (the last 40), and with --max-calls the run stops at that many (True when it stopped)"""
        self.last_calls.append(where)
        if os.environ.get("EMU_CALL_LIST"):                # EMU_CALL_LIST=1: every call with its number (the N of --patch-at / --poke-abs-at), 25 Dec 2026
            log("emu: call %d at about %d instructions: %s %s" % (len(self.calls), getattr(self, "icount", -1), self.calls[-1][0] if self.calls else where,
                 " ".join(("0x%x" % a) if isinstance(a, int) else str(a)[:12] for a in (self.calls[-1][1] if self.calls and isinstance(self.calls[-1][1], (tuple, list)) else ()))[:60]))
        if len(self.last_calls) > 40:
            del self.last_calls[0]
        pa = getattr(self.o, "patch_at", None) or getattr(self, "patch_at", None)
        while pa and pa[0][0] <= len(self.calls):            # --patch-at N:OFF:HEX: bytes put into the engine when the N-th call is made
            n_, off_, hex_ = pa.pop(0)
            self.wr(BASE + off_, hex_ if isinstance(hex_, bytes) else bytes.fromhex(hex_))
            try:                                                   # the place may have been translated before: its old translation must not run on
                self.uc.ctl_flush_tb()
            except Exception as ex:
                log("emu: the translations could not be flushed after a patch (%s)" % ex)
            log("emu: patched E+0x%x with %s at call %d (%s)" % (off_, hex_.hex() if hasattr(hex_, "hex") else hex_, len(self.calls), self.calls[-1][0]))
        pb = getattr(self.o, "poke_abs_at", None)
        while pb and pb[0][0] <= len(self.calls):            # --poke-abs-at N:ADDR=HEX: bytes put at an absolute address when the N-th call is made
            n_, ad_, hx_ = pb.pop(0)
            self.wr(ad_, hx_)
            log("emu: wrote %s at 0x%x at call %d" % (hx_.hex(), ad_, len(self.calls)))
        tf_ = getattr(self.o, "blocks_from", None)             # --blocks-from N:FILE: from the N-th call on, every block's place and size
        if tf_ and not getattr(self, "trace_fh", None) and len(self.calls) >= tf_[0]:
            self.trace_fh = open(tf_[1], "w")
            self.trace_n = 0
            self.trace_regs = len(tf_) > 2 and tf_[2] == "regs"
            self.uc.hook_add(UC_HOOK_BLOCK, self.on_traceblock)
            try:                                                  # what was translated before the hook was added would run without it
                self.uc.ctl_flush_tb()
            except Exception as ex:
                log("emu: the translations could not be flushed for --blocks-from (%s)" % ex)
        if self.max_calls and len(self.calls) >= self.max_calls:
            self.stopped = "stopped after %d call(s) (--max-calls); the last: %s" % (len(self.calls), self.calls[-1][0])
            self.uc.emu_stop()
            return True
        return False

    # ------------------------------------------------------------ the session (the transplant of mini/session.c, 23 Dec 2026)
    POISON = 0x5A0000000000                               # --session-pointers poison: 0x5a0000000000 | 8k, k = the word's index

    def session_put(self, sp):
        """--session-file: the words that were no pointers in the capture go over the engine's data (engine+0x2550000..),
        the pointer words as --session-pointers says (ctx.py). `sp`: base (the capture's engine base: the image's pointers
        are at it), image, mask, mode. --seg-writes' list is closed here: the native's own writes until now are in it"""
        base, image_, mask_, mode = sp["base"], sp["image"], sp["mask"], sp["mode"]
        n_words, n_ptr, n_w, n_pois = len(image_) // 8, 0, 0, 0
        for k_ in range(n_words):
            if not (mask_[k_ >> 3] & (1 << (k_ & 7))):
                self.wr(BASE + SEG[0] + 8 * k_, image_[8 * k_:8 * k_ + 8])
                n_w += 1
                continue
            n_ptr += 1
            v_ = struct.unpack_from("<Q", image_, 8 * k_)[0] & 0x0000FFFFFFFFFFFF
            if mode == "zero":
                self.wr(BASE + SEG[0] + 8 * k_, bytes(8))
            elif mode == "poison-all" or (mode == "poison" and not (base <= v_ < base + ENGINE_SIZE)):
                self.wr(BASE + SEG[0] + 8 * k_, struct.pack("<Q", self.POISON | 8 * k_))
                n_pois += 1
        n_tag = 0
        if sp.get("tagged") and mode in ("zero-tagged", "poison-tagged"):   # the tagged pointer words the file does not mask: as a process of its own would have them (not the capture's)
            for k_ in sp["tagged"]:
                self.wr(BASE + SEG[0] + 8 * k_, bytes(8) if mode == "zero-tagged" else struct.pack("<Q", self.POISON | 8 * k_))
                n_tag += 1
            n_pois += n_tag if mode == "poison-tagged" else 0
            if mode == "poison-tagged" and not getattr(self, "session_poison", None):
                self.poison_touches = []
                self.session_poison = n_pois
                self.uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, self.on_poison, begin=self.POISON, end=self.POISON + 0x100000)
        self.session_stats = (n_w, n_ptr)
        if n_pois:
            self.poison_touches = []
            self.session_poison = n_pois
            self.uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, self.on_poison, begin=self.POISON, end=self.POISON + 0x100000)
        sw = getattr(self, "segw", None)
        if sw:
            n_sw = self.segw_n
            self.uc.hook_del(sw)
            self.segw = None
            self.segw_file.close()
        else:
            n_sw = 0
        calls_ = getattr(self, "calls", None)
        log("emu: the session is in place%s: %d word(s) written, %d pointer word(s) left, %d of them poisoned, %d tagged word(s) %s; --seg-writes: %d write(s) before it" % (
            "" if not calls_ else " at call %d (%s)" % (len(calls_), calls_[-1][0]), n_w, n_ptr, n_pois, n_tag, "poisoned" if mode == "poison-tagged" else "zeroed" if n_tag else "-", n_sw))

    def on_poison(self, uc, access, address, size, value, ud):
        if len(self.poison_touches) < 20000:                 # a touch of a page mapped already (the first touch of a page: on_unmapped)
            self.poison_touches.append((uc.reg_read(PC) - BASE, address & 0x0000FFFFFFFFFFFF, access, size))

    def segw_open(self, path):
        """--seg-writes: every write into the engine's data segment is a line in the file until the session is put in place"""
        self.segw_file = open(path, "w")
        self.segw_n = 0
        self.segw_file.write("# the native's writes into the engine's data before the session is put in place: the call count, where from, the offset (engine-relative), the size, the value\n")
        self.segw = self.uc.hook_add(UC_HOOK_MEM_WRITE, self.on_segw, begin=BASE + SEG[0], end=BASE + SEG[1])

    def on_segw(self, uc, access, address, size, value, ud):
        self.segw_n += 1
        if self.segw_n <= 200000:
            self.segw_file.write("%d E+0x%x E+0x%x %d 0x%x\n" % (len(self.calls), uc.reg_read(PC) - BASE, address - BASE, size, value & ((1 << (8 * size)) - 1)))

    # ------------------------------------------------------------ raw system calls
    def on_intr(self, uc, intno, ud):
        pc = uc.reg_read(PC)
        if intno not in (1, 2):                          # svc: exception number 2 on arm64 hosts, 1 on x86_64 builds
            self.stopped = "interrupt %d at engine+0x%x" % (intno, pc - BASE)
            uc.emu_stop()
            return
        # svc #imm is the word 0xD4000001 | imm << 5. With the hook the counter is past the svc (the next instruction's address);
        # an exception for an instruction the processor does not have (a zero word where code should be: 21 Dec 2026, a call
        # into a page the emulator had filled with zeros) comes with the counter ON that word -- and with the same hook
        # number, so without this test it looked like a system call whose number was whatever x8 held, for ever
        try:
            w_before = self.u32(pc - 4) & 0xFFE0001F
        except Exception:
            w_before = None
        try:
            w_at = self.u32(pc) & 0xFFE0001F
        except Exception:
            w_at = None
        if w_at == 0xD4000001:
            after = pc + 4                                  # the counter is on the svc: it must move on
        elif w_before == 0xD4000001:
            after = pc
        else:
            try:
                w0 = self.u32(pc)
            except Exception:
                w0 = 0xFFFFFFFF
            self.stopped = ("an exception that is not a system call at 0x%x (the word there is 0x%08x): an undefined instruction, "
                            "zeros where code should be" % (pc, w0))
            log("emu: %s" % self.stopped)
            try:
                self.explain(pc - BASE, 0, pc)
            except Exception:
                pass
            uc.emu_stop()
            return
        nr = self.reg(8)
        args = [self.reg(i) for i in range(6)]
        self.calls.append(("svc %d %s" % (nr, SYSCALL_NAMES.get(nr, "")), args[:4]))
        if self.note_call(pc - BASE):
            return
        try:
            rv = SYSCALLS.get(nr, sys_unknown)(self, args)
        except Stop as e:
            self.stopped = str(e)
            uc.emu_stop()
            return
        # the program counter is already past the svc when this is called (the exception is raised with the next
        # instruction's address): it must not be moved on again, or the instruction after every system call is skipped
        uc.reg_write(PC, after)
        self.setreg(0, rv)

    # ------------------------------------------------------------ the engine asks Java
    def on_jni(self, uc, address, size, ud):
        args = [self.reg(i) for i in range(8)]
        lr = uc.reg_read(LR)
        if address >= VMF:                               # the JavaVM's own functions
            fn = (address - VMF - 0x1000) // 8
            if fn in (4, 6):                             # AttachCurrentThread, GetEnv: hand out the JNIEnv
                self.w64(args[1], self.env)
            self.ret(0, lr)
            return
        idx = (address - JNI) // 8
        name = JNI_NAMES.get(idx, "#%d" % idx)
        self.calls.append(("jni " + name, args[1:5]))
        self.jnicalls.append((name, args[1:6], lr))
        if self.realobj:
            try:
                rv = self.jni_real(name, idx, args)
            except Stop as e:
                self.stopped = str(e)
                uc.emu_stop()
                return
            if rv is not self.NotAnswered:
                self.ret(rv, lr)
                return
        try:
            rv = self.jni(name, idx, args)
        except Stop as e:
            self.stopped = str(e)
            uc.emu_stop()
            return
        if rv is None:
            return
        self.ret(rv, lr)

    # ------------------------------------------------------------ the objects of the phone (a capture)
    # A jobject there is the address of the slot that holds the object's 32-bit reference.  An object: its class (4
    # bytes), its monitor (4), then for an array its length (4) and its elements at +12; a class has its superclass
    # at +12; a String its length at +8 (negative: stored as bytes) and its characters at +16.
    NotAnswered = object()

    def ph_oop(self, h):
        """the object a jobject of the phone refers to - or, when the memory no longer shows it, the object the native
        was given there at its entry (which was written down before anything ran)"""
        return self._ph_oop(h) or getattr(self, "entry_oops", {}).get(h, 0)

    def why_not(self, h):
        """why a jobject is not an object of the saved memory, for the message"""
        try:
            plain = h & 0x0000FFFFFFFFFFFF
            self.ensure(plain)
            r = self.u32(plain)
            t = "the slot 0x%x holds 0x%x" % (plain, r)
            if r < 0x10000:
                return t + " (null, or not a reference)"
            self.ensure(r)
            k = self.u32(r)
            t += ", its class pointer is 0x%x" % k
            if k >= 0x10000:
                self.ensure(k)
                t += ", whose first word is 0x%x" % self.u32(k)
            return t
        except Exception as ex:
            return "the slot 0x%x cannot be read (%s)" % (h, str(ex)[:60])

    def _ph_oop(self, h):
        """the object a jobject of the phone refers to; 0 when it is no such thing (null, an object of this emulator, or
        a 32-bit handle of the indirect reference table, which is not resolved)"""
        if not h or (h in self.jobj):
            return 0
        plain = h & 0x0000FFFFFFFFFFFF
        try:
            self.ensure(plain)
            r = self.u32(plain)
            if r < 0x10000:
                return 0
            self.ensure(r)
            k = self.u32(r)
            if k < 0x10000:
                return 0
            self.ensure(k)
            if self.u32(k) < 0x10000:
                return 0
        except Exception:
            return 0
        return r

    def jni_real(self, name, idx, a):
        """the JNIEnv's functions on the objects of the phone; NotAnswered for what is not here"""
        env, x1, x2, x3, x4 = a[0], a[1], a[2], a[3], a[4]
        if any(h in self.jobj for h in (x1, x2, x3, x4) if h):   # an object this emulator made (a String, an array): its own logic answers
            return self.NotAnswered
        if name == "GetArrayLength":
            o = self.ph_oop(x1)
            if not o:
                raise Stop("GetArrayLength on 0x%x: not an object of the saved memory" % x1)
            return self.u32(o + 8)
        if name in ("GetByteArrayElements", "GetBooleanArrayElements", "GetShortArrayElements", "GetCharArrayElements", "GetIntArrayElements",
                    "GetLongArrayElements", "GetFloatArrayElements", "GetDoubleArrayElements"):
            o = self.ph_oop(x1)
            if not o:
                raise Stop("%s on 0x%x: not an object of the saved memory" % (name, x1))
            if x2:
                self.w64(x2, 0)
            return o + 12
        if name in ("ReleaseByteArrayElements", "ReleaseBooleanArrayElements", "ReleaseShortArrayElements", "ReleaseCharArrayElements",
                    "ReleaseIntArrayElements", "ReleaseLongArrayElements", "ReleaseFloatArrayElements", "ReleaseDoubleArrayElements"):
            return 0
        if name in ("GetByteArrayRegion", "GetBooleanArrayRegion", "GetShortArrayRegion", "GetCharArrayRegion", "GetIntArrayRegion",
                    "GetLongArrayRegion", "GetFloatArrayRegion", "GetDoubleArrayRegion"):
            o = self.ph_oop(x1)
            if o and x4:
                data = bytearray(bytes(self.uc.mem_read(o + 12 + x2, x3)))
                if TAMPER is not None:                  # an experiment on a decision that depends on these bytes
                    TAMPER.apply(data)
                self.wr(x4, bytes(data))
            return 0
        if name == "GetObjectArrayElement":
            o = self.ph_oop(x1)
            return o + 12 + 4 * x2 if o else 0
        if name == "GetObjectClass":
            return self.ph_oop(x1)
        if name == "IsSameObject":
            return int(self.ph_oop(x1) == self.ph_oop(x2))
        if name == "IsInstanceOf":
            o, c, t = self.ph_oop(x1), 0, self.ph_oop(x2)
            if o:
                c = self.u32(o)
            if t:
                t = self.u32(t)
            while c and t:                                # the class chain of the object: super_class_ is at +12
                if c == t:
                    return 1
                self.ensure(c + 16)
                c = self.u32(c + 12)
            if c and x2 in self.jobj:                     # a class FindClass gave by name: its object is not found here (a class
                return 1                                  # has no name field in this version of the runtime); taken as asked
            return 0
        if name in ("GetStringLength", "GetStringUTFLength", "GetStringChars", "GetStringUTFChars", "GetStringRegion", "GetStringUTFRegion"):
            o = self.ph_oop(x1)
            if not o:
                raise Stop("%s on 0x%x: not an object of the saved memory: %s" % (name, x1, self.why_not(x1)))
            wide = self.u32(o + 8) & 1                       # the length is at +8, doubled; the low bit says whether the characters are 16-bit
            n = self.u32(o + 8) >> 1
            if name == "GetStringLength":
                return n
            text = self.rd(o + 16, n * (2 if wide else 1)).decode("utf-16-le" if wide else "latin-1")
            utf8 = text.encode("utf-8", "replace")
            if name == "GetStringUTFLength":
                return len(utf8)
            if name == "GetStringChars":
                p = self.alloc(2 * n + 2)
                self.wr(p, text.encode("utf-16-le") + b"\0\0")
                return p
            if name == "GetStringUTFChars":
                return self.cstr_ptr(utf8)
            if name == "GetStringRegion":                    # (string, start, length, buffer)
                self.wr(x4, text[x2:x2 + x3].encode("utf-16-le"))
                return 0
            if name == "GetStringUTFRegion":
                self.wr(x4, text[x2:x2 + x3].encode("utf-8", "replace") + b"\0")
                return 0
        if name in ("ExceptionCheck", "ExceptionOccurred", "ExceptionClear", "ExceptionDescribe", "DeleteLocalRef", "DeleteGlobalRef",
                    "DeleteWeakGlobalRef", "PushLocalFrame", "EnsureLocalCapacity", "MonitorEnter", "MonitorExit", "ReleaseStringChars",
                    "ReleaseStringUTFChars", "ReleaseStringCritical", "GetStringCritical"):
            return 0
        return self.NotAnswered

    def jnew(self, obj):
        h = self.next_handle
        self.next_handle += 0x10
        self.jobj[h] = obj
        return h

    def jstring(self, text):
        if isinstance(text, bytes):
            text = text.decode("utf-8", "replace")
        return self.jnew(("string", text))

    def jbytes(self, data):
        return self.jnew(("bytes", bytearray(data)))

    def desc(self, h):
        if h == 0:
            return "null"
        o = self.jobj.get(h)
        if o is None:
            return "handle 0x%x" % h
        k, v = o[0], o[1]
        if k == "string":
            return "jstring %r" % v
        if k == "bytes":
            return "byte[%d] %s" % (len(v), bytes(v[:32]).hex())
        if k == "array":
            return "[%d] {%s}" % (len(v), ", ".join(self.desc(x) for x in v))
        if k in ("method", "field"):
            return "%s %s" % (k, v[0])
        return "%s %r" % (k, v)

    def jni(self, name, idx, a):
        env, x1, x2, x3, x4 = a[0], a[1], a[2], a[3], a[4]
        J = self.jobj
        if os.environ.get("EMU_DEBUG_FILE") and name in ("FindClass", "GetMethodID", "GetStaticMethodID", "GetFieldID", "GetStaticFieldID"):
            what = self.cstr(x1).decode("utf-8", "replace") if name == "FindClass" else "%s.%s%s" % (
                (J.get(x1) or ("", "?"))[1], self.cstr(x2).decode("utf-8", "replace"), self.cstr(x3).decode("utf-8", "replace"))
            elog("emu: jni %s %s" % (name, what))
        if name == "FindClass":
            return self.jnew(("class", self.cstr(x1).decode()))
        if name in ("GetMethodID", "GetStaticMethodID"):
            return self.jnew(("method", self.cstr(x2).decode() + " " + self.cstr(x3).decode()))
        if name in ("GetFieldID", "GetStaticFieldID"):
            return self.jnew(("field", self.cstr(x2).decode() + " " + self.cstr(x3).decode()))
        if name == "IsInstanceOf":
            return 1
        if name == "PopLocalFrame":
            return x1
        if name == "SetByteArrayRegion":
            arr = J.get(x1)
            if arr and arr[0] == "bytes":
                arr[1][x2:x2 + x3] = self.rd(x4, x3)
            return 0
        if name in ("PushLocalFrame", "ExceptionCheck", "ExceptionOccurred", "DeleteLocalRef", "DeleteGlobalRef",
                    "ReleaseStringChars", "ReleaseStringUTFChars", "ExceptionClear", "ExceptionDescribe",
                    "ReleaseByteArrayElements", "SetObjectArrayElement", "GetStringRegion", "GetStringUTFRegion", "ReleaseStringCritical",
                    "GetDirectBufferCapacity", "EnsureLocalCapacity", "MonitorEnter", "MonitorExit"):
            return 0
        if name in ("NewGlobalRef", "NewLocalRef", "NewWeakGlobalRef"):
            return x1
        if name == "GetObjectClass":
            return self.jnew(("class", "java/lang/Object"))
        if name == "GetJavaVM":
            self.w64(x1, VM)
            return 0
        if name == "GetVersion":
            return 0x10006
        if name == "NewStringUTF":
            text = self.cstr(x1)
            self.newstrings.append(text.decode("utf-8", "replace"))
            return self.jstring(text)
        if name == "NewString":
            return self.jstring(self.rd(x1, x2 * 2).decode("utf-16-le", "replace"))
        if name == "GetStringLength":
            o = J.get(x1)
            return len(o[1]) if o and o[0] == "string" else 0
        if name == "GetStringUTFLength":
            o = J.get(x1)
            return len(o[1].encode()) if o and o[0] == "string" else 0
        if name == "GetStringChars":
            o = J.get(x1)
            p = self.alloc((len(o[1]) + 1) * 2)
            self.wr(p, o[1].encode("utf-16-le") + b"\0\0")
            return p
        if name == "GetStringUTFChars":
            o = J.get(x1)
            return self.cstr_ptr(o[1] if o and o[0] == "string" else "")
        if name == "GetArrayLength":
            o = J.get(x1)
            return len(o[1]) if o and o[0] in ("bytes", "array") else 0
        if name == "GetObjectArrayElement":
            o = J.get(x1)
            return o[1][x2] if o and o[0] == "array" else 0
        if name == "NewByteArray":
            return self.jbytes(b"\0" * x1)
        if name == "NewObjectArray":
            return self.jnew(("array", [x3] * x1))
        if name == "GetByteArrayElements":
            o = J.get(x1)
            p = self.alloc(len(o[1]) + 16)
            self.wr(p, bytes(o[1]))
            return p
        if name == "GetByteArrayRegion":
            o = J.get(x1)
            self.wr(x4, bytes(o[1][x2:x2 + x3]))
            return 0
        if name.startswith("Call") and "Static" not in name:
            return self.call_method(x2, "boolean" if "Boolean" in name else "int" if "Int" in name else "object", x1, x3)
        if name.startswith("CallStatic"):
            m = J.get(x2)
            meth = m[1] if m else "?"
            self.calls.append(("static " + meth, ""))
            if meth.startswith("onNativeGetHwid"):
                return self.jstring("0" * 32)
            if meth.startswith("getInstance"):                                # MessageDigest.getInstance(algorithm): the algorithm is the first argument
                return self.jnew(("obj", {"kind": "MessageDigest", "algorithm": self.jtext(self.va_first(x3) if name.endswith("V") else x3)}))
            if meth.startswith("getString"):                                  # Settings.Secure.getString(resolver, "android_id")
                second = self.va_arg(x3, 1) if name.endswith("V") else x4     # the ...V forms take the arguments in a va_list: (resolver, name)
                if self.jtext(second) == "android_id":
                    self.calls.append(("android_id asked", self.android_id))
                    return self.jstring(self.android_id)
            return 0
        if name in ("GetObjectField", "GetIntField", "GetLongField", "GetBooleanField", "GetStaticObjectField", "GetStaticIntField"):
            o = J.get(x1)
            f = J.get(x2)
            fname = f[1].split(" ")[0] if f else "?"
            self.calls.append(("field " + fname, ""))
            if fname == "SDK_INT":
                return self.android["sdk"]
            if fname in self.build and "Static" in name:        # android.os.Build's fields
                return self.jstring(self.build[fname])
            if fname == "sdk_int" or fname == "SDK_INT":
                return self.android["sdk"]
            if o and o[0] == "obj":
                v = o[1].get(fname, 0)
                return v if isinstance(v, int) else v
            return 0
        log("emu: JNIEnv %s is not emulated" % name)
        return 0

    def jtext(self, h):
        """the text of a String: one of this emulator's, or one of the phone's (a jobject there is the address of its slot)"""
        o = self.jobj.get(h)
        if o:
            return o[1] if o[0] == "string" else ""
        o = self.ph_oop(h)
        if not o:
            return ""
        w, n = self.u32(o + 8) & 1, self.u32(o + 8) >> 1
        return self.rd(o + 16, n * (2 if w else 1)).decode("utf-16-le" if w else "latin-1", "replace")

    def va_arg(self, lp, i=0):
        """the i-th (from 0) general argument of a va_list of the arm64 procedure call: {stack, gr_top, vr_top, gr_offs, vr_offs}
        (the ...V forms of the JNI calls take the method's own arguments through such a list)"""
        try:
            top = self.u64(lp + 8)
            offs = struct.unpack("<i", self.rd(lp + 24, 4))[0]
            return self.u64(top + offs + 8 * i)
        except Exception:
            return 0

    va_first = va_arg

    def call_method(self, mid, kind, receiver=0, va=0):
        m = self.jobj.get(mid)
        name = m[1].split(" ")[0] if m else "?"
        self.calls.append(("call " + name, ""))
        o = self.jobj.get(receiver)
        if name == "update" and o and o[0] == "obj" and o[1].get("kind") == "MessageDigest":   # MessageDigest.update(bytes[, off, len])
            arg = self.jobj.get(self.va_first(va))
            data = bytes(arg[1]) if arg and arg[0] == "bytes" else b""
            o[1]["buffer"] = o[1].get("buffer", b"") + data
            return 0
        if name == "digest" and o and o[0] == "obj" and o[1].get("kind") == "MessageDigest":  # digest(bytes): one shot; digest(): of what update() collected
            import hashlib
            arg = self.jobj.get(self.va_first(va)) if kind == "bytes" else None
            if self.jobj.get(self.va_first(va) if va else 0) and self.jobj[self.va_first(va)][0] == "bytes":
                arg = self.jobj[self.va_first(va)]
            data = bytes(arg[1]) if arg and arg[0] == "bytes" else o[1].get("buffer", b"")
            algo = o[1].get("algorithm") or "SHA-256"
            h = hashlib.new(algo.replace("-", "").lower(), data)
            self.calls.append(("digest %s of %d byte(s) -> %s" % (algo, len(data), h.hexdigest()[:40]), ""))
            return self.jbytes(h.digest())
        if name == "getPackageManager":
            return self.jnew(("obj", {"kind": "PackageManager"}))
        if name == "getPackageName":
            return self.jstring(self.android["package"])
        if name == "getPackageInfo":
            return self.jnew(("obj", {"kind": "PackageInfo",
                                      "applicationInfo": self.jnew(("obj", {"kind": "ApplicationInfo", "uid": self.android["uid"]})),
                                      "signingInfo": self.jnew(("obj", {"kind": "SigningInfo"}))}))
        if name == "hasMultipleSigners":
            return 0
        if name in ("getSigningCertificateHistory", "getApkContentsSigners"):
            return self.jnew(("array", [self.jnew(("obj", {"kind": "Signature"}))]))
        if name == "toByteArray":
            return self.jbytes(self.cert)
        if name == "getApplicationInfo" or name == "getApplicationContext":
            return self.jnew(("obj", {"kind": "ApplicationInfo", "uid": self.android["uid"]}))
        if name in ("getContentResolver", "getPackageManager", "getFilesDir", "getCacheDir", "getCodeCacheDir", "getExternalFilesDir",
                    "getClassLoader", "getSystemService", "getApplicationInfo", "getApplicationContext", "getOpPackageName", "getAttributionSource"):
            return self.jnew(("obj", {"kind": name[3:], "uid": self.android["uid"]}))
        return 0

    # ------------------------------------------------------------ the virtual file system
    def vfs_open(self, path, flags):
        path = self.cstr(path).decode()
        if os.environ.get("EMU_LOG_DLADDR"):
            elog("emu: openat(\"%s\", 0x%x) from x30 E+0x%x (icount %d)" % (path, flags, self.reg(30) - BASE, self.icount))
        real = None
        if path in ("/dev/urandom", "/dev/random", "/dev/arandom"):   # the engine draws its nonces from here: an endless
            fd = self.next_fd                                 # stream (seeded, so that a replay repeats itself)
            self.next_fd += 1
            self.fds[fd] = {"path": path, "real": None, "pos": 0, "data": b"", "size": -1, "random": True}
            return fd
        if path.endswith("/base.apk"):
            real = self.o.apk
        elif path.endswith(".so"):
            cand = os.path.join(self.o.libdir, os.path.basename(path))
            if os.path.exists(cand):
                real = cand
        if real is None or not os.path.exists(real):
            self.calls.append(("open %s" % path, "no such file"))
            return -2
        fd = self.next_fd
        self.next_fd += 1
        self.fds[fd] = {"path": path, "real": real, "pos": 0, "data": None, "size": os.path.getsize(real)}
        return fd

    def vfs_read(self, fd, count, offset=None):
        f = self.fds.get(fd)
        if f is None:
            return None
        if f.get("random"):
            d0 = rnd(self, count)
            if d0 is not None:
                self.calls.append(("read %d bytes of %s" % (count, f["path"]), "given"))
                return d0
            if not hasattr(self, "rng"):
                import random
                self.rng = random.Random(0x5EED ^ getattr(self.o, "pid", 0))
            d = self.rng.getrandbits(8 * count).to_bytes(count, "little")
            self.calls.append(("read %d bytes of %s" % (count, f["path"]), "given"))
            return d
        if f["data"] is None:
            f["data"] = open(f["real"], "rb").read()
        pos = f["pos"] if offset is None else offset
        d = f["data"][pos:pos + count]
        if offset is None:
            f["pos"] += len(d)
        self.calls.append(("read %d bytes at 0x%x of %s" % (count, pos, f["path"]), "%d read" % len(d)))
        return d

    def mmap(self, length):
        p = self.mmnext
        self.mmnext = (self.mmnext + length + PAGE - 1) & ~(PAGE - 1)
        if self.mmnext > 0x80000000000:
            raise Stop("the emulator's memory for mmap is used up")
        self.map(p, length)
        return p


# ---------------------------------------------------------------- system calls
SYSCALL_NAMES = {56: "openat", 57: "close", 62: "lseek", 63: "read", 64: "write", 67: "pread64", 78: "readlinkat", 79: "newfstatat",
                 80: "fstat", 93: "exit", 94: "exit_group", 96: "set_tid_address", 98: "futex", 99: "set_robust_list", 113: "clock_gettime",
                 122: "sched_setaffinity", 123: "sched_getaffinity", 135: "sigprocmask", 160: "uname", 167: "prctl", 172: "getpid",
                 178: "gettid", 214: "brk", 215: "munmap", 222: "mmap", 226: "mprotect", 233: "madvise", 278: "getrandom", 293: "rseq",
                 23: "dup", 24: "dup3"}


def sys_unknown(e, a):
    """a system call this emulator does not know: what the kernel says of one it does not have (-ENOSYS), and one line per
    call site (21 Dec 2026: it answered 0, and a loop of the authorisation's real path -- `dup`, reached once the engine's
    import table was the phone's -- never ended: 6.6 million lines in 26 minutes)"""
    pc = e.uc.reg_read(PC) - BASE
    if not hasattr(e, "unknown_svc"):
        e.unknown_svc = set()
    if (e.calls[-1][0], pc) not in e.unknown_svc:
        e.unknown_svc.add((e.calls[-1][0], pc))
        log("emu: system call %s at E+0x%x is not emulated - returns -ENOSYS (x0..x5 = %s)" % (e.calls[-1][0], pc, " ".join("0x%x" % x for x in a[:6])))
    return -38


def sys_dup(e, a):
    """dup(fd): the lowest number that is not open -- the application has 0, 1, 2 and what it opened here; above 1024 EMFILE,
    so that a loop which means to use up the descriptors ends"""
    if a[0] > 2 and a[0] not in e.fds:
        return -9                                   # EBADF
    n = 3
    while n in e.fds:
        n += 1
    if n >= 1024:
        return -24                                  # EMFILE
    e.fds[n] = dict(e.fds.get(a[0], {"path": "<%d>" % a[0], "real": None, "pos": 0, "data": b"", "size": -1, "random": False}))
    return n


def sys_dup3(e, a):
    """dup3(old, new, flags): new is made a copy of old (EINVAL for the same number)"""
    if a[0] == a[1]:
        return -22
    if a[0] > 2 and a[0] not in e.fds:
        return -9
    if a[1] > 2:
        e.fds.pop(a[1], None)
    e.fds[a[1]] = dict(e.fds.get(a[0], {"path": "<%d>" % a[0], "real": None, "pos": 0, "data": b"", "size": -1, "random": False}))
    return a[1]


def sys_openat(e, a):
    rv = e.vfs_open(a[1], a[2])
    if rv < 0:
        return -2
    return rv


def _elog_read(kind, e, a, n):
    if os.environ.get("EMU_LOG_COPIES"):
        f = e.fds.get(a[0]) or {}
        elog("emu: %s fd %d (%s) %d byte(s) at +%#x into 0x%x (icount %d)" % (kind, a[0], f.get("path"), n, f.get("pos", 0) - n, a[1], e.icount))


def sys_read(e, a):
    d = e.vfs_read(a[0], a[2])
    if d is None:
        return -9
    e.wr(a[1], d)
    _elog_read("read", e, a, len(d))
    return len(d)


def sys_pread(e, a):
    d = e.vfs_read(a[0], a[2], a[3])
    if d is None:
        return -9
    e.wr(a[1], d)
    _elog_read("pread", e, a, len(d))
    return len(d)


def sys_lseek(e, a):
    f = e.fds.get(a[0])
    if f is None:
        return -9
    if a[2] == 2:
        f["pos"] = f["size"] + s64(a[1])
    elif a[2] == 1:
        f["pos"] += s64(a[1])
    else:
        f["pos"] = s64(a[1])
    e.calls.append(("lseek %d" % a[2], "0x%x" % f["pos"]))
    return f["pos"]


def sys_fstat(e, a):
    f = e.fds.get(a[0])
    if f is None:
        return -9
    b = bytearray(128)                                  # struct stat: the size at offset 48
    struct.pack_into("<Q", b, 48, f["size"])
    e.wr(a[1], bytes(b))
    return 0


def rnd(e, n):
    """n bytes from the sources of random bytes, as --random HEXBYTES says (repeated); None without --random"""
    pat = getattr(e.o, "random", None)
    return None if not pat else (pat * (n // len(pat) + 1))[:n]


def sys_getrandom(e, a):
    d = rnd(e, a[1]) or bytes((i * 37 + 11) % 256 for i in range(a[1]))
    e.wr(a[0], d)
    return a[1]


def c_getuid(e, a):                                   # the application's identity as it was on the phone
    return e.android["uid"]


def c_getpid(e, a):
    return getattr(e.o, "pid", 12345)


def c_gettid(e, a):                                      # the imported gettid: --self-tid, else the thread of the capture
    return getattr(e.o, "self_tid", None) or getattr(e.o, "tid", 12345)


def c_sysconf(e, a):                                   # what bionic answers on the phone (arm64: _SC_PAGESIZE is 0x27)
    n = a[0] & 0xffffffffffffffff
    return {0x27: PAGE, 0x20: PAGE, 0x2: 100, 0x4e: 8, 0x1e: 8, 0x62: 256, 0x29: e.android.get("sdk", 37)}.get(n, 0)


def c_getauxval(e, a):
    n = a[0] & 0xffffffffffffffff
    if n == 6:                                           # AT_PAGESZ
        return PAGE
    if n == 25:                                          # AT_RANDOM: 16 bytes
        if not getattr(e, "at_random", 0):
            e.at_random = e.alloc(16)
            e.wr(e.at_random, bytes(range(16)))
        return e.at_random
    if n == 11:                                          # AT_UID
        return e.android["uid"]
    return 0                                             # AT_HWCAP, AT_SECURE and the rest: 0


def sys_clock(e, a):
    """clock_gettime: clock 0 is the wall clock, clocks 1 and 7 (monotonic, boottime) count from the phone's boot"""
    sec = e.time()
    boot = getattr(e.o, "boot_epoch", None)
    still = 0 if getattr(e.o, "clock_still", False) else e.icount // 2     # --clock-still: the handler of the hook (mini/notif.c) answers the same reading every time
    if getattr(e.o, "boot_ns", None) is not None and a[0] in (1, 7):     # --boot-ns: the exact nanoseconds of the boottime clock
        t = e.o.boot_ns + still
        e.wr(a[1], struct.pack("<qq", t // 1000000000, t % 1000000000))
        return 0
    if getattr(e.o, "wall_ns", None) is not None and a[0] not in (1, 7):
        t = e.o.wall_ns + still
        e.wr(a[1], struct.pack("<qq", t // 1000000000, t % 1000000000))
        return 0
    if a[0] in (1, 7) and boot is not None:
        t = int(e.o.clock_f * 1000000000) - int(boot * 1000000000)
        if t < 0:
            t = 0
        e.wr(a[1], struct.pack("<qq", t // 1000000000, t % 1000000000))
        return 0
    e.wr(a[1], struct.pack("<qq", sec, int((getattr(e.o, "clock_f", sec) - sec) * 1000000000)))
    return 0


def sys_mmap(e, a):
    if a[0]:
        return -22
    return e.mmap(a[1])


def sys_brk(e, a):
    return e.mmnext


def sys_readlinkat(e, a):
    t = e.cstr(a[1])
    m = re.match(rb"^/proc/self/fd/(\d+)$", t or b"")
    link = None
    if t == b"/proc/self/exe":
        link = b"/system/bin/app_process64"
    elif m and int(m.group(1)) in e.fds:
        link = e.fds[int(m.group(1))]["path"].encode()
    if link is None:
        return -2
    e.wr(a[2], link[:a[3]] + b"\0")
    return len(link)


def sys_exit(e, a):
    raise Stop("exit(%d)" % a[0])


SYSCALLS = {
    56: sys_openat, 57: lambda e, a: 0 if e.fds.pop(a[0], None) is not None else -9, 62: sys_lseek, 63: sys_read, 67: sys_pread,
    78: sys_readlinkat, 80: sys_fstat, 93: sys_exit, 94: sys_exit, 96: lambda e, a: 4242, 98: lambda e, a: 0, 99: lambda e, a: 0,
    113: sys_clock, 122: lambda e, a: 0, 123: lambda e, a: (e.wr(a[2], b"\xff" * min(a[1], 8)), min(a[1], 8))[1] if a[1] else 0,
    135: lambda e, a: 0, 160: lambda e, a: (e.wr(a[0], b"Linux\0" + b"\0" * 64), 0)[1], 167: lambda e, a: 0, 172: lambda e, a: getattr(e.o, "self_pid", None) or 4242,
    178: lambda e, a: getattr(e.o, "self_tid", None) or getattr(e.o, "self_pid", None) or 4242, 214: sys_brk, 215: lambda e, a: 0, 222: sys_mmap, 226: lambda e, a: 0, 233: lambda e, a: 0,
    278: sys_getrandom, 293: lambda e, a: 0, 291: lambda e, a: -2, 79: lambda e, a: -2, 48: lambda e, a: -2, 29: lambda e, a: -25,
    25: lambda e, a: 0, 64: lambda e, a: a[2], 23: sys_dup, 24: sys_dup3,
}


# ---------------------------------------------------------------- the C library
def c_memcpy(e, a):
    if a[2]:
        if a[2] >= 4096 and os.environ.get("EMU_LOG_COPIES"):
            elog("emu: copy 0x%x -> 0x%x, %d byte(s) (icount %d)" % (a[1], a[0], a[2], e.icount))
        e.wr(a[0], e.rd(a[1], a[2]))
    return a[0]


def c_memset(e, a):
    if a[2]:
        e.wr(a[0], bytes([a[1] & 0xFF]) * a[2])
    return a[0]


def c_memcmp(e, a):
    x, y = e.rd(a[0], a[2]), e.rd(a[1], a[2])
    r_ = (x > y) - (x < y)
    if os.environ.get("EMU_LOG_DLADDR"):                  # what is compared (the certificate of the APK's signing block, on the phone)
        same = sum(1 for i in range(min(len(x), len(y))) if x[i] == y[i])
        elog("emu: memcmp(0x%x, 0x%x, %d) -> %d (%d byte(s) equal of %d)" % (a[0], a[1], a[2], r_, same, a[2]))
    return r_


def c_strlen(e, a):
    s = e.cstr(a[0])
    return len(s) if s is not None else 0


_STRCMP_SEEN = set()


def c_strcmp(e, a):
    x, y = e.cstr(a[0]) or b"", e.cstr(a[1]) or b""
    if os.environ.get("EMU_DEBUG_FILE") and len(_STRCMP_SEEN) < 60:     # what the engine compares (the names it looks for)
        k_ = (x[:80], y[:80])
        if k_ not in _STRCMP_SEEN:
            _STRCMP_SEEN.add(k_)
            elog("emu: strcmp(%r, %r) -> %d" % (x[:100], y[:100], (x > y) - (x < y)))
    return ((x > y) - (x < y)) & 0xFFFFFFFF


def c_strncmp(e, a):
    x, y = (e.cstr(a[0]) or b"")[:a[2]], (e.cstr(a[1]) or b"")[:a[2]]
    return ((x > y) - (x < y)) & 0xFFFFFFFF


def c_malloc(e, a):
    return e.alloc(a[0])


def c_calloc(e, a):
    p = e.alloc(a[0] * a[1])
    e.wr(p, b"\0" * (a[0] * a[1]))
    return p


def c_realloc(e, a):
    p = e.alloc(a[1])
    if a[0] and a[1]:
        e.wr(p, e.rd(a[0], a[1]))
    return p


def c_strchr(e, a):
    s = e.cstr(a[0]) or b""
    ch = a[1] & 0xFF
    if ch == 0:
        return a[0] + len(s)
    i = s.find(bytes([ch]))
    return a[0] + i if i >= 0 else 0


def c_strrchr(e, a):
    s = e.cstr(a[0]) or b""
    i = s.rfind(bytes([a[1] & 0xFF]))
    return a[0] + i if i >= 0 else 0


def c_strstr(e, a):
    s, n = e.cstr(a[0]) or b"", e.cstr(a[1]) or b""
    i = s.find(n)
    return a[0] + i if i >= 0 else 0


def c_memchr(e, a):
    d = e.rd(a[0], a[2])
    i = d.find(bytes([a[1] & 0xFF]))
    return a[0] + i if i >= 0 else 0


def c_strcpy(e, a):
    s = e.cstr(a[1]) or b""
    e.wr(a[0], s + b"\0")
    return a[0]


def c_strdup(e, a):
    return e.put(e.cstr(a[0]) or b"")


def c_strtol(e, a):
    s = (e.cstr(a[0]) or b"").split(b"\0")[0].strip()
    m = re.match(rb"[+-]?[0-9a-fA-Fx]+", s)
    try:
        v = int(m.group(0), 0) if m else 0
    except ValueError:
        v = 0
    if a[1]:
        e.w64(a[1], a[0] + (len(m.group(0)) if m else 0))
    return v & 0xFFFFFFFFFFFFFFFF


def c_snprintf(e, a):
    """snprintf(str, n, fmt, ...), __snprintf_chk(str, n, flag, slen, fmt, ...), __vsnprintf_chk(str, n, flag, slen, fmt, va)"""
    name = e.calls[-1][0]
    if name in ("snprintf", "vsnprintf"):
        dst, size, fi = a[0], a[1], 2
    elif name in ("__snprintf_chk", "__vsnprintf_chk"):
        dst, size, fi = a[0], a[1], 4
    else:
        dst, size, fi = a[0], (1 << 64), 3 if name in ("__sprintf_chk", "__vsprintf_chk") else 2
    fmt = e.cstr(a[fi]) or b""
    if name.startswith("__v") or name == "vsnprintf":
        vals = e.va_from(a[fi + 1])
    else:
        vals = a[fi + 1:8] + [e.u64(e.uc.reg_read(SP) + 8 * k) for k in range(10)]
    s = e.format(fmt, vals)
    if size:
        e.wr(dst, s[:size - 1] + b"\0")
    return len(s)


def c_sprintf(e, a):
    """sprintf(str, fmt, ...), __sprintf_chk(str, flag, slen, fmt, ...), __vsprintf_chk(str, flag, slen, fmt, va)"""
    name = e.calls[-1][0]
    if name == "sprintf":
        dst, fi = a[0], 1
    else:
        dst, fi = a[0], 3
    fmt = e.cstr(a[fi]) or b""
    if name.startswith("__v"):
        vals = e.va_from(a[fi + 1])
    else:
        vals = a[fi + 1:8] + [e.u64(e.uc.reg_read(SP) + 8 * k) for k in range(10)]
    s = e.format(fmt, vals)
    e.wr(dst, s + b"\0")
    return len(s)


def c_android_log(e, a):
    """__android_log_print(prio, tag, fmt, ...), __android_log_write(prio, tag, text), __android_log_buf_write(buf, prio, tag, text)"""
    name = e.calls[-1][0]
    if name == "__android_log_print":
        prio, tag, fmt = a[0], e.cstr(a[1]), e.cstr(a[2])
        vals = a[3:8] + [e.u64(e.uc.reg_read(SP) + 8 * k) for k in range(10)]
        text = e.format(fmt or b"", vals)
    elif name == "__android_log_vprint":
        prio, tag, fmt = a[0], e.cstr(a[1]), e.cstr(a[2])
        text = e.format(fmt or b"", e.va_from(a[3]))
    elif name == "__android_log_buf_write":
        prio, tag, text = a[1], e.cstr(a[2]), e.cstr(a[3]) or b""
    else:
        prio, tag, text = a[0], e.cstr(a[1]), e.cstr(a[2]) or b""
    line = "%s/%s: %s" % ("?VDIWEF"[prio & 7] if prio < 7 else "?", (tag or b"?").decode("utf-8", "replace"), text.decode("utf-8", "replace"))
    e.lines.append(line)
    e.calls.append(("LOG " + line[:300], ""))
    return 0


def c_pthread_once(e, a):
    if e.once.get(a[0]):
        return 0
    e.once[a[0]] = 1
    return e.call_guest(a[1], [])


def c_dl_iterate(e, a):
    """dl_iterate_phdr(callback, data): the engine's own program headers, then Roblox's library"""
    modules = []
    mp = getattr(e.o, "maps", None)
    if mp and os.path.exists(mp):                         # the modules as the phone had them: its maps (the engine's header in
        by = {}                                           # memory is scrambled, and the other libraries are not in the emulator)
        for l in open(mp):
            m = re.match(r"([0-9a-f]+)-([0-9a-f]+) (\S+) ([0-9a-f]+) \S+ \S+\s*(\S.*)", l)
            if not m:
                continue
            st, en, perms, off, name = int(m.group(1), 16), int(m.group(2), 16), m.group(3), int(m.group(4), 16), m.group(5).strip()
            if not name or name.startswith("["):
                continue
            d = by.setdefault(name, {"base": st, "end": en, "segs": [], "zero": None})
            d["base"], d["end"] = min(d["base"], st), max(d["end"], en)
            if off == 0 and d["zero"] is None:
                d["zero"] = st                              # where the file's first page is: the load address
            g = d["segs"]
            if g and g[-1][1] == st and g[-1][2] == perms and g[-1][3] == off:
                g[-1][1] = en
            else:
                g.append([st, en, perms, off])
        for name, d in by.items():
            base = d["zero"] if d["zero"] is not None else d["base"]
            ph = e.alloc(56 * len(d["segs"]))
            for k, (st, en, perms, off) in enumerate(d["segs"]):
                fl = (4 if perms[0] == "r" else 0) | (2 if perms[1] == "w" else 0) | (1 if perms[2] == "x" else 0)
                e.wr(ph + 56 * k, struct.pack("<IIQQQQQQ", 1, fl, off, st - base, st - base, en - st, en - st, 0x1000))
            modules.append((base, name, ph, len(d["segs"])))
    if not modules:                                       # no maps: the engine alone, from its header page
        hdr = BASE + 0x40
        modules = [(BASE, LIB_PATH, hdr, min(e.u32(BASE + 0x38), 64))]
    calls = []
    for i, (addr, path, phdr, n) in enumerate(modules):
        info = e.alloc(80)
        e.w64(info, addr)
        e.w64(info + 8, e.cstr_ptr(path))
        e.w64(info + 16, phdr)
        e.wr(info + 24, struct.pack("<HHHHQ", n, 1, 0, 0, 0))
        calls.append((a[0], [info, 80, a[1]]))
    e.calls.append(("dl_iterate_phdr: %d module(s)" % len(modules), ""))
    return e.call_guest(calls[0][0], calls[0][1], 0, chain=calls[1:])


RBX_BASE = 0x7100000000


def module_of(e, addr):
    """(name, load address) of the module that holds an address on the phone, from the capture's maps; the
    functions this emulator answers for the C library count as the phone's libc"""
    mods = getattr(e, "phone_modules", None)
    if mods is None:
        mods = e.phone_modules = []
        mp = getattr(e.o, "maps", None)
        if mp and os.path.exists(mp):
            by = {}
            for l in open(mp):
                m = re.match(r"([0-9a-f]+)-([0-9a-f]+) (\S+) ([0-9a-f]+) \S+ \S+\s*(\S.*)", l)
                if not m:
                    continue
                st, en, off, name = int(m.group(1), 16), int(m.group(2), 16), int(m.group(4), 16), m.group(5).strip()
                if not name or name.startswith("["):
                    continue
                d = by.setdefault(name, [st, en, None])
                d[0], d[1] = min(d[0], st), max(d[1], en)
                if off == 0 and d[2] is None:
                    d[2] = st
            mods = e.phone_modules = [(v[0], v[1], v[2] if v[2] is not None else v[0], k) for k, v in by.items()]
            e.phone_libc = next((m for m in e.phone_modules if m[3].endswith("/libc.so")), None)
    for lo, hi, load, name in mods:
        if lo <= addr < hi:
            return name, load
    return None, 0


def c_dladdr(e, a):
    info = a[1]
    if os.environ.get("EMU_LOG_DLADDR"):                  # what the engine asks dladdr about (a module's range, its own base)
        elog("emu: dladdr(0x%x = E+0x%x) from x30 0x%x (E+0x%x), info 0x%x: %s load 0x%x" % ((a[0], a[0] - BASE, e.reg(30), e.reg(30) - BASE, info) + module_of(e, a[0])))
    if IMPORTS <= a[0] < IMPORTS + 0x10000:       # a function this emulator answers for the C library
        libc = getattr(e, "phone_libc", None)
        e.w64(info, e.cstr_ptr(libc[3] if libc else "/apex/com.android.runtime/lib64/bionic/libc.so"))
        e.w64(info + 8, libc[2] if libc else 0x7E00000000)
        nm = e.imports.get(a[0])
        e.w64(info + 16, e.cstr_ptr(nm) if nm else 0)
        e.w64(info + 24, a[0])
        return 1
    name, load = module_of(e, a[0])
    if BASE <= a[0] < BASE + ENGINE_SIZE or (name and name.endswith("/" + os.path.basename(LIB_PATH))):
        e.w64(info, e.cstr_ptr(LIB_PATH))
        e.w64(info + 8, BASE)
        e.w64(info + 16, 0)
        e.w64(info + 24, 0)
        return 1
    if name:
        e.w64(info, e.cstr_ptr(name))
        e.w64(info + 8, load)
        e.w64(info + 16, 0)
        e.w64(info + 24, 0)
        return 1
    return 0


def c_fortify(e, a):
    raise Stop("the engine called %s (%s)" % (e.calls[-1][0], ", ".join("0x%x" % x for x in e.calls[-1][1])))


def c_zero(e, a):
    return 0


LIBC = {}


def fn(f, *names):
    for n in names:
        LIBC[n] = f
    return f


fn(c_memcpy, "memcpy", "__memcpy_chk", "memmove", "__memmove_chk")
fn(c_memset, "memset", "__memset_chk")
fn(c_memcmp, "memcmp", "bcmp", "timingsafe_bcmp")
fn(c_strlen, "strlen")
fn(c_strcmp, "strcmp")
fn(c_strncmp, "strncmp")
fn(c_malloc, "malloc")
fn(c_calloc, "calloc")
fn(c_realloc, "realloc", "reallocarray")
fn(lambda e, a: 0, "free")
fn(c_strchr, "strchr")
fn(c_strrchr, "strrchr")
fn(c_strstr, "strstr", "strcasestr")
fn(c_memchr, "memchr")
fn(c_strcpy, "strcpy", "__strcpy_chk", "stpcpy", "__stpcpy_chk", "strncpy", "__strncpy_chk", "stpncpy", "__stpncpy_chk")
fn(c_strdup, "strdup", "strndup")
fn(c_strtol, "strtol", "strtoul", "strtoll", "strtoull", "atoi", "atol")
fn(c_snprintf, "snprintf", "__snprintf_chk", "__vsnprintf_chk", "vsnprintf")
fn(c_sprintf, "sprintf", "__sprintf_chk", "__vsprintf_chk", "vsprintf")
fn(c_android_log, "__android_log_print", "__android_log_write", "__android_log_buf_write", "__android_log_vprint", "__android_log_btwrite")
fn(c_pthread_once, "pthread_once")
fn(lambda e, a: 0, "pthread_mutex_lock", "pthread_mutex_unlock", "pthread_mutex_init", "pthread_mutex_destroy", "pthread_mutex_trylock",
   "pthread_rwlock_rdlock", "pthread_rwlock_wrlock", "pthread_rwlock_unlock", "pthread_rwlock_init", "pthread_rwlock_destroy",
   "pthread_mutexattr_init", "pthread_mutexattr_destroy", "pthread_mutexattr_settype", "pthread_attr_init", "pthread_attr_destroy",
   "pthread_attr_setdetachstate", "pthread_attr_setstacksize", "pthread_cond_broadcast", "pthread_cond_signal", "pthread_cond_wait",
   "pthread_cond_init", "pthread_cond_destroy", "pthread_detach", "pthread_setname_np", "pthread_condattr_init", "pthread_condattr_destroy",
   "pthread_key_delete", "pthread_sigmask", "sigaction", "sigprocmask", "sigemptyset", "sigaddset", "sigaltstack", "pthread_kill")
def c_pthread_create(e, a):                            # the thread is not started here; its routine is noted (--then pthread:N runs it later)
    e.calls.append(("pthread_create", "0x%x" % a[2]))
    e.thread_routines.append((a[2], a[3]))
    if os.environ.get("EMU_LOG_DLADDR"):
        elog("emu: pthread_create(start 0x%x = E+0x%x, arg 0x%x)" % (a[2], a[2] - BASE, a[3]))
    return 0


fn(c_pthread_create, "pthread_create")
fn(lambda e, a: 4242, "pthread_self", "pthread_gettid_np", "gettid", "getpid")
fn(lambda e, a: 10526, "getuid", "geteuid")
fn(c_dl_iterate, "dl_iterate_phdr")
fn(c_dladdr, "dladdr")
fn(lambda e, a: 0, "futex", "__futex_wait", "__futex_wake")
fn(lambda e, a: e.errno_ptr, "__errno", "__errno_location")
fn(lambda e, a: e.mmap(a[1]), "mmap", "mmap64")
fn(lambda e, a: 0, "munmap", "mprotect", "madvise", "mlock", "munlock")
fn(sys_read, "read", "__read_chk", "pread", "pread64", "__pread64_chk", "__pread_chk")
fn(lambda e, a: 0 if e.fds.pop(a[0], None) is not None else -9, "close")
fn(lambda e, a: e.vfs_open(a[0], a[1]), "__open_2", "open", "open64")
fn(sys_lseek, "lseek", "lseek64")
fn(sys_getrandom, "getrandom")
fn(sys_clock, "clock_gettime")
fn(lambda e, a: (e.wr(a[1], b"37\0"), 2)[1] if e.cstr(a[0]) == b"ro.build.version.sdk" else 0, "__system_property_get")
fn(lambda e, a: e.syscall(a[0], [a[1], a[2], a[3], a[4], a[5], a[6]]), "syscall")
fn(c_getauxval, "getauxval", "__getauxval")
fn(c_getuid, "getuid", "geteuid")
fn(c_getuid, "getgid", "getegid")
fn(c_getpid, "getpid")
fn(c_gettid, "gettid")
fn(c_sysconf, "sysconf", "getpagesize")
fn(c_zero, "dlerror", "dlopen", "dlsym", "dlclose", "android_dlopen_ext", "android_get_application_target_sdk_version",
   "android_get_device_api_level", "android_set_abort_message", "__cxa_atexit", "__cxa_finalize", "__register_atfork",
   "__cxa_guard_abort", "__cxa_guard_release", "getenv",
   "fstat", "fstat64", "stat", "stat64", "fstatat", "fstatat64", "lstat", "lstat64", "readlink", "realpath", "getcwd",
   "access", "faccessat", "opendir", "readdir", "closedir", "fopen", "fdopen", "fflush", "fclose", "fwrite", "fputs",
   "puts", "putc", "fseek", "ftell", "fileno", "ferror", "feof", "setvbuf", "rewind", "remove", "rename", "unlink",
   "sscanf", "__isoc99_sscanf", "fscanf", "qsort", "bsearch", "mallopt", "malloc_info", "strerror_r", "iconv_open",
   "iconv_close", "setlocale", "nanosleep", "usleep", "sleep", "sched_yield", "prctl", "gettimeofday", "clock_getres",
   "time", "uname", "sysinfo", "strerror_r", "getline", "getdelim", "fgets", "__fread_chk", "fread", "aligned_alloc",
   "posix_memalign", "memalign", "valloc", "pvalloc", "strlcpy", "strlcat", "__strlcpy_chk", "__strlcat_chk", "strcat",
   "strncat", "__strcat_chk", "__strncat_chk", "strtod", "strtof", "isalpha", "isdigit", "isspace", "isalnum", "isupper",
   "islower", "ispunct", "isprint", "iscntrl", "isxdigit", "toupper", "tolower", "abs", "labs", "llabs", "pthread_key_create",
   "pthread_getspecific", "pthread_setspecific", "sched_getaffinity", "sched_setaffinity", "mlockall", "munlockall",
   "process_vm_readv", "process_vm_writev", "write", "writev", "pwrite64", "__write_chk", "memfd_create", "shm_open",
   "getpwuid", "getpwnam", "nl_langinfo", "__emutls_get_address", "__getauxval", "pthread_attr_getstacksize",
   "pthread_attr_getdetachstate", "pthread_rwlock_tryrdlock", "pthread_rwlock_trywrlock", "pthread_cond_timedwait",
   "__cxa_thread_atexit_impl", "__cxa_thread_atexit", "__cxa_guard_acquire")
fn(c_fortify, "__stack_chk_fail", "__stack_chk_fail_abort", "abort", "__assert2", "__assert", "__fortify_fatal", "__cxa_throw",
   "__cxa_pure_virtual", "__cxa_bad_typeid", "__cxa_rethrow", "_exit", "exit", "__cxa_begin_catch", "__cxa_end_catch",
   "__cxa_allocate_exception", "__cxa_free_exception", "__cxa_call_unexpected", "__cxa_begin_catch", "_Unwind_Resume",
   "_Unwind_RaiseException", "__gxx_personality_v0", "__cxa_type_match", "__cxa_atexit", "longjmp", "siglongjmp")
fn(lambda e, a: e.cstr_ptr("Unknown error %d" % a[0]), "strerror")
fn(lambda e, a: 1, "__cxa_guard_acquire")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dumps", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))), help="holds dump-b4, dump-b6, run7-build12 ... (default: the work directory)")
    ap.add_argument("--apk", default="/storage/emulated/0/KawaiiDebug/base-original.apk", help="what a path ending in /base.apk opens as")
    ap.add_argument("--libdir", default="/storage/emulated/0/apks/lib/arm64-v8a", help="the app's native libraries on disk")
    ap.add_argument("--cert", choices=["kawaii", "debug"], default="kawaii", help="the certificate Android reports for the app")
    ap.add_argument("--cert-file", default=None, help="the DER certificate Android reports for the app, from this file (instead of --cert)")
    ap.add_argument("--trace", default=None, help="write the basic blocks executed by the natives marked with a + to this file")
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--debug", action="store_true", help="explain an unmapped access: the instruction and the registers")
    ap.add_argument("--fake-heap", action="store_true", help="memory outside the dumps (the Java and native heaps) is mapped zero-filled on demand")
    ap.add_argument("--calls", type=int, default=60, help="how many of the engine's calls to list after each native")
    ap.add_argument("--max-instructions", type=int, default=2000000000)
    ap.add_argument("--timeout", type=int, default=1800, help="seconds per native")
    ap.add_argument("--clock", type=int, default=1796637000, help="the wall-clock time the engine sees (seconds since 1970)")
    ap.add_argument("--patch", action="append", default=[], help="OFF:WORD - replace an instruction word (hex) before the natives run")
    ap.add_argument("natives", nargs="+", help="bootstrap | install | valid | begin [SOURCE] | queue [SOURCE] | authorize LEASE SIG; a + before a name traces it")
    o = ap.parse_args()
    if o.trace:
        o.trace = open(o.trace, "w")
    e = Emu(o)
    if not o.quiet:
        log("emu: engine at 0x%x from %d image piece(s); %d data words of the accepted bootstrap applied; Android reports the %s certificate"
            % (BASE, e.npieces, e.rwdiff_words, o.cert))
    for p in o.patch:
        off, word = p.split(":")
        e.patch(int(off, 16), int(word, 16))
    i = 0
    while i < len(o.natives):
        name = o.natives[i]
        trace = name.startswith("+")
        name = name.lstrip("+")
        if name not in NATIVES:
            log("emu: unknown native %r" % name)
            sys.exit(2)
        i += 1
        args = []
        if name in ("begin", "queue"):
            src = "print('hi')"
            if i < len(o.natives) and o.natives[i].lstrip("+") not in NATIVES:
                src = o.natives[i]
                i += 1
            args = [e.jstring(src), e.jstring("lab.lua")]
            if name == "queue":
                args += [e.jbytes(b""), e.jbytes(b"\0" * 64)]
        elif name == "authorize":
            args = [e.jbytes(bytes.fromhex(o.natives[i])), e.jbytes(bytes.fromhex(o.natives[i + 1]))]
            i += 2
        rv = e.call(name, e.env, e.jnew(("class", "KawaiiLuaRuntimeBridge")), *args, trace=trace)
        if name in ("install", "unload", "queue", "beginauthorization"):
            text = e.desc(rv)
        elif name in ("valid", "authorize", "suspend", "bootstrap", "installcrashguard", "revoke"):
            text = "true" if rv else "false"
        else:
            text = e.desc(rv)
        log("emu: %s -> %s   [%s; %.0f million instructions; %.1f s]" % (name, text[:300], e.stopped, e.icount / 1e6, e.last_time))
        if not o.quiet:
            shown = 0
            for c in e.calls:
                if c[0].startswith(("read ", "lseek")):
                    continue
                if shown >= o.calls and not c[0].startswith("LOG"):
                    continue
                shown += 1
                log("      %s %s" % (c[0], c[1] if isinstance(c[1], str) else " ".join("0x%x" % x for x in c[1])))
            if e.blocklog:
                log("      %d block(s) inside the engine traced" % len(e.blocklog))
        if e.stopped != "returned":
            log("emu: the last blocks: " + " ".join(("E+0x%x" % (a - BASE)) if BASE <= a < BASE + ENGINE_SIZE else "0x%x" % a for a in e.lastblocks[-30:]))
            log("emu: pc 0x%x, lr 0x%x, sp 0x%x" % (e.uc.reg_read(PC), e.uc.reg_read(LR), e.uc.reg_read(SP)))
            for f in e.faked[:20]:
                log("emu: memory outside the dumps read at 0x%x (size %d) from E+0x%x" % (f[1], f[2], f[0]))
            break
    if o.trace:
        o.trace.close()


if __name__ == "__main__":
    main()
