#!/usr/bin/env python3
"""The stubs of one engine version, found again without a hand: the one tap.

    pipeline.py truth  --native begin  ...      the genuine run of a native, with its log of the stream (once per version)
    pipeline.py chain  --chain time-begin ...   one experiment against that truth, followed until its run ends as the true one
    pipeline.py merge  ...                      the stubs of every chain in one table, for the emulator and for minihook.c
    pipeline.py verify --native begin ...       the genuine runs with the merged stubs: they must end as the truth did

Every check of the licence is a conditional jump of the engine's machine: the true run of a native goes one way,
a run with one bit of what the vendor's server signed flipped, or with every clock 200 seconds ahead, goes the
other way. The first fetch of the stream where the two differ is that jump; a window of the instructions around
it shows the register that holds the position the jump chose, and the instruction after the one that put it there
is where a stub goes (section 10 of engine-analysis/REPORT-vm-of-the-engine.md).

A chain starts with no stub, runs its experiment, finds the jump, adds the stub, runs again, and so on until the
experiment's run returns what the true run returns; whatever the stream still does differently after that is
data, not a decision. The chains:

    sig-authorize      one bit of the lease's signature flipped            nativeAuthorize
    permit-queue-N     one bit of the N-th line of the permit flipped      nativeQueue
    time-valid         every clock 200 seconds ahead                       nativeAuthorizationValid
    time-begin         every clock 200 seconds ahead                       nativeBeginExecution
    time-queue         every clock 200 seconds ahead                       nativeQueue

What a run costs, and what is done about it. Every replay of a native is the whole native from its first instruction (the
emulator cannot be stopped and taken up again in the middle of a run), so the work of a chain is in how many replays it
makes and what each does per instruction:

  - the stream is logged light (--fetch-light: the number, the handler and the address of a fetch; all this file reads);
    the full log reads 36 registers for each fetch and works its key back;
  - a window (--live-at) opens where it is: the run is stopped in the memory hook of its fetch's load, the load's
    registers put back, and taken up at that load with the recording's hooks, so that nothing is called per
    instruction, per memory access or per block before it (emu/window.py);
  - the replays do not count their blocks (--no-block-count: a Python call on every block); the truth does, and its
    number sets the instruction limit of the replays;
  - the runs of an iteration go side by side (the experiment beside the genuine stream with the same stubs), and when
    the stub of the iteration before moved the run on, these two record the windows of the new jump on the way: a pair
    of replays instead of three.

What a new vendor version still needs by hand: a capture of its genuine runs on the phone (the flag
KawaiiDebug/capture), its profile in emu.py and its natives below in NATIVES, and its names in vendornames.py.
Everything after that is this file, run by .github/workflows/stub-pipeline.yml. The emulator is the one of this
repository (engine-analysis/emu): engine-analysis/emu/selftest.py is its own check, on the machine that will run.
"""
import argparse
import glob
import gzip
import json
import os
import re
import struct
import signal
import subprocess
import sys
import time
try:
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
except ImportError:          # a run's plan only reads the tables below
    md = None

BASE = 0x7aacebf000            # where the emulator loads the engine
MEET = 4                       # instructions in a row by which two paths are known to have met again
SYNC = 12                      # find_select: instructions in a row that must be the same where two parted paths meet again
MIN_RUN = 48                   # ... and the number of lines the two runs then keep to the same instructions
CAVE0 = 0x2459100              # the zeroed cave at the start of the protected segment (the stubs live there): 1.9.2 .. 1.9.4
CAVE = {"2.0.1": 0x26fd100}    # where it is in the builds whose protected segment lies elsewhere (emu.py: PROFILE, vmcode)


def cave_of(version):
    """the first cave of a vendor build: the zeroed start of the VM's code, 0x100 bytes in"""
    return CAVE.get(version, CAVE0)
PC_RELATIVE = ("adrp", "b", "bl", "br", "cbz", "cbnz", "tbz", "tbnz")

# the natives' addresses by version (emu.py's PROFILE has the same)
NATIVES = {
    "1.9.2": {"bootstrap": 0x123420c, "install": 0x122f7dc, "valid": 0x1233a90, "begin": 0x1230398, "queue": 0x1230b60,
              "authorize": 0x12329dc, "beginauthorization": 0x1231924},
    "1.9.3": {"bootstrap": 0x123424c, "install": 0x122f81c, "valid": 0x1233ad0, "begin": 0x12303d8, "queue": 0x1230ba0,
              "authorize": 0x1232a1c, "beginauthorization": 0x1231964},
    "1.9.4": {"bootstrap": 0x123430c, "install": 0x122f8dc, "valid": 0x1233b90, "begin": 0x1230498, "queue": 0x1230c60,
              "authorize": 0x1232adc, "beginauthorization": 0x1231a24},
    "2.0.1": {"bootstrap": 0x13896b4, "install": 0x1380eec, "valid": 0x1388b9c, "begin": 0x138225c, "queue": 0x1382a24,
              "authorize": 0x1386adc, "beginauthorization": 0x13842a0},
    # read from the file's own dynamic section (SYMTAB/STRTAB/GNU_HASH off its intact PT_DYNAMIC program header,
    # the section headers are stripped): 26 Dec 2026, libzstd-jni-1.5.7-6.so of base_210.apk. CAVE for 2.1.0 is not
    # known yet - its protected segment's start needs a live capture's rw-/r-x map (as 2.0.2's was found), not a
    # content guess (a capstone decode-ratio scan of a live dump gave two conflicting candidates and is not trusted).
    "2.1.0": {"bootstrap": 0x139659c, "install": 0x138b9cc, "valid": 0x1394600, "begin": 0x138cf10, "queue": 0x138df28,
              "authorize": 0x139194c, "beginauthorization": 0x138f9c4},
}
CHAIN_SPEC = {               # what a chain does to the genuine run
    "sig-authorize": {"native": "authorize", "tamper": "2:0:0", "what": "the signature of the lease (nativeAuthorize)"},
    "time-valid": {"native": "valid", "shift": 200, "what": "the age of the authorisation (nativeAuthorizationValid)"},
    "time-begin": {"native": "begin", "shift": 200, "what": "the age of the authorisation (nativeBeginExecution)"},
    "time-queue": {"native": "queue", "shift": 200, "what": "the age of the authorisation (nativeQueue)"},
}
PERMIT_LINES = 6              # the chains permit-queue-1 .. permit-queue-N flip one bit of one line each
CAPTURE_NAME = {"valid": "authorizationvalid"}     # the capture's files are named cap-<pid>-<call>-<this>


# -------------------------------------------------------------------------------------------- the stubs' words

def movz(r, v):
    return 0xD2800000 | ((v & 0xFFFF) << 5) | r


def movk(r, v):
    return 0xF2A00000 | ((v >> 16) << 5) | r


def mov3(r, v):
    """a 48-bit constant in three words: movz, movk lsl 16, movk lsl 32"""
    return [movz(r, v), 0xF2A00000 | (((v >> 16) & 0xFFFF) << 5) | r, 0xF2C00000 | (((v >> 32) & 0xFFFF) << 5) | r]


def stub_words(site, cave, reg, pairs, d0, d1, reg2=None, absolute=False, middle=False):
    """the words of one stub (those of engine-analysis/patchkit-stubgen.py, which wrote the first by hand): in its
    cave, and the two that replace the site's own. pairs: [(refused, accepted)] of the stream's positions, one per
    branch that chooses at this site. Kinds: the position as an offset in the register (reg2 None); as an address,
    the engine's base plus the position (absolute: the stub carries BASE, three words per position); the offset in
    the register while the pointer of the stream keeps the address (reg2: the pointer, made anew in the stub).
    With one branch each kind keeps its first layout; with several, one comparison per branch.
    middle: the site is the instruction that chooses the position itself and the one after it (nothing after it can
    run in the cave: a call follows at once); in the stub the first displaced word runs before the comparison (it is
    the load that reads the refused position), the flags as it left them are kept, and the second word runs after the
    replacement. Offset kind only. middle 2: the instruction after the choosing one is a branch (it would not mean
    the same in the cave): only the choosing one is displaced, the site holds the branch to the stub alone, and the
    stub goes back to the instruction after it, which runs where it is."""
    back = lambda last: 0x14000000 | (((site + (4 if middle == 2 else 8)) - (cave + last * 4)) >> 2 & 0x3FFFFFF)
    place = [0xF81F0FF0, 0x14000000 | ((cave - (site + 4)) >> 2 & 0x3FFFFFF)]      # str x16, [sp, #-16]! ; b to the stub
    if middle == 2:
        place = [0x14000000 | ((cave - site) >> 2 & 0x3FFFFFF)]                  # b to the stub (the one word of the site)
    n = len(pairs)
    stub = None
    if n == 1:
        f, t = pairs[0]
        if absolute:
            stub = [0xD53B4210, 0xF90007F0] + mov3(16, BASE + f) + [0xEB00001F | (16 << 16) | (reg << 5), 0x54000001 | (4 << 5)]
            stub += mov3(reg, BASE + t) + [0xF94007F0, 0xD51B4210, d0, d1, 0xF84107F0, back(15)]
        elif middle == 2:
            stub = [0xF81F0FF0, d0, 0xD53B4210, 0xF81F0FF0, movz(16, f), movk(16, f), 0xEB00001F | (16 << 16) | (reg << 5), 0x54000001 | (3 << 5),
                    movz(reg, t), movk(reg, t), 0xF84107F0, 0xD51B4210, 0xF84107F0, back(13)]      # x16's frame too: the site is the branch alone
        elif middle:
            stub = [d0, 0xD53B4210, 0xF81F0FF0, movz(16, f), movk(16, f), 0xEB00001F | (16 << 16) | (reg << 5), 0x54000001 | (3 << 5),
                    movz(reg, t), movk(reg, t), 0xF84107F0, 0xD51B4210, d1, 0xF84107F0, back(13)]
        elif reg2 is None:
            stub = [0xD53B4210, 0xF90007F0, movz(16, f), movk(16, f), 0xEB00001F | (16 << 16) | (reg << 5), 0x54000001 | (3 << 5),
                    movz(reg, t), movk(reg, t), 0xF94007F0, 0xD51B4210, d0, d1, 0xF84107F0, back(13)]
        else:
            stub = [0xD53B4210, 0xF9000BF0, movz(16, f), movk(16, f), 0xEB00001F | (16 << 16) | (reg << 5), 0x54000001 | (5 << 5),
                    movz(reg, t), movk(reg, t), 0xCB000000 | (16 << 16) | (reg2 << 5) | 17, 0x8B000000 | (reg << 16) | (17 << 5) | reg2,
                    0xF9400BF0, 0xD51B4210, d0, d1, 0xA8C247F0, back(15)]
            place[0] = 0xA9BE47F0                                              # stp x16, x17, [sp, #-32]!
    else:
        # one site serves several jumps: a comparison per branch, each with its own replacement
        two = reg2 is not None
        cw = 3 if absolute else 2               # the words that put a refused position into x16
        rw = 4 if (absolute and not two) else 3  # the words of one replacement
        top = 4 if middle == 2 else (3 if middle else 2)   # the prologue; with middle: d0 first, then the flags as d0 left them, kept
        lk = top + (cw + 2) * n                # the branch over the replacements
        first = lk + 1                         # the replacements, one per branch
        lcommon = first + rw * n
        lskip = lcommon + (2 if two else 0)
        stub = [0] * (lskip + (4 if middle == 2 else (5 if middle else 6)))
        if middle == 2:
            stub[0], stub[1], stub[2], stub[3] = 0xF81F0FF0, d0, 0xD53B4210, 0xF81F0FF0     # x16 (the site did not save it), d0, then its flags
        elif middle:
            stub[0], stub[1], stub[2] = d0, 0xD53B4210, 0xF81F0FF0      # d0, then its flags in a frame of their own
        else:
            stub[0], stub[1] = 0xD53B4210, (0xF9000BF0 if two else 0xF90007F0)
        for k, (f, t) in enumerate(pairs):
            i = top + (cw + 2) * k
            if absolute:
                stub[i:i + 3] = mov3(16, BASE + f)
            else:
                stub[i], stub[i + 1] = movz(16, f), movk(16, f)
            stub[i + cw] = 0xEB00001F | (16 << 16) | (reg << 5)
            stub[i + cw + 1] = 0x54000000 | (((first + rw * k) - (i + cw + 1)) << 5)
            i = first + rw * k
            if absolute:
                stub[i:i + 3] = mov3(reg, BASE + t)
            else:
                stub[i], stub[i + 1] = movz(reg, t), movk(reg, t)
            stub[i + rw - 1] = 0x14000000 | (lcommon - (i + rw - 1))
        i = top + (cw + 2) * n
        stub[i] = 0x14000000 | (lskip - i)
        if two:
            stub[lcommon] = 0xCB000000 | (16 << 16) | (reg2 << 5) | 17
            stub[lcommon + 1] = 0x8B000000 | (reg << 16) | (17 << 5) | reg2
        if middle == 2:
            stub[lskip:lskip + 4] = [0xF84107F0, 0xD51B4210, 0xF84107F0, back(lskip + 3)]
        elif middle:
            stub[lskip:lskip + 5] = [0xF84107F0, 0xD51B4210, d1, 0xF84107F0, back(lskip + 4)]
        else:
            stub[lskip:lskip + 6] = [0xF9400BF0 if two else 0xF94007F0, 0xD51B4210, d0, d1, 0xA8C247F0 if two else 0xF84107F0, back(lskip + 5)]
        if two:
            place[0] = 0xA9BE47F0
    return stub, place


def words_of(st):
    return stub_words(st["site"], st["cave"], st["reg"], st["pairs"], st["words"][0], st["words"][1], st.get("reg2"), st.get("absolute", False),
                      st.get("middle", False))


MAX_PAIRS = 3                  # branches at one site: the table of minihook.c has refuse[3] and accept[3]


def slot_of(st):
    """bytes in the cave: a multiple of 16, at least 64"""
    return max(64, (len(words_of(st)[0]) * 4 + 15) & ~15)


def spec_of(stubs):
    """the --patch argument of the emulator: OFF:HEXBYTES per stub and per site, commas between"""
    out = []
    for st in stubs:
        stub, place = words_of(st)
        out.append("0x%x:%s" % (st["cave"], b"".join(x.to_bytes(4, "little") for x in stub).hex()))
        out.append("0x%x:%s" % (st["site"], b"".join(x.to_bytes(4, "little") for x in place).hex()))
    return ",".join(out)


def with_caves(stubs, cave0=CAVE0):
    """caves in order of the sites: a slot of 64 bytes, 128 for a site with several branches (room for three)"""
    out, at = [], cave0
    for st in sorted(stubs, key=lambda s: (s["site"], s["reg"], s.get("reg2") or -1)):
        st = dict(st)
        st["cave"] = at
        at += slot_of(st)
        out.append(st)
    return out


def minihook_lines(stubs):
    """the rows of STUB_PATCHES in engine-analysis/capture/minihook.c: at most MAX_PAIRS comparisons at a site (the hook's
    table has refuse[3] and accept[3]); the pairs beyond them are in stubs.json and in report.md"""
    rows = []
    for st in stubs:
        pairs = st["pairs"][:MAX_PAIRS]
        refuse = ", ".join("0x%x" % f for f, t in pairs)
        accept = ", ".join("0x%x" % t for f, t in pairs)
        reg2 = (("0xfcu" if st.get("middle") == 2 else "0xfdu") if st.get("middle") else "0xfeu") if (st.get("middle") or st.get("absolute")) else ("%du" % st["reg2"] if st.get("reg2") is not None else "0xffu")
        rows.append("    {0x%x, 0x%x, %d, {%s}, {%s}, %d, {0x%08x, 0x%08x}, \"%s\", %s}," % (
            st["site"], st["cave"], st["reg"], refuse, accept, len(pairs), st["words"][0], st["words"][1], st["what"], reg2))
    return rows


def stubgen_lines(stubs):
    """the rows of STUBS in engine-analysis/patchkit-stubgen.py: three comparisons at a site at most, as the hook's table"""
    rows = []
    for st in stubs:
        kept = st["pairs"][:MAX_PAIRS]
        if len(kept) == 1:
            pairs = "0x%X, 0x%X" % tuple(kept[0])
        else:
            pairs = "[%s]" % ", ".join("(0x%X, 0x%X)" % pr for pr in kept)
        rows.append("         (0x%X, %d, %s, 0x%08X, 0x%08X, 0x%X%s%s)," % (
            st["site"], st["reg"], pairs, st["words"][0], st["words"][1], st["cave"], (", %d" % st["reg2"]) if st.get("reg2") is not None else "",
            ", ABSOLUTE" if st.get("absolute") else ""))
    return rows


# -------------------------------------------------------------------------------------------- the engine's memory

class Engine:
    """the capture's pieces of the engine's memory: zstd.<offset>.<perms>.<size>.bin, raw"""

    def __init__(self, d):
        self.pieces = []
        if d and os.path.isdir(d):
            for n in os.listdir(d):
                m = re.match(r"zstd\.([0-9a-f]+)\.([rwxps-]{3,4})\.([0-9a-f]+)\.bin", n)
                if m:
                    self.pieces.append((int(m.group(1), 16), int(m.group(3), 16), os.path.join(d, n)))
        self.pieces.sort()

    def words(self, off, n=2):
        for start, size, name in self.pieces:
            if start <= off < start + size:
                with open(name, "rb") as f:
                    f.seek(off - start)
                    b = f.read(4 * n)
                return list(struct.unpack("<%dI" % (len(b) // 4), b[:4 * (len(b) // 4)]))
        return None

    def is_zero(self, off, size):
        for start, length, name in self.pieces:
            if start <= off < start + length:
                with open(name, "rb") as f:
                    f.seek(off - start)
                    return f.read(size) == bytes(size)
        return False


def pc_relative(word, at):
    """an instruction that would not mean the same in the cave"""
    if md is None:
        raise RuntimeError("capstone is not installed")
    for ins in md.disasm(word.to_bytes(4, "little"), at):
        if ins.mnemonic in PC_RELATIVE or (ins.mnemonic == "ldr" and "[" not in ins.op_str):
            return "%s %s" % (ins.mnemonic, ins.op_str)
    return None


def in_stream(x):
    """a position in the machine's stream (the protected segment's code)"""
    return 0x8000 <= x < 0x3793000


# -------------------------------------------------------------------------------------------- the stream and the window

def fetch_fields(line):
    p = line.rstrip("\n").split("\t")
    if len(p) < 8 or not p[0].isdigit():
        return None
    return p


def diverge(true_log, other_log):
    """how far the two logs of the stream agree. None when they agree to the end of the shorter one; else a dict with
    the number of fetches that agree and the two next positions (offsets in the stream)."""
    with open(true_log, encoding="utf-8", errors="replace") as a, open(other_log, encoding="utf-8", errors="replace") as b:
        i = 0
        while True:
            la, lb = a.readline(), b.readline()
            if not la or not lb:
                break
            fa, fb = fetch_fields(la), fetch_fields(lb)
            if fa is None or fb is None:
                continue
            if fa[1] != fb[1] or fa[-1] != fb[-1]:
                return {"agreed": i, "true": fa[-1], "other": fb[-1], "handler": fb[1]}
            i += 1
    return None


def use_base(o, native=None):
    """the engine sits in the emulator where it sat on the phone (ctx.py reads it from the capture): BASE follows, or
    the two forms of a position (an offset in the stream, an address = the base plus the offset) are not told apart
    (1.9.4's last verdict of a permit line chooses as an address: with the default BASE the stub replaced the offset
    alone and the run went off the rails)"""
    global BASE
    if not getattr(o, "capture", None) or not getattr(o, "pid", None):
        return BASE                                      # (merge has no capture of its own: its tables need only lengths and caves)
    cap = os.path.join(o.capture, o.pid)
    for n in ([native] if native else []) + [None]:
        p = os.path.join(cap, "cap-%s-%s-%s.ctx.json" % (o.pid, getattr(o, "call", "1"), CAPTURE_NAME.get(n, n) if n else "*"))
        hits = sorted(glob.glob(p))
        if hits:
            try:
                BASE = int(json.load(open(hits[0]))["base"], 16)
                return BASE
            except Exception:
                pass
    return BASE


def offset_of(field):
    """'E+0x2c5b0cc' -> 0x2c5b0cc"""
    return int(field.split("x")[-1], 16)


def find_select(true_trace, other_trace, refused, accepted, engine):
    """where the jump chooses, from two windows of the instructions (--live) that start at the same fetch: the true
    run's and the experiment's. The paths are the same until the instruction that puts the chosen position into a
    register: after it the true run holds the accepted position there, the experiment the refused one. That
    instruction is this jump's own (the instruction that finally goes to the position is every jump's of that
    shape), so the stub goes right after it. The paths may part earlier in the window (data that the experiment
    changed, or the stubs of the iterations before, which take a different number of instructions in the two
    runs): they are brought together again where they meet (resync).
    Returns (stub, None) or (None, why)."""
    def window(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            return [c for c in (l.rstrip("\n").split("\t") for l in f) if len(c) >= 5]     # not the line of the base

    A, B = window(true_trace), window(other_trace)

    def regs(text):
        d = {}
        for part in text.split(","):
            if "=" in part:
                r, v = part.split("=", 1)
                if r.strip().isdigit():
                    d[int(r)] = int(v, 16)
        return d

    def near(v, x):
        return abs(v - x) <= 64

    n = min(len(A), len(B))
    ia = ib = run = 0

    def resync(ia, ib):
        """where the two runs meet again after their paths parted: the nearest pair of lines (by the difference of their
        indexes) from which both run the same SYNC instructions in a row, and then the same instructions for MIN_RUN
        lines at least. A meeting of four instructions alone is found too easily in this code (the handlers repeat;
        1.9.4's sixth permit line met at the wrong pass and the choosing instruction was never seen together)."""
        for span in (96, 2048, 32768):
            index = {}
            for j in range(ib, min(n - SYNC, ib + 2 * span)):
                index.setdefault(tuple(B[j + t][1] for t in range(SYNC)), []).append(j)
            best = None
            for x in range(ia, min(n - SYNC, ia + span)):
                for j in sorted(index.get(tuple(A[x + t][1] for t in range(SYNC)), ()), key=lambda j: abs(j - x)):
                    k = SYNC
                    while x + k < n and j + k < n and A[x + k][1] == B[j + k][1]:
                        k += 1
                    if k >= MIN_RUN:
                        return x, j
                    if best is None or k > best[0] or (k == best[0] and abs(j - x) < abs(best[2] - best[1])):
                        best = (k, x, j)
                    break                 # the nearest j of this x: a farther one with the same words is another pass
            if best and best[0] >= MIN_RUN // 2:
                return best[1], best[2]
        return None

    last = None
    while ia < n and ib < n:
        if A[ia][1] != B[ib][1]:
            # the paths part here: data the experiment changed (a digit parsed another way), or a stub of an earlier
            # iteration (it skips a few words in one run only). They are brought together again where they meet
            met = resync(ia, ib)
            if met is None:
                return None, "the two paths part at line %d (E+%s against E+%s) and do not meet again in the window" % (ia, A[ia][1], B[ib][1])
            ia, ib, run = met[0], met[1], 0
            continue
        run += 1
        if run >= 1:                                     # on a path the two runs share, not in data the experiment changed
            wa, wb = regs(A[ia][4]), regs(B[ib][4])
            for r in wa:
                if r == 32 or r not in wb or wa[r] == wb[r]:
                    continue
                vt, vo = wa[r], wb[r]                   # the true run's value, the experiment's
                if (near(vo, refused) or near(vo, BASE + refused)) and (near(vt, accepted) or near(vt, BASE + accepted)):
                    # from here the two windows are read with one index. The position passes through several registers
                    # (a pointer loaded from the slot, its copies, then the offset made of it: 1.9.4's last verdict of a
                    # permit line): when no stub can be made of this one, the scan goes on to the next
                    stub, why = the_site(A[ia:], B[ib:], 0, r, refused, accepted, engine)
                    if stub is not None:
                        return stub, None
                    last = why
        ia += 1
        ib += 1
    return None, last or "the two windows agree to their end (%d lines): no instruction there puts the refused position in a register while the paths run together" % n


def the_site(A, B, i, r, refused, accepted, engine):
    """the rest, once the instruction that chooses is found at line i of both windows (register r): a pair of
    instructions after it that can run in the cave; when there is none (a call or a branch follows at once, or the
    register is written again before such a pair), the choosing instruction itself and the one after it (middle)"""
    stub, why = site_after(A, B, i, r, refused, accepted, engine)
    if stub is not None:
        return stub, None
    if not any(x in why for x in ("do not run on one from the other", "that can run in the cave after", "is written before a usable site")):
        return None, why
    stub, why2 = chooser_site(A, B, i, r, refused, accepted, engine)
    return (stub, None) if stub is not None else (None, "%s; and %s" % (why, why2))


def chooser_site(A, B, i, r, refused, accepted, engine):
    """the instruction that chooses the position and the one after it as the site (1.9.4: the second gate of the
    lease's signature is `ldr x14, [x19, x13]` that reads the refused or the accepted position from a slot, then
    `str x14, [x12, x7]` that puts it into the stream's, then a call): both must mean the same in the cave, the
    register must hold the position as an offset, and nothing may point through it"""
    n = min(len(A), len(B))
    wa, wb = regs_(A[i][4]), regs_(B[i][4])
    vt, vo = wa[r], wb[r]
    ws = engine.words(pc_a(A, i), 2)
    if ws is None or len(ws) < 2:
        return None, "the engine's memory has no words at E+%s" % A[i][1]
    bad = pc_relative(ws[0], pc_a(A, i))
    if bad:
        return None, "the instruction that chose the position (E+%s) would not mean the same in the cave (%s)" % (A[i][1], bad)
    one = pc_relative(ws[1], pc_a(A, i) + 4) is not None       # the word after it is a branch: it stays where it is
    if ws != engine.words(pc_a(B, i), 2):
        return None, "the engine's memory has other words at E+%s in the experiment's window" % B[i][1]
    if vo > BASE or vt > BASE or not (0 <= refused <= 0xFFFFFFFF and 0 <= accepted <= 0xFFFFFFFF):
        return None, "the two runs hold the position in another form than an offset at E+%s" % A[i][1]
    f = next((j for j in range(i + 2, n) if B[j][5][:1] == "F"), n)
    stub = {"site": pc_a(A, i), "reg": r, "reg2": None, "absolute": False, "pairs": [(vo, vt)], "words": ws, "kind": 1, "middle": 2 if one else 1,
            "made_at": pc_a(A, i), "fetch_line": f}
    return stub, None


def regs_(text):
    d = {}
    for part in text.split(","):
        if "=" in part:
            q, v = part.split("=", 1)
            if q.strip().isdigit():
                d[int(q)] = int(v, 16)
    return d


def site_after(A, B, i, r, refused, accepted, engine):
    """a pair of instructions after the one that chooses, that can run in the cave"""
    def regs(text):
        d = {}
        for part in text.split(","):
            if "=" in part:
                q, v = part.split("=", 1)
                if q.strip().isdigit():
                    d[int(q)] = int(v, 16)
        return d

    n = min(len(A), len(B))
    wa, wb = regs(A[i][4]), regs(B[i][4])
    vt, vo = wa[r], wb[r]
    absolute = vo > BASE
    if absolute != (vt > BASE):
        return None, "the two runs hold the position in different forms at line %d" % i
    pointer = None
    if not absolute:
        # The register holds the position as an offset while another register holds the same position as an
        # address and is the one the stream is fetched through (the go-to of the machine: `sub xN, xP, xBase`).
        # There the offset is the key the fields are decoded with: replacing it alone would make the stream fetch
        # the refused position and decode it with the key of the accepted one. So the pointer is replaced too.
        state = dict(regs(B[i][3]))          # what the instruction read: the pointer is among them
        state.update(wb)
        hold = [q for q, u in state.items() if q != 32 and q != r and abs(u - (BASE + refused)) <= 64]
        f = next((j for j in range(i + 1, min(n, i + 400)) if B[j][5][:1] == "F"), None)
        if hold and f is not None:
            m = re.search(r"\[(x\d+)", B[f][2])
            if m and int(m.group(1)[1:]) in hold:
                pointer = int(m.group(1)[1:])
    if i + 1 >= n or pc_a(A, i + 1) != pc_a(A, i) + 4 or pc_a(B, i + 1) != pc_a(B, i) + 4:
        return None, "the instruction that chose the position (E+%s) is followed by a branch" % A[i][1]
    # the site: right after it, or further on while the two displaced words would not mean the same in the cave
    s_ = i + 1
    while True:
        if s_ + 1 >= n or pc_a(A, s_ + 1) != pc_a(A, s_) + 4 or pc_a(B, s_ + 1) != pc_a(B, s_) + 4 or (s_ > i + 1 and (pc_a(A, s_) != pc_a(A, s_ - 1) + 4 or pc_a(B, s_) != pc_a(B, s_ - 1) + 4)):
            return None, "the instructions after E+%s do not run on one from the other" % A[i][1]
        for j in range(i + 1, s_ + 1):
            if r in regs(A[j][4]) or r in regs(B[j][4]) or (pointer is not None and (pointer in regs(A[j][4]) or pointer in regs(B[j][4]))):
                return None, "x%d or x%d is written before a usable site after E+%s" % (r, pointer or -1, A[i][1])
        ws = engine.words(pc_a(A, s_), 2)
        if ws is None or len(ws) < 2:
            return None, "the engine's memory has no words at E+%s" % A[s_][1]
        bad = pc_relative(ws[0], pc_a(A, s_)) or pc_relative(ws[1], pc_a(A, s_) + 4)
        if not bad:
            break
        if s_ - i > 40:
            return None, "no pair of instructions that can run in the cave after E+%s (the first is %s)" % (A[i][1], bad)
        s_ += 1
    # from the site to the first fetch of the experiment's window: the pointer is not loaded anew with the refused
    # position (the stub's fix would be lost). The register compared may well be written again: the machine's code
    # passes its value on and then uses the register for something else (the thirteenth stub by hand is like that)
    f = next((j for j in range(s_, n) if B[j][5][:1] == "F"), n)
    for j in range(s_, f):
        w = regs(B[j][4])
        if pointer is not None and pointer in w and w[pointer] == BASE + refused and pointer not in regs(B[j][3]):
            return None, "x%d is loaded anew with the refused position after the site (line %d)" % (pointer, j)
    if not (0 <= accepted <= 0xFFFFFFFF):
        return None, "the accepted position does not fit"
    stub = {"site": pc_a(A, s_), "reg": r, "reg2": pointer, "absolute": absolute,
            "pairs": [(vo - BASE, vt - BASE) if absolute else (vo, vt)], "words": ws,
            "kind": 3 if absolute else (2 if pointer is not None else 1), "made_at": pc_a(A, i), "fetch_line": f}
    return stub, None


def pc_a(L, j):
    return int(L[j][1], 16)


# -------------------------------------------------------------------------------------------- the emulator

def nblocks(res):
    """the blocks of a run as a text: "?" where they were not counted (the replays run with --no-block-count)"""
    return "?" if res.get("blocks") is None else res["blocks"]


HOW = {"load": "in the fetch's load, taken up again at that load (nothing is called per block before a window)",
       "block": "at the entry of the block after the fetch, from a block hook (slower: emu/window.py)",
       "gated": "nowhere: the hooks are there from the start and gated (much slower: emu/window.py)"}


def say_how(log, *runs):
    """how the windows of a chain opened on the machine that runs it, said once per way in the chain's log (emu/window.py:
    the emulator takes the block way or the gated one where the load way does not work on a machine)"""
    for r in runs:
        how = (r or {}).get("window_how")
        if how and not any(HOW.get(how, "\x00") in l for l in log):
            log.append("  the windows open on this machine by a stop %s" % HOW.get(how, how))


class Emu:
    def __init__(self, o):
        self.o = o

    def command(self, native, *, patch=None, tamper=None, shift=0, fetchlog=None, fetch_first=None, live=None, live_at=None, limit=None, count=False):
        """the command line of one replay. count: the blocks and the instructions are counted (a Python call on every block);
        only the truth needs it: its number of blocks sets the limit of the replays"""
        cap = os.path.join(self.o.capture, self.o.pid)
        stem = os.path.join(cap, "cap-%s-%s-%s" % (self.o.pid, self.o.call, CAPTURE_NAME.get(native, native)))
        cmd = [sys.executable, os.path.join(self.o.emu, "ctx.py"), stem, "--profile", self.o.version,
               "--dumps", os.path.join(cap, "dumps"), "--maps", os.path.join(cap, "maps.txt"),
               "--keep-args", "--real-lr", "--real-env", "--java-calls", "--call", hex(NATIVES[self.o.version][native]),
               "--brief", "--quiet", "--no-io", "--time-shift", str(shift), "--cert", self.o.cert,
               "--max-instructions", str(limit or self.o.max_instructions)]
        if not count:
            cmd += ["--no-block-count"]
        if self.o.uid is not None:
            cmd += ["--uid", str(self.o.uid)]
        if self.o.android_id:
            cmd += ["--android-id", self.o.android_id]
        if self.o.boot_epoch:
            cmd += ["--boot-epoch", self.o.boot_epoch]
        if patch:
            cmd += ["--patch", patch]
        if tamper:
            cmd += ["--tamper", tamper]
        if fetchlog:
            cmd += ["--fetchlog", fetchlog, "--fetch-light"]      # the number, the handler and the address of a fetch: all a chain reads
        if fetch_first:
            cmd += ["--fetch-first", str(fetch_first)]
        if live:
            cmd += ["--live", live, "--live-at", live_at]
        return cmd

    def start(self, native, tag, **kw):
        """one replay, started: a job for wait() and finish(). Several run well at once (they only read the capture)"""
        d = os.path.dirname(tag)
        if d:
            os.makedirs(d, exist_ok=True)
        out = open(tag + ".out", "w")
        return {"proc": subprocess.Popen(self.command(native, **kw), stdout=out, stderr=subprocess.DEVNULL, start_new_session=True), "out": out, "tag": tag,
                "t0": time.time(), "log": kw.get("fetchlog"), "limit": getattr(self.o, "fetch_log_limit", 0), "rc": None}

    def wait(self, jobs):
        """until these jobs have ended, by themselves or killed. The run is watched: one that logs more of the stream than
        the genuine run does goes round in circles (a stub turned a jump the genuine run takes the other way), and such a
        run grows until the runner is put down (that ended two chains of each of the first full runs): it is killed at once."""
        while True:
            alive = [j for j in jobs if j["rc"] is None]
            if not alive:
                return jobs
            for j in alive:
                try:
                    j["rc"] = j["proc"].wait(timeout=1)           # returns at once when the run has ended
                except subprocess.TimeoutExpired:
                    pass
                if j["rc"] is not None:
                    continue
                if time.time() - j["t0"] > self.o.run_timeout:
                    j["rc"] = "killed: the run went past its time"
                elif j["limit"] and j["log"] and os.path.exists(j["log"]) and os.path.getsize(j["log"]) > j["limit"]:
                    j["rc"] = "killed: it fetched more of the stream than the genuine run does: it goes round in circles"
                if j["rc"] is not None:
                    os.killpg(j["proc"].pid, signal.SIGKILL)      # the emulator and anything it started
                    j["proc"].wait()

    def finish(self, job):
        """what the emulator said of the end of a job's run: stopped, x0, blocks, the strings the engine made, its window"""
        tag, t0 = job["tag"], job["t0"]
        job["out"].close()
        res = {"rc": job["rc"], "seconds": round(time.time() - t0), "stopped": None, "x0": None, "blocks": None, "strings": [], "window": None}
        with open(tag + ".out", encoding="utf-8", errors="replace") as f:
            for l in f:
                if l.startswith("RESULT"):
                    m = re.search(r"stopped=(\S+)", l)
                    res["stopped"] = m.group(1) if m else None
                    m = re.search(r"_x0_=_0x([0-9a-f]+)", l)
                    res["x0"] = int(m.group(1), 16) if m else None
                    m = re.search(r"blocks=(\d+)", l)
                    res["blocks"] = int(m.group(1)) if m else None
                m = re.match(r"ctx: \d+ string\(s\) made by the engine: (.*)", l)
                if m:
                    res["strings"] = [x.strip() for x in m.group(1).split("|")]
                m = re.match(r"ctx: tamper: byte-array region \d+ \(\d+ byte\(s\)\): as text (.*)", l)
                if m:
                    res["text"] = m.group(1).strip()
                m = re.match(r"ctx: window: fetch (\d+) \.\. (\d+), (\d+) instruction\(s\) recorded", l)
                if m:
                    res["window"] = {"from": int(m.group(1)), "to": int(m.group(2)), "instructions": int(m.group(3))}
                if l.startswith("ctx: the window opens at fetch"):
                    res["window_how"] = "load" if "stopped in the fetch's load" in l else "block"
                elif l.startswith("ctx: the window's hooks are there from the start"):
                    res["window_how"] = "gated"
        return res

    def run(self, native, tag, **kw):
        """one replay. Returns what the emulator said of the end: stopped, x0, blocks, the strings the engine made."""
        return self.finish(self.wait([self.start(native, tag, **kw)])[0])

    def together(self, runs):
        """several replays at once: [(native, tag, the options of the replay), ...] -> what the emulator said of each, in that order"""
        jobs = [self.start(n, t, **kw) for n, t, kw in runs]
        self.wait(jobs)
        return [self.finish(j) for j in jobs]

    @staticmethod
    def same_end(a, b):
        """both runs returned the same value to Java"""
        return a["x0"] is not None and a["x0"] == b["x0"] and a["stopped"] == b["stopped"] and "returned_to_the_caller" in a["stopped"]


# -------------------------------------------------------------------------------------------- the commands

def common(a):
    a.add_argument("--version", required=True)
    a.add_argument("--capture", default="work/cap192", help="the directory that holds <pid>/ with the capture")
    a.add_argument("--pid", required=True)
    a.add_argument("--call", default="1")
    a.add_argument("--emu", default="work/cap192/emu")
    a.add_argument("--engine", default=None, help="the capture's engine/ directory when it is not <capture>/<pid>/engine")
    a.add_argument("--uid", type=int, default=10301)
    a.add_argument("--android-id", default=None)
    a.add_argument("--boot-epoch", default="1796896276.987")
    a.add_argument("--cert", default="kawaii")
    a.add_argument("--max-instructions", type=int, default=600000000)     # nativeAuthorize needs about 420 million
    a.add_argument("--run-timeout", type=int, default=200 * 60)


def read_stubs(path):
    """the stubs of a stubs.json or of a chain.json, as the pipeline keeps them (the pairs as tuples)"""
    with open(path) as f:
        return fix_stubs(json.load(f)["stubs"])


def fix_stubs(stubs):
    for st in stubs:
        st["pairs"] = [tuple(p) for p in st["pairs"]]
    return stubs


def copy_into(src, dst):
    while True:
        b = src.read(1 << 24)
        if not b:
            break
        dst.write(b)


def cmd_truth(o):
    """the genuine run of a native, with its log of the stream"""
    os.makedirs(o.out, exist_ok=True)
    use_base(o, o.native)
    log = os.path.join(o.out, "%s.fetch.txt" % o.native)
    kw = {"fetchlog": log}
    if o.native == "queue":
        kw["tamper"] = "1:show:400"            # only shows the permit: its lines are where the permit chains flip a bit
    kw["count"] = True                         # its number of blocks sets the instruction limit of every replay
    res = Emu(o).run(o.native, os.path.join(o.out, o.native), **kw)
    if not os.path.exists(log):
        with open(os.path.join(o.out, o.native) + ".out", encoding="utf-8", errors="replace") as f:
            tail = [l.rstrip() for l in f if l.strip()][-12:]
        sys.exit("the run of %s wrote no log of the stream (%s):\n%s" % (o.native, res["stopped"], "\n".join(tail)))
    truth = {"native": o.native, "version": o.version, "pid": o.pid, "call": o.call, **res}
    if res.get("text"):
        t = res["text"].strip("'\"")
        starts, at = [], 0
        for line in t.split("\\n"):
            starts.append(at)
            at += len(line) + 1
        truth["permit_lines"] = starts
        truth["permit_shape"] = [len(x) for x in t.split("\\n")]
    with open(log, "rb") as f, gzip.open(log + ".gz", "wb", compresslevel=3) as g:
        copy_into(f, g)
    os.remove(log)
    truth["log"] = log + ".gz"
    with open(os.path.join(o.out, "truth.json"), "w") as f:
        json.dump(truth, f, indent=1)
    print("truth %s: %s x0=%s blocks=%s in %s s; the permit has %d line(s)" % (
        o.native, res["stopped"], res["x0"], res["blocks"], res["seconds"], len(truth.get("permit_lines", []))), flush=True)
    if not Emu.same_end(res, res):
        sys.exit("the genuine run of %s did not return to Java: %s" % (o.native, res["stopped"]))


def load_truth(o, native):
    found = sorted(glob.glob(os.path.join(o.truth, "**", "truth.json"), recursive=True))
    if not found:
        sys.exit("no truth.json under %s" % o.truth)
    p = found[0]                              # where the truth job's sealed directory was opened
    with open(p) as f:
        t = json.load(f)
    t["log"] = os.path.join(os.path.dirname(p), os.path.basename(t["log"]))
    plain = t["log"][:-3]
    if not os.path.exists(plain):
        with gzip.open(t["log"], "rb") as g, open(plain, "wb") as f:
            copy_into(g, f)
    t["log"] = plain
    return t


def cmd_chain(o):
    """one experiment against the truth, followed until its run returns what the true run returns"""
    os.makedirs(o.out, exist_ok=True)
    spec = CHAIN_SPEC.get(o.chain, {})
    native = spec.get("native", "queue")
    use_base(o, native)
    truth = load_truth(o, native)
    emu, engine = Emu(o), Engine(o.engine or os.path.join(o.capture, o.pid, "engine"))
    # a run that goes round in circles (a stub on the wrong jump) must not eat the job, nor grow until the runner
    # is put down: about eleven instructions per block of the genuine run is a little over what it needs
    o.max_instructions = min(o.max_instructions, max(4000000, 11 * (truth.get("blocks") or 0)))
    o.fetch_log_limit = int(1.3 * os.path.getsize(truth["log"]))      # the genuine run's own log, and a little more
    tamper, shift, what = spec.get("tamper"), spec.get("shift", 0), spec.get("what", "")
    if o.chain.startswith("permit-"):
        n = int(o.chain.split("-")[-1])
        starts = truth.get("permit_lines") or [0, 20, 85, 150, 215, 226]
        if not 1 <= n <= len(starts):
            sys.exit("the permit has %d line(s): there is no line %d" % (len(starts), n))
        tamper, what = "1:%d:0" % starts[n - 1], "line %d of the permit (nativeQueue)" % n
    stubs = []
    if o.with_stubs:                          # start from stubs already found (a former run's)
        stubs = with_caves([dict(s) for s in read_stubs(o.with_stubs)], o.cave)
    steps, status, log = [], "converged", []
    try:
        status = the_chain(o, native, truth, emu, engine, tamper, shift, what, stubs, steps, log) or status
    except Exception as e:                  # the chain's files must be there whatever happened
        import traceback
        status = "stopped by an error: %s: %s" % (type(e).__name__, e)
        log.extend(traceback.format_exc().strip().split("\n")[-4:])
        print(status, flush=True)
        print("\n".join(log[-4:]), flush=True)
    if not log:
        log.append(status)
    write_chain(o, native, tamper, shift, status, steps, log, stubs, truth, engine)


def write_chain(o, native, tamper, shift, status, steps, log, stubs, truth, engine, quiet=False):
    """the chain's files: chain.json (read by the merge) and chain.md (read by a person)"""
    caves_zero = all(engine.is_zero(st["cave"], slot_of(st)) for st in stubs) if engine.pieces else None
    out = {"chain": o.chain, "native": native, "tamper": tamper, "shift": shift, "status": status, "steps": steps, "log": log,
           "stubs": stubs, "caves_zero": caves_zero, "truth": {k: truth[k] for k in ("stopped", "x0", "blocks")}}
    with open(os.path.join(o.out, "chain.json"), "w") as f:
        json.dump(out, f, indent=1)
    with open(os.path.join(o.out, "chain.md"), "w") as f:
        f.write("# chain %s\n\n%s\n\n| iteration | the stream agrees for | refused | accepted | stub | register | outcome |\n|---|---|---|---|---|---|---|\n" % (o.chain, status))
        for s in steps:
            st = s.get("stub")
            f.write("| %d | %s | `%x` | `%x` | %s | %s | x0=%s |\n" % (
                s["iteration"], s["agreed"], s["refused"], s["accepted"],
                ("`E+0x%x`" % st["site"]) if st else "none: " + s.get("why", ""),
                ("x%d%s" % (st["reg"], "/x%d" % st["reg2"] if st.get("reg2") is not None else "")) if st else "",
                s["outcome"]["x0"]))
        f.write("\n```\n" + "\n".join(log) + "\n```\n")
    if not quiet:
        print("chain %s: %s (%d stub(s))" % (o.chain, status, len(stubs)), flush=True)


def at_the_jump(o, native, tag, truth, emu, engine, patch, tamper, shift, refused, accepted, agreed):
    """for a jump the two runs reach at different fetches: the experiment goes round some arithmetic more times first
    (its data is changed), so its instruction stream parts from the true run's long before the jump and meets it
    again only at the jump (1.9.4: the last verdict of a permit line). Two windows that start a few steps before the
    step that chooses, in each run where that step is: in the true run the step before the first one that goes to
    the accepted position; in the experiment the first step with that handler after the parting."""
    def by_index(path):
        d = {}
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                p = fetch_fields(line)
                if p and int(p[0]) >= agreed:
                    d[int(p[0])] = p
        return d
    tlog, elog = by_index(truth["log"]), by_index(tag + "-other.fetch.txt")
    want = "E+0x%x" % accepted
    tacc = min((i for i, p in tlog.items() if p[-1] == want), default=None)
    if tacc is None or tacc - 1 not in tlog:
        return None, "the true run's stream never goes to the accepted position after the parting"
    handler = tlog[tacc - 1][1]
    estar = min((i for i, p in elog.items() if p[1] == handler), default=None)
    if estar is None:
        return None, "the experiment's stream never runs the step that chooses (%s) after the parting" % handler
    k = 6
    trace_o, trace_t = tag + ".jump-other.txt", tag + ".jump-true.txt"
    limit = min(o.max_instructions, 100 * (max(tacc, estar) + 1500) + o.window + 4000000)
    emu.together([
        (native, tag + "-jump-other", {"patch": patch, "tamper": tamper, "shift": shift, "fetchlog": tag + "-jump.fetch.txt", "fetch_first": estar - k,
                                       "live": trace_o, "live_at": "%d:%d" % (estar - k, o.window), "limit": limit}),
        (native, tag + "-jump-true", {"patch": patch, "fetchlog": tag + "-jump-true.fetch.txt", "fetch_first": tacc - 1 - k,
                                      "live": trace_t, "live_at": "%d:%d" % (tacc - 1 - k, o.window), "limit": limit})])
    stub, why = find_select(trace_t, trace_o, refused, accepted, engine)
    for f in (trace_o, trace_t, tag + "-jump.fetch.txt", tag + "-jump-true.fetch.txt"):
        if os.path.exists(f):
            os.remove(f)
    return stub, (why + " (the windows were taken at the jump itself: fetch %d of the true run, %d of the experiment)" % (tacc - 1, estar)) if stub is None else None


def the_chain(o, native, truth, emu, engine, tamper, shift, what, stubs, steps, log):
    """the iterations of a chain. It changes `stubs`, `steps` and `log`, and returns how it stopped by itself
    (None when the iterations ran out: for ... else below)"""
    status = None
    for it in range(1, o.max_iterations + 1):
        tag = os.path.join(o.out, "%s-%d" % (o.chain, it))
        trace_o, trace_t = tag + ".trace-other.txt", tag + ".trace-true.txt"
        # Where this iteration's jump is looked for can often be recorded on the way. The stub of the iteration before moved
        # the run on, so the next jump lies after the last one: a window that opens one look-back after that one holds it
        # too, unless the two lie further apart than a window. The experiment's own run then records its window, beside a
        # run of the genuine stream with the same stubs that records the same window: a pair of runs instead of three. When
        # the window ends before the jump, the windows are made where the jump is (below).
        ahead = max(1, steps[-1]["agreed"] - o.look_back + 1) if steps and "stub" in steps[-1] else None
        runs = [(native, tag, {"patch": spec_of(stubs) or None, "tamper": tamper, "shift": shift, "fetchlog": tag + ".fetch.txt"})]
        if ahead is not None:
            runs[0][2].update(live=trace_o, live_at="%d:%d" % (ahead, o.window))
            runs.append((native, tag + "-window-true", {"patch": spec_of(stubs) or None, "fetchlog": tag + "-true.fetch.txt", "fetch_first": ahead,
                                                        "live": trace_t, "live_at": "%d:%d" % (ahead, o.window),
                                                        "limit": min(o.max_instructions, 100 * (ahead + 1500) + o.window + 4000000)}))
        res, *beside = emu.together(runs)
        if res["stopped"] is None:
            if str(res["rc"]).startswith("killed") and steps and "stub" in steps[-1]:
                status = ("stopped at iteration %d: with the stub at E+0x%x the run %s: a jump is forced that the genuine run "
                          "takes the other way (the second passage of a loop, or another jump through the same choice)" % (
                              it, steps[-1]["stub"]["site"], str(res["rc"]).split(": ", 1)[1]))
            else:
                status = "the emulator did not finish the run (rc %s, %d s)" % (res["rc"], res["seconds"])
            break
        d = diverge(truth["log"], tag + ".fetch.txt")
        if steps and "stub" in steps[-1] and res["stopped"] not in (None, "returned_to_the_caller:_x0_=_0x%x" % (res["x0"] or 0)) and res["stopped"].startswith(("instruction_limit", "unmapped", "max_")):
            # the stub made the run go round in circles (or off the rails): the jump is the test of a loop, whose
            # accepted block comes back to it, and the stub turns that passage too (section 10 of the report)
            status = ("stopped at iteration %d: with the stub at E+0x%x the run %s: a jump is forced that the genuine run takes the other way "
                      "(the test of a loop, or a passage of that site that is not its own), which a stub cannot force once") % (
                it, steps[-1]["stub"]["site"], "goes round in circles" if res["stopped"].startswith("instruction_limit") else "ends in " + res["stopped"])
            log.append(status)
            os.remove(tag + ".fetch.txt")
            break
        log.append("iteration %d: %s x0=%s blocks=%s (%d s); the stream agrees for %s" % (
            it, res["stopped"], res["x0"], nblocks(res), res["seconds"], "the whole true run" if d is None else "%s fetches" % d["agreed"]))
        print(log[-1], flush=True)
        if Emu.same_end(truth, res):
            # it returns what the true run returns: what the stream still does differently (if anything) is data
            os.remove(tag + ".fetch.txt")
            break
        if d is None:
            status = "the stream agrees to the end of the true run, but the run ends differently (x0=%s against %s)" % (res["x0"], truth["x0"])
            os.remove(tag + ".fetch.txt")
            break
        refused, accepted = offset_of(d["other"]), offset_of(d["true"])
        if steps and "stub" in steps[-1] and d["agreed"] <= steps[-1]["agreed"]:
            # the last stub did not move the run on: it comes back to an earlier point of the stream. The checks
            # form a cycle (each one forced, the next one is met again): a stub cannot end that (the permit's
            # second and third lines are like this after their first check)
            status = ("stopped at iteration %d: with the stub at E+0x%x the run comes back to fetch %d, where it was before (the checks go round: "
                      "one forced, the next is met again)" % (it, steps[-1]["stub"]["site"], d["agreed"]))
            step = {"iteration": it, "agreed": d["agreed"], "refused": refused, "accepted": accepted, "handler": d["handler"],
                    "outcome": {"stopped": res["stopped"], "x0": res["x0"], "blocks": res["blocks"], "strings": res["strings"]}, "why": status.split(": ", 2)[-1]}
            steps.append(step)
            log.append(status)
            print(status, flush=True)
            os.remove(tag + ".fetch.txt")
            break
        step = {"iteration": it, "agreed": d["agreed"], "refused": refused, "accepted": accepted, "handler": d["handler"],
                "outcome": {"stopped": res["stopped"], "x0": res["x0"], "blocks": res["blocks"], "strings": res["strings"]}}
        if not (in_stream(refused) and in_stream(accepted)):
            step["why"] = "the jump goes outside the stream"
            steps.append(step)
            status = "stopped at iteration %d: %s" % (it, step["why"])
            os.remove(tag + ".fetch.txt")
            break
        # two windows that start at the same fetch of the stream: where the two runs begin to differ is the choice, and it
        # may be many fetches before the position is gone to
        stub, why = None, None
        if beside:
            ends = [r["window"]["to"] if r["window"] else -1 for r in (res, beside[0])]
            say_how(log, res, beside[0])
            if min(ends) > d["agreed"]:
                stub, why = find_select(trace_t, trace_o, refused, accepted, engine)        # the windows the two runs opened on the way
                log.append("  the windows were recorded on the way: they end at fetch %d and %d (%d s beside the experiment's %d s)" % (
                    ends[0], ends[1], beside[0]["seconds"], res["seconds"]))
            else:
                log.append("  the windows opened on the way end at fetch %d and %d, before the jump at fetch %d: they are made there (%d s and %d s)" % (
                    ends[0], ends[1], d["agreed"], res["seconds"], beside[0]["seconds"]))
        if stub is None:
            # made where the jump is. A window run needs only the instructions up to the jump and the window after it: about
            # a hundred per fetch of the stream (the engine needs 75), so a jump near the start of a native costs minutes,
            # not a run
            first = max(0, d["agreed"] - o.look_back)
            live_at = "%d:%d" % (first, o.window)
            limit = min(o.max_instructions, 100 * (d["agreed"] + 1500) + o.window + 4000000)
            ro, rt = emu.together([
                (native, tag + "-window-other", {"patch": spec_of(stubs) or None, "tamper": tamper, "shift": shift, "fetchlog": tag + "-other.fetch.txt",
                                                 "fetch_first": first, "live": trace_o, "live_at": live_at, "limit": limit}),
                (native, tag + "-window-true", {"patch": spec_of(stubs) or None, "fetchlog": tag + "-true.fetch.txt", "fetch_first": first,
                                                "live": trace_t, "live_at": live_at, "limit": limit})])
            log.append("  the windows at fetch %d: %d s and %d s" % (first, ro["seconds"], rt["seconds"]))
            say_how(log, ro, rt)
            stub, why = find_select(trace_t, trace_o, refused, accepted, engine)
        if stub is None and "do not meet again" in why:
            stub, why = at_the_jump(o, native, tag, truth, emu, engine, spec_of(stubs) or None, tamper, shift, refused, accepted, d["agreed"])
        for f in (trace_o, trace_t, tag + ".fetch.txt", tag + "-other.fetch.txt", tag + "-true.fetch.txt"):
            if os.path.exists(f):
                os.remove(f)
        if stub is not None and any(st["cave"] <= stub["site"] < st["cave"] + slot_of(st) for st in stubs):
            stub, why = None, "the instruction said to choose lies in the code of a stub itself (E+0x%x): the stubs of the iterations before are in the window too" % stub["site"]
        if stub is None:
            step["why"] = why
            steps.append(step)
            status = "stopped at iteration %d: %s" % (it, why)
            break
        stub["what"] = "%s: test %d of the chain %s" % (what, it, o.chain)
        stub["chain"] = o.chain
        same = [st for st in stubs if st["site"] == stub["site"]]
        if same and (same[0]["reg"] != stub["reg"] or same[0].get("reg2") != stub.get("reg2") or bool(same[0].get("absolute")) != bool(stub.get("absolute"))
                     or bool(same[0].get("middle")) != bool(stub.get("middle"))):
            step["why"] = "two jumps at one site (E+0x%x) with other registers: x%d against x%d" % (stub["site"], same[0]["reg"], stub["reg"])
        elif same and stub["pairs"][0] == (same[0]["pairs"][0][1], same[0]["pairs"][0][0]):
            step["why"] = ("the same jump is come to a second time with the roles swapped (E+0x%x: %x -> %x, the reverse of %x -> %x): "
                           "the test of a loop, whose accepted block returns to it; a stub there would also turn this passage" % (
                               stub["site"], stub["pairs"][0][0], stub["pairs"][0][1], same[0]["pairs"][0][0], same[0]["pairs"][0][1]))
        elif same and stub["pairs"][0] not in same[0]["pairs"] and len(same[0]["pairs"]) >= MAX_PAIRS:
            step["why"] = "a fourth jump chooses at one site (E+0x%x): the table has room for three comparisons" % stub["site"]
        if step.get("why"):
            steps.append(step)
            status = "stopped at iteration %d: %s" % (it, step["why"])
            break
        if same:
            if stub["pairs"][0] not in same[0]["pairs"]:
                same[0]["pairs"].append(stub["pairs"][0])
        else:
            stubs.append(stub)
        stubs[:] = with_caves(stubs, o.cave)       # in place: the caller's list is the one written down
        step["stub"] = stub
        steps.append(step)
        print("  jump at fetch %d: %x -> %x; stub at E+0x%x (x%d%s, kind %d)" % (
            d["agreed"], refused, accepted, stub["site"], stub["reg"], "/x%d" % stub["reg2"] if stub.get("reg2") is not None else "", stub["kind"]), flush=True)
        write_chain(o, native, tamper, shift, "in progress (iteration %d done)" % it, steps, log, stubs, truth, engine, quiet=True)
    else:
        status = "still not converged after %d iterations" % o.max_iterations
    return status


def cmd_merge(o):
    """every chain's stubs in one table: the emulator's --patch, the rows for minihook.c and for
    engine-analysis/patchkit-stubgen.py. Only the stubs of the chains that converged go into the table: the others
    are listed, for the record (a jump they forced was not the whole story)"""
    use_base(o)
    files = sorted(glob.glob(os.path.join(o.chains, "**", "chain.json"), recursive=True))
    if not files:
        sys.exit("no chain.json under %s" % o.chains)
    os.makedirs(o.out, exist_ok=True)
    stubs, report, bad, seen, unused = [], [], [], {}, []
    for p in files:
        with open(p) as f:
            c = json.load(f)
        report.append("- `%s`: %s" % (c["chain"], c["status"]))
        if c["status"] != "converged":
            bad.append(c["chain"])
            unused += ["  - E+0x%x (x%d%s): %s - %s" % (st["site"], st["reg"], "/x%d" % st["reg2"] if st.get("reg2") is not None else "",
                                                       ", ".join("%x -> %x" % pr for pr in st["pairs"]), st.get("what", "")) for st in fix_stubs(c["stubs"])]
            continue
        for st in fix_stubs(c["stubs"]):
            key = (st["site"], st["reg"], st.get("reg2"), bool(st.get("absolute")))
            if key in seen:
                for pr in st["pairs"]:
                    if pr[0] not in [x[0] for x in seen[key]["pairs"]]:     # every pair is kept here: the hook's three at a site are chosen below
                        seen[key]["pairs"].append(pr)
                    if st.get("what") and st["what"] not in seen[key]["what"].split("; "):
                        seen[key]["what"] += "; " + st["what"]
            else:
                seen[key] = dict(st)
                stubs.append(seen[key])
    stubs.sort(key=lambda s: (s["site"], s["reg"], s.get("reg2") or -1))          # in the order with_caves lays them out
    for st in stubs:
        st["in_table"], st["not_in_table"] = [tuple(p) for p in st["pairs"][:MAX_PAIRS]], [tuple(p) for p in st["pairs"][MAX_PAIRS:]]
    # Several chains can choose at one site, each with its own pair; the hook's table in minihook.c compares three at a
    # site. What the build gets is what its hook can hold: stubs.spec, minihook-lines.c and stubgen-lines.py come from
    # one list, the stubs with the pairs of the hook's table, so that the caves agree and verify proves the very table
    # the phone will carry. Every pair is in stubs.json, and in stubs-all.spec for the emulator. (On 14 Dec the fourth
    # pair of a site was dropped without a word: the table the phone's build was made from lacks one of the thirteen
    # comparisons of the lease's signature. It does not matter there, the emulator shows; the next one may.)
    build = with_caves([dict(st, pairs=list(st["in_table"])) for st in stubs], o.cave)
    every = with_caves([dict(st) for st in stubs], o.cave)
    for st, b in zip(stubs, build):
        st["cave"] = b["cave"]                                       # the cave of the build's table
    engine = Engine(o.engine)
    not_zero = ["0x%x" % st["cave"] for st in build if engine.pieces and not engine.is_zero(st["cave"], slot_of(st))]
    end_of_build = build[-1]["cave"] + slot_of(build[-1]) if build else 0
    beyond = [st for st in every if st["cave"] + slot_of(st) > end_of_build]        # the longer stubs push the later ones past the build's caves
    not_zero_all = ["0x%x" % st["cave"] for st in beyond if engine.pieces and not engine.is_zero(st["cave"], slot_of(st))]
    with open(os.path.join(o.out, "stubs.json"), "w") as f:
        json.dump({"version": o.version, "stubs": stubs, "chains": report, "not_converged": bad, "caves_not_zero": not_zero,
                   "pairs_not_in_table": sum(len(st["not_in_table"]) for st in stubs)}, f, indent=1)
    with open(os.path.join(o.out, "stubs.spec"), "w") as f:
        f.write(spec_of(build))
    with open(os.path.join(o.out, "stubs-all.spec"), "w") as f:
        f.write(spec_of(every))
    with open(os.path.join(o.out, "minihook-lines.c"), "w") as f:
        f.write("\n".join(minihook_lines(build)) + ("\n" if build else ""))
    with open(os.path.join(o.out, "stubgen-lines.py"), "w") as f:
        f.write("\n".join(stubgen_lines(build)) + ("\n" if build else ""))
    outside = [(st, pr) for st in stubs for pr in st["not_in_table"]]
    branches, in_build = sum(len(s["pairs"]) for s in stubs), sum(len(s["pairs"]) for s in build)
    lines = ["# the stubs of %s" % o.version, "",
             "%d stub(s), %d branch(es), from the chains that converged%s. The caves start at E+0x%x." % (
                 len(build), branches, (" (%d in the table of the build: its hook compares three at a site)" % in_build) if outside else "", o.cave),
             ""] + report + [""]
    lines += ["| where | register | refused -> accepted | kind | what |", "|---|---|---|---|---|"]
    for st in stubs:
        lines.append("| `E+0x%x` | x%d%s | %s | %s | %s |" % (
            st["site"], st["reg"], "/x%d" % st["reg2"] if st.get("reg2") is not None else "",
            ", ".join("`%x -> %x`" % pr for pr in st["pairs"]), "address" if st.get("absolute") else ("offset and pointer" if st.get("reg2") is not None else "offset"),
            st.get("what", "")))
    outside = [(st, pr) for st in stubs for pr in st["not_in_table"]]
    if outside:
        lines += ["", "**%d pair(s) do not fit the hook's table** (minihook.c compares three at a site): they are in stubs.json and in "
                  "stubs-all.spec (for the emulator), not in stubs.spec nor in minihook-lines.c: the build does not force them. To hold "
                  "more, `refuse[]` and `accept[]` in minihook.c must grow." % len(outside),
                  "", "| where | register | refused -> accepted | what |", "|---|---|---|---|"]
        lines += ["| `E+0x%x` | x%d%s | `%x -> %x` | %s |" % (st["site"], st["reg"], "/x%d" % st["reg2"] if st.get("reg2") is not None else "", pr[0], pr[1], st.get("what", "")) for st, pr in outside]
        print("::warning::%d pair(s) do not fit the hook's table (three comparisons at a site): %s. Kept in stubs.json and stubs-all.spec, not in the build's table (stubs.spec, minihook-lines.c); to hold a fourth, refuse[] and accept[] in minihook.c must grow" % (
            len(outside), "; ".join("E+0x%x x%d %x -> %x" % (st["site"], st["reg"], pr[0], pr[1]) for st, pr in outside)))
    if bad:
        lines += ["", "**Not converged** (their stubs are not in the table): %s." % ", ".join(bad)]
        if unused:
            lines += ["", "Found there, for the record:"] + unused
    if not_zero:
        lines += ["", "**The cave is not zero at:** %s (move --cave)." % ", ".join(not_zero)]
    if not_zero_all:
        lines += ["", "**stubs-all.spec** (every pair, for the emulator): its stubs reach past the build's caves, and the cave is not zero at: %s." % ", ".join(not_zero_all)]
    lines += ["", "The genuine runs with this table are checked by the next job (verify): same end, same stream.", ""]
    with open(os.path.join(o.out, "report.md"), "w") as f:
        f.write("\n".join(lines))
    print("\n".join(lines))


def cmd_verify(o):
    """the genuine run with the merged stubs: it must end as its truth did"""
    use_base(o, o.native)
    os.makedirs(o.out, exist_ok=True)
    with open(o.stubs) as f:
        spec = f.read().strip()
    truth = load_truth(o, o.native)
    log = os.path.join(o.out, o.native + ".fetch.txt")
    res = Emu(o).run(o.native, os.path.join(o.out, o.native), patch=spec or None, fetchlog=log)
    d = diverge(truth["log"], log) if res["stopped"] is not None and os.path.exists(log) else {"agreed": -1}
    os.remove(log)
    ok = Emu.same_end(truth, res) and d is None
    with open(os.path.join(o.out, "verify.json"), "w") as f:
        json.dump({"native": o.native, "ok": ok, "stream": d, "truth": {k: truth[k] for k in ("stopped", "x0", "blocks")}, "with_stubs": res}, f, indent=1)
    print("verify %s: %s; the stream %s (the truth x0=%s in %s blocks; with the stubs x0=%s in %s blocks)" % (
        o.native, "the same end" if Emu.same_end(truth, res) else "DIFFERENT",
        "is the truth's own to the end" if d is None else "leaves the truth's after %s fetches (a stub turned a jump that was not its own)" % d["agreed"],
        truth["x0"], truth["blocks"], res["x0"], nblocks(res)), flush=True)
    sys.exit(0 if ok else 1)


def cmd_again(o):
    """the chains of this run that go on in a follow-up run, as a JSON list: those that ran out of iterations, and those cut
    off by the limit of their job (their files still say "in progress"); not those that stopped for a reason, nor those of a
    run cancelled by hand (a chain's step that ended as cancelled well short of the limit was cancelled, not cut off)"""
    import datetime
    jobs = json.load(open(o.jobs)).get("jobs", []) if o.jobs and os.path.exists(o.jobs) else []

    def by_hand(chain):
        for j in jobs:
            if j.get("name") != "chain (%s)" % chain:
                continue
            for s in j.get("steps", []):
                if s.get("name") == "The chain" and s.get("conclusion") == "cancelled" and s.get("started_at") and s.get("completed_at"):
                    t0 = datetime.datetime.fromisoformat(s["started_at"].replace("Z", "+00:00"))
                    t1 = datetime.datetime.fromisoformat(s["completed_at"].replace("Z", "+00:00"))
                    return (t1 - t0).total_seconds() < 0.9 * o.limit_minutes * 60      # the step begins a few minutes into its job
        return False

    go = []
    for p in sorted(glob.glob(os.path.join(o.chains, "**", "chain.json"), recursive=True)):
        with open(p) as f:
            c = json.load(f)
        if c["status"].startswith("still not converged after") or (c["status"].startswith("in progress") and not by_hand(c["chain"])):
            go.append(c["chain"])
    print(json.dumps(go))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("truth", help="the genuine run of a native, with its log of the stream")
    common(a)
    a.add_argument("--native", required=True, choices=sorted(NATIVES["1.9.3"]))
    a.add_argument("--out", required=True)
    a = sub.add_parser("chain", help="one experiment, followed until its run returns what the true run returns")
    common(a)
    a.add_argument("--chain", required=True)
    a.add_argument("--truth", required=True, help="the directory of the truth of the chain's native")
    a.add_argument("--out", required=True)
    a.add_argument("--max-iterations", type=int, default=12)
    a.add_argument("--window", type=int, default=600000, help="instructions recorded around the jump")
    a.add_argument("--look-back", type=int, default=1500, help="fetches of the stream before the jump that the window starts at")
    a.add_argument("--cave", type=lambda x: int(x, 0), default=None, help="where the stubs' code goes (default: the build's cave, cave_of())")
    a.add_argument("--with-stubs", default=None, help="a stubs.json to start from")
    a = sub.add_parser("merge", help="the stubs of every chain in one table")
    a.add_argument("--chains", required=True)
    a.add_argument("--out", required=True)
    a.add_argument("--version", required=True)
    a.add_argument("--engine", default=None)
    a.add_argument("--cave", type=lambda x: int(x, 0), default=None, help="where the stubs' code goes (default: the build's cave, cave_of())")
    a = sub.add_parser("verify", help="the genuine runs with the merged stubs")
    common(a)
    a.add_argument("--stubs", required=True)
    a.add_argument("--truth", required=True)
    a.add_argument("--native", required=True, choices=sorted(NATIVES["1.9.3"]))
    a.add_argument("--out", required=True)
    a = sub.add_parser("again", help="the chains of a run that go on in a follow-up run (a JSON list)")
    a.add_argument("--chains", required=True)
    a.add_argument("--jobs", default=None, help="the jobs of the run (gh api .../actions/runs/<id>/jobs): how a chain's job ended")
    a.add_argument("--limit-minutes", type=int, default=330, help="the timeout-minutes of a chain's job")
    o = ap.parse_args()
    if getattr(o, "cave", None) is None and hasattr(o, "cave"):
        o.cave = cave_of(o.version)
    {"truth": cmd_truth, "chain": cmd_chain, "merge": cmd_merge, "verify": cmd_verify, "again": cmd_again}[o.cmd](o)


if __name__ == "__main__":
    main()
