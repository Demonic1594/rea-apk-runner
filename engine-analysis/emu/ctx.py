#!/usr/bin/env python3
"""Follow the engine's decision after the capability copy, from a state saved on the device.

The lab command "snapctx" makes the next "install" call save, when the engine reads the status byte at
engine+0x243f568 (E+0x25d20a8, the last access of the install path a watch sees): the registers
(lab-<pid>-<n>-install.ctx.json), the stack around sp, and the engine's data. This maps the engine's code from
the dumps at the device's base, overlays what was saved, sets the registers and runs - the 96-byte copy of
the capability sits on the stack, and every read of the stack above sp, with the instruction that made it, is
listed; the blocks that run are written to a trace file.

A state can also come from the capture build (mini/capture.c): cap-<pid>-<n>-<name>.ctx.json with the
registers at the entry of a licence native, the thread's whole stack, the engine's writable data, and the Java
memory in many pieces (-heapNNN), which are mapped a window at a time when first touched. The engine's code
image then is capture-out/engine (as dump-b4) and --profile 1.9.2 names the constants of that engine.

Usage: ctx.py STEM [options]      STEM = the prefix of the saved files (lab-<pid>-<n>-install, cap-<pid>-<n>-<name>)
"""
import argparse
import re
import glob
import json
import os
import struct
import sys
import time
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import emu
from unicorn import (UC_HOOK_BLOCK, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_FETCH_UNMAPPED, UC_HOOK_MEM_UNMAPPED, UcError,
                     UC_MEM_READ_UNMAPPED, UC_MEM_WRITE_UNMAPPED, UC_MEM_FETCH_UNMAPPED)
ACCESS = {UC_MEM_READ_UNMAPPED: "read", UC_MEM_WRITE_UNMAPPED: "write", UC_MEM_FETCH_UNMAPPED: "fetch", 16: "read", 17: "write", 18: "fetch", 19: "access"}
from unicorn import arm64_const as A
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN


def log(*a):
    print(*a, file=sys.stderr)


class Opts:
    pass


def set_javavm(e, base, P, mapsfile):
    """the slot where JNI_OnLoad kept the JavaVM* (1.9.1: known; later: a word of the engine's data that points into
    the writable memory of libart.so) now holds this emulator's JavaVM"""
    ranges = []
    for l in open(mapsfile):
        m = re.match(r"([0-9a-f]+)-([0-9a-f]+) (\S+) \S+ \S+ \S+\s*(.*)", l)
        if m and "libart.so" in m.group(4) and "w" in m.group(3):
            ranges.append((int(m.group(1), 16), int(m.group(2), 16)))
    found = []
    for lo, hi in P["data"]:
        a = base + lo
        while a < base + hi:
            n = min(base + hi - a, 0x40000) & ~7
            try:
                words = struct.unpack("<%dQ" % (n // 8), e.rd(a, n))
            except Exception:
                a += 0x40000
                continue
            for i, w in enumerate(words):
                if any(r0 <= w < r1 for r0, r1 in ranges):
                    found.append((a - base + 8 * i, w))
            a += n
    log("ctx: the engine's data points into libart.so from %d word(s): %s" % (len(found), " ".join("E+0x%x=0x%x" % f for f in found[:12])))
    for off, w in found:
        e.w64(base + off, emu.VM)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dumps", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ap.add_argument("--max-instructions", type=int, default=20000000)
    ap.add_argument("--trace", default=None, help="write the blocks that run, disassembled, to this file")
    ap.add_argument("--tail", type=int, default=0, help="keep the last N blocks (disassembled at the end) and the last 600 reads outside the stack, in STEM.tail.txt")
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--fake-heap", action="store_true", help="map memory that is not in the saved pieces with zeros when it is first touched")
    ap.add_argument("--apk", default="/storage/emulated/0/KawaiiDebug/base-original.apk")
    ap.add_argument("--cert", default="kawaii")
    ap.add_argument("--cert-file", default=None, help="the DER certificate Android reports for the app, from this file (instead of --cert)")
    ap.add_argument("--clock", type=int, default=1796704000)
    ap.add_argument("--time-shift", type=float, default=0.0, help="seconds added to every clock the engine reads (for a decision that depends on the time)")
    ap.add_argument("--dump-data", default=None, help="PREFIX: at the end the engine's data pieces of this state (the ranges of the capture's STEM-dataNNN.idx) are written to PREFIX-dataNNN.bin, to compare with what the phone had")
    ap.add_argument("--peek-abs", action="append", default=[], help="ADDR:LEN (hex): at the end the LEN bytes at the absolute address ADDR are printed (our cells: what a stub copied out)")
    ap.add_argument("--peek", action="append", default=[], help="LO:HI (from the engine's load address): at the end the bytes in that range are printed in the log, as hex (what a native left in the engine's data)")
    ap.add_argument("--patch", default="", help="OFF:HEXBYTES,...: bytes written into the engine's code before the run, at OFF from its load address (an experiment on one instruction; HEXBYTES little-endian)")
    ap.add_argument("--tamper", default="", help="N:OFFSET:BIT,...: in the N-th byte-array region Java hands the native, flip that bit of that byte; N:fill:BYTE: the whole region made of that byte (experiments on decisions that depend on the lease, its signature or a permit)")
    ap.add_argument("--stop-after", type=int, default=0, help="stop after N instructions (0: until the engine calls into Java or returns)")
    ap.add_argument("--stub", action="append", default=[], help="ADDRESS=VALUE (hex): a function outside the engine that the engine calls is not run - it returns VALUE at once")
    ap.add_argument("--poke", action="append", default=[], help="OFF=HEXBYTES (hex): bytes of the engine changed before the run")
    ap.add_argument("--io-data", action="store_true", help="with --no-io: still the lists that cost nothing (what the engine reads in its own data, every call through the import table, the Java calls), not the two hooks on every read")
    ap.add_argument("--self-tid", type=lambda v: int(v, 0), default=None, help="what the raw and the imported gettid answer (default: as --self-pid, or the pid of the capture; the thread of the sign-in on the phone had another)")
    ap.add_argument("--count-at", action="append", default=[], help="ADDR:REG:V1[,V2..] (hex; ADDR engine-relative): every time the instruction at E+ADDR is about to run, the register is compared with each value: the counts, and where the first of each was (with --call-pos: to the instruction); the rest of the run is bare. May be given more than once")
    ap.add_argument("--pairs-at", action="append", default=[], help="ADDR:REG1:REG2:FILE (ADDR engine-relative, hex): every time the instruction at E+ADDR is about to run, a line in FILE: the instruction count and the two registers' values (which stream position decoded to which opcode; which state led to which continuation)")
    ap.add_argument("--regs-each", action="append", default=[], help="ADDR:FILE (ADDR engine-relative, hex): in a sliced run, every time the instruction at E+ADDR is about to run, a line in FILE: the instruction count and x0..x30, sp (to find a register whose value tells one execution of a handler from all others)")
    ap.add_argument("--regs-at", default=None, help="N: in a sliced run (--call-pos), all registers printed once when instruction N is passed")
    ap.add_argument("--session-file", default=None, help="FILE: a session's file as the hook reads it (engine-analysis/emu/mksession.py: the data segment's image, the pointer mask, the lease, the answer, the world): applied as the hook applies it -- the words that were no pointers in the capture written over the segment before the native, the pid and the clocks answered -- with EMU_NO_KEEP_ARGS=1 the lease and the answer are the native's arrays (the emulator's own)")
    ap.add_argument("--clock-still", action="store_true", help="with --wall-ns/--boot-ns the clocks do not move on with the instructions: the same reading at every call (as the hook's handler answers in the world of a session: build 26 on the phone, 23 Dec 2026)")
    ap.add_argument("--cntvct", default=None, help="MODE: what every `mrs Xn, CNTVCT_EL0` of the engine answers (Unicorn's own answer is 0): \"counter\" = a tick counter that goes on with every read (N per read: --cntvct-step), \"HEX\" = that value always. The emulator reads the system counter itself nowhere else (23 Dec 2026: does the challenge's nonce depend on it?)")
    ap.add_argument("--cntvct-step", type=lambda v: int(v, 0), default=19200, help="ticks per read for --cntvct counter (19200 at 24 MHz: a read every 0.8 ms as an obfuscated handler would)")
    ap.add_argument("--force-reg", action="append", default=[], help="ADDR:REG:FROM:TO (engine-relative, hex): every time the instruction at E+ADDR is about to run, if the register holds base+FROM it is made base+TO -- an experiment on one decision (a jump to a known continuation), before a stub does it on the phone")
    ap.add_argument("--watch-slot", action="append", default=[], help="CALL:OFF:FILE: from the CALL-th call through the import table or a system call on, at every block's start the 8 bytes at sp+OFF are read: each change is a line in FILE (the block's ordinal since the call, the instruction count, the instruction, the old and the new value) -- two runs compared: the first change that differs is where their ways part (23 Dec 2026)")
    ap.add_argument("--instr-log", default=None, help="CALL:BLOCK0:BLOCK1:FILE: from the CALL-th call through the import table or a system call on, the blocks are counted; between block BLOCK0 and block BLOCK1 every instruction is a line in FILE with all registers and the flags as it is about to run (the block's ordinal first) -- two runs are compared instruction by instruction: where their ways part")
    ap.add_argument("--watch-value", action="append", default=[], help="FROM:TO:HEX[,HEX...]:FILE: between instructions FROM and TO, every write onto the thread's stack (sp-0x10000 .. sp+0x1000) whose value is one of HEX is a line in FILE (where and when it was put), and from then on every read of those very 8 bytes is a line too (where and when it was taken, with the registers) -- how a value the engine loads flows through its VM (23 Dec 2026)")
    ap.add_argument("--stack-addrs", default=None, help="N:FILE: from the N-th call through the import table or a system call on, every 1000th block, the thread's stack (sp-0x8000 .. sp+0x2000) is looked through for words that are addresses inside the engine: each distinct one, with where on the stack it was seen and how often, is a line in FILE at the end (23 Dec 2026: which address does the last check mix in?)")
    ap.add_argument("--keep-pointer", action="append", default=[], help="OFF[:OFF...] (hex, engine-relative): with --engine-base: after the relocation these words of the engine are put back to the address they had at the capture's base (which --mirror-page may still answer at) -- which pointer a computation is bound to (23 Dec 2026)")
    ap.add_argument("--mirror-page", action="append", default=[], help="OFF[:OFF...] (hex, engine-relative, page-aligned): with --engine-base: the page is also mapped, a copy, at its address of the capture's base")
    ap.add_argument("--dump-abs-end", action="append", default=[], help="ADDR:LEN:FILE (hex; ADDR below 2^32 is from the engine's load address): at the end of the run the LEN bytes at ADDR go to FILE (what a native left in the engine's data: the state another native is to start from)")
    ap.add_argument("--engine-base", default=None, help="0xADDR: the engine is put at another load address than it had on the phone (ASLR): the image's own pointers, every saved word that points into it, and the context's registers move with it; with --eager-heap the saved memory is relocated too (23 Dec 2026: is the authorisation's last check bound to the engine's address?)")
    ap.add_argument("--blocks-from", default=None, help="N:FILE: from the N-th call through the import table or a system call on, every block's place (engine-relative) and size is a line in FILE -- two runs that differ in one answer (the pid, the clock) are compared from there: the first block where their ways part (23 Dec 2026)")
    ap.add_argument("--find-value", action="append", default=[], help="HEX:FILE: before the native runs, every place in the memory of this state that holds the value (as 4 and as 8 little-endian bytes: the mapped memory, and the saved pieces not mapped yet) is a line in FILE: where (E+off inside the engine, else the address and its mapping), the size, what lies around (23 Dec 2026: where the engine keeps a copy of its pid beside the data segment)")
    ap.add_argument("--session-at-malloc", type=int, default=0, help="K: with --session-file the words are written at the native's K-th call of malloc (the hook's moment: mini/session.c at the native's first call), not before the native (23 Dec 2026: build 26 on the phone)")
    ap.add_argument("--session-pointers", default="keep", choices=["keep", "zero", "poison", "poison-all", "zero-tagged", "poison-tagged"], help="with --session-file: what the words that were pointers in the capture hold once the session is in place: keep = the context's (the capture's); zero = 0 (a process that has nothing there: a fresh one); poison = 0x5a0000000000 | 8k for those whose capture's value lies outside the engine (k = the word's index: a touch of one is answered with zeros and named at the end); poison-all = every one of them")
    ap.add_argument("--seg-writes", default=None, help="FILE: with --session-at-malloc, every write into the engine's data segment (engine+0x2550000..0x26fb000; 2.0.2's: engine+0x2564000..0x270e000) until the session is put in place is a line in FILE (what the native wrote itself between its entry and its first malloc: the hook's transplant undoes it)")
    ap.add_argument("--dump-abs-at", action="append", default=[], help="N:ADDR:LEN:FILE (hex; N = 0: at the native's entry): in a sliced run, once instruction N is passed, the LEN bytes at the absolute address ADDR go to FILE (the engine's data segment as a native entered, to compare sessions)")
    ap.add_argument("--dump-when", action="append", default=[], help="ADDR:REG:VALUE:OFF:LEN:FILE (ADDR engine-relative; VALUE hex; OFF signed, from sp): in a sliced run, when the instruction at E+ADDR is about to run and the register is VALUE, the LEN bytes at sp+OFF go to FILE (once; the registers are printed) -- to compare the frames of two runs at one dispatch")
    ap.add_argument("--reads-at", action="append", default=[], help="ADDR:LEN:FILE (ADDR engine-relative, hex): in a sliced run (--call-pos), every read of the bytes E+ADDR..E+ADDR+LEN is a line in FILE: the instruction, the pc, the size, the value read, x0..x30 (what reads the engine's code as data, and when: 22 Dec 2026, the engine refuses a native in which its code changed)")
    ap.add_argument("--unpatch-when", action="append", default=[], help="ADDR:DELAY:OFF:LEN[:GE] (hex): in a sliced run, the 8 bytes at the absolute address ADDR are read every 256 instructions (a stub's cell); when they stop being zero (the stub has acted), or are at least GE, DELAY instructions later the bytes E+OFF..E+OFF+LEN are what they were at the start (what the build's watching thread does: 22 Dec 2026, the engine CRCs its code in the native, and reads the dispatch's site 103.7 M instructions after the stub acted)")
    ap.add_argument("--call-pos", action="store_true", help="the run goes in slices, to give every call its instruction count (callsat.txt, with --io-data): about twice as slow as bare")
    ap.add_argument("--wall-ns", type=lambda v: int(v, 0), default=None, help="what the wall clock answers, to the nanosecond (the fraction of a second cannot go through --time-shift's double: 240 ns is its step there)")
    ap.add_argument("--boot-ns", type=lambda v: int(v, 0), default=None, help="what the monotonic and the boottime clocks answer, to the nanosecond")
    ap.add_argument("--random", type=lambda v: bytes.fromhex(v), default=None, help="HEXBYTES: what every source of random bytes answers -- the raw getrandom, the imported getrandom, a read of /dev/urandom --: the bytes, repeated (by default the emulator's own fixed answers; what is made of them shows when they change)")
    ap.add_argument("--self-pid", type=lambda v: int(v, 0), default=None, help="what getpid and gettid answer (default: the pid of the capture; until 21 Dec 2026 every replay answered 4242)")
    ap.add_argument("--watch", default=None, help="LO:HI[:SLICE] (hex, engine-relative): run bare in slices of SLICE instructions (default 2,000,000) and stop after the first slice in which the bytes E+LO..E+HI changed: says after how many instructions (the path is too long for a fetch log: 21 Dec 2026, the accepted authorisation is 24 M+ fetches)")
    ap.add_argument("--trace-from", default=None, help="N[:LIMIT]: run bare for N instructions, then record every instruction from there (--live's recording: to the file --live names) until the native returns or LIMIT more instructions (default 6,000,000): the second run, after --watch said where")
    ap.add_argument("--watch-stack", default=None, help="VALUE[:SLICE] (hex): in slices (as --watch), stop after the first slice in which the 8 bytes VALUE are anywhere on the thread's stack around sp (48 KB): says between which instructions (--trace-from that): where a value is first MADE (it lands in a register, then in a cell)")
    ap.add_argument("--flowhash", default=None, help="FILE: with the sliced runs, one line a slice: the slice, the instructions so far, and a hash of the blocks executed in it: two runs that differ in one input part where their hashes first differ (the comparison is right before)")
    ap.add_argument("--patch-at", action="append", default=[], help="N:OFF:HEXBYTES (hex): bytes put at E+OFF when the run makes its N-th call (through the table of imports or a system call) -- when is a change of the code first seen?")
    ap.add_argument("--set", action="append", default=[], help="REG=VALUE (hex): a register set after the state's (x30=..., x29=...: a call's frame, which a capture asked for from Java does not have)")
    ap.add_argument("--poke-abs", action="append", default=[], help="ADDR=HEXBYTES: bytes written at an absolute address before the run (a frame record on the thread's stack)")
    ap.add_argument("--poke-abs-file", action="append", default=[], help="ADDR=FILE: a file's bytes written at ADDR before the run (ADDR below 2^32: from the engine's load address -- a whole data segment of another capture, the transplant of a session)")
    ap.add_argument("--replace-after", action="append", default=[], help="N:LO:HI:OLDHEX=NEWHEX: every place of these bytes in the absolute range LO..HI replaced at the first slice's end from the N-th instruction on (25 Dec 2026: a value between two checks, wherever the engine keeps its copies)")
    ap.add_argument("--poke-abs-after", action="append", default=[], help="N:ADDR=HEXBYTES (hex): bytes written at the absolute address ADDR at the first slice's end from the N-th instruction on (25 Dec 2026: a change between two checks that no call separates)")
    ap.add_argument("--poke-abs-at", action="append", default=[], help="N:ADDR=HEXBYTES (hex): bytes written at the absolute address ADDR when the run makes its N-th call (an experiment: what a stub's own writes below the stack pointer do)")
    ap.add_argument("--max-calls", type=int, default=0, help="stop after N calls (through the table of imports and system calls): a loop with a call in it ends here, and the log says which")
    ap.add_argument("--bare", action="store_true", help="no hook on the engine's code at all (no fetch log, no block count): Unicorn's own speed, some 100 times that of a fetch log; the outcome only (the instruction limit is Unicorn's count)")
    ap.add_argument("--real-got", action="store_true", help="leave the engine's table of imported functions as the phone had it (by default every slot is made to point at this emulator's stub: 21 Dec 2026, the authorisation the engine had ACCEPTED still answered false in a replay, as every replay before it had -- the rewritten table is the one change of the engine's memory every replay shares)")
    ap.add_argument("--brief", action="store_true", help="one line at the end: the outcome of the run as key=value pairs")
    ap.add_argument("--no-io", action="store_true", help="no trace, data, imports or reads files")
    ap.add_argument("--no-block-count", action="store_true", help="do not count the blocks and the instructions run (RESULT says blocks=none; a run that reaches the instruction limit is reported as stopped, and says so): the count is a Python call on every block, and nothing reads it in a replay of engine-analysis/pipeline.py. Kept anyway when the instruction limit is 2e9 or more: the engine's wall clock advances with the count")
    ap.add_argument("--allreads", action="store_true", help="the reads file lists the thread's stack too")
    ap.add_argument("--slice", default=None, help="with --taint: per fetch, the instructions of its handler that touch field-derived data or decide where to go, to this file")
    ap.add_argument("--live", default=None, help="record every instruction the engine executes with its register values and memory accesses, to this file (for engine-analysis/lively.py)")
    ap.add_argument("--live-at", default=None, help="N:L with --live: the instructions are recorded from the N-th fetch of the program stream on, L of them (a window around a place of the field log); the run is stopped in the memory hook of that fetch's load and taken up again at that load with the recording's hooks (emu/window.py), so that nothing is called per instruction, per memory access or per block before it")
    ap.add_argument("--fetch-light", action="store_true", help="with --fetchlog: write only the number, the handler and the address of each fetch (the four columns of the key stay empty): nothing is read per fetch but the pc, and a run is many times faster")
    ap.add_argument("--addr-taint", action="store_true", help="with --taint: a value loaded through an address a field gave counts as field-derived, so the operation made with a slot's content shows in the slice")
    ap.add_argument("--keys", default=None, help="with --taint: write every fetched field's decoded value (the key register before and after its fold) to this file")
    ap.add_argument("--taint", default=None, help="follow what the operand of every instruction of the machine influences, until the next fetch; writes a table to this file (see emu/taint.py)")
    ap.add_argument("--regs", default=None, help="write the registers (x0..x30, sp) as they are at every fetch of the program stream to this file")
    ap.add_argument("--writelog-elsewhere", default=None, help="FILE: every write outside the thread's own stack (+-1 MiB of sp) and outside the engine's image is written to FILE with its address, value and the instruction count (what a thread of the engine keeps ELSEWHERE: a heap block, a page next to the engine)")
    ap.add_argument("--writelog", action="append", default=[], help="LO:HI:FILE (engine-relative): every write into E+LO..E+HI is written to FILE with the fetch number, the pc, the address, the size and the value (who writes a place of the engine's data, when)")
    ap.add_argument("--writehash", default=None, help="FROM:EVERY:FILE (needs --fetchlog): from the FROM-th fetch on, every memory write the engine makes (its address, its size, its value) is folded into a crc that is written to FILE at every EVERY-th fetch: two runs whose lines part wrote differently there, where a comparison's outcome lives in memory only (the registers at the blocks' starts can be the same)")
    ap.add_argument("--blockhash", default=None, help="FILE: at the start of every block, 16 bytes: a hash of x0..x30, sp and the flags, the block's address and the number of the fetch (needs --fetchlog): two runs of a native with one changed input are compared block by block with blockcmp.py")
    ap.add_argument("--call", default=None, help="call the native at this engine-relative address from the saved state (x0 = this emulator's JNIEnv, x1 = x2 = x3 = 0) and stop when it returns")
    ap.add_argument("--then", action="append", default=[], help="with --call: CALL:ARG, run after the native has returned, in the state it left (x0 = ARG, hex; CALL is engine-relative, or pthread:N for the start routine of the engine's N-th pthread_create): a thread the emulator never starts on its own")
    ap.add_argument("--then-restore", action="append", default=[], help="with --call and --then: LO:HI (absolute, hex, with 0x): the bytes are taken at the start and written back before every --then call (what the hook does for a refused first authorize: the challenge's state put back so that the second call is a first one)")
    ap.add_argument("--then-patch-at", action="append", default=[], help="with --call and --then: N:OFF:HEXBYTES (hex): as --patch-at, but for the FIRST --then call only (the second native of the flow: the stubs it alone needs)")
    ap.add_argument("--then-arg", action="append", default=[], help="with --call and --then: REG=VALUE (hex): before every --then call that register is set (the capture's own jobject handles, e.g.)")
    ap.add_argument("--then-java", action="append", default=[], help="with --call and --then: REG=bytes:FILE - before every --then call that register gets this Java byte array of the emulator (a second call of the native with other arguments: 22 Dec 2026, the seal of the answer read out of a refused first call and given to a second)")
    ap.add_argument("--then-budget", type=int, default=200000000, help="instructions each --then call may run at most (a thread's endless loop stops there)")
    ap.add_argument("--then-live", default=0, help="with --then: N instructions of each --then call are recorded like --live (STEM-then<K>.live): the first N, or SKIP:N for those after the first SKIP")
    ap.add_argument("--then-hist", action="store_true", help="with --then: per 16 KiB of code, the blocks each --then call runs (STEM-then<K>.hist): what a thread does")
    ap.add_argument("--arg", action="append", default=[], help="with --call: REG=VALUE (hex): x1=1234")
    ap.add_argument("--java", action="append", default=[], help="with --call: REG=bytes:FILE or REG=string:FILE or REG=class - a Java object of this emulator in that register")
    ap.add_argument("--entry", action="store_true", help="start at the native's first instruction with the state of STEM.entry.json (x0 = this emulator's JNIEnv)")
    ap.add_argument("--profile", default="1.9.1", choices=("1.9.1", "1.9.2", "1.9.3", "1.9.4", "2.0.1", "2.0.2", "2.1.0"), help="the engine version whose constants are used (default 1.9.1)")
    ap.add_argument("--eager-heap", action="store_true", help="map and fill every saved piece at once, the Java memory too (default: a window at a time, when touched)")
    ap.add_argument("--maps", default=None, help="the /proc/self/maps of the capture (maps.txt): where libart.so is, to find the engine's JavaVM slot")
    ap.add_argument("--keep-args", action="store_true", help="with --call: x1 .. x7 stay as they were saved (the real objects), not zeroed")
    ap.add_argument("--fetchlog", default=None, help="log every field the engine's machine fetches with its decoded value, to this file (light: needs --handlers)")
    ap.add_argument("--firstsight", default=None, help="with --fetchlog: the first run of every handler of the machine (and of every other path a handler takes) is lifted instruction by instruction, to this file (for engine-analysis/pieces.py)")
    ap.add_argument("--paths-out", default=None, help="with --fetchlog: note the path through the blocks of every run of every handler, for --paths-in (pass 1)")
    ap.add_argument("--paths-in", default=None, help="with --fetchlog and --firstsight: the file of --paths-out of a former run: every path of every handler is lifted at its first occurrence (pass 2)")
    ap.add_argument("--fetch-first", type=int, default=0, help="with --fetchlog: the first fetch to follow (counting from 0)")
    ap.add_argument("--fetch-last", type=int, default=(1 << 62), help="with --fetchlog: the last fetch to follow")
    ap.add_argument("--files", action="append", default=[], help="ENDS=PATH: the mappings whose name ends with ENDS (the phone's maps) are read from this file (a library's code, the application's APK)")
    ap.add_argument("--boot-epoch", type=float, default=None, help="the wall-clock time at which the phone booted: what the monotonic and boottime clocks count from (default: from the capture)")
    ap.add_argument("--sdk", type=int, default=None, help="what Build.VERSION.SDK_INT answers when the native asks Java (default: the emulator's 37)")
    ap.add_argument("--uid", type=int, default=None, help="the application's uid that applicationInfo.uid answers (default: the emulator's)")
    ap.add_argument("--android-id", default=None, help="what Settings.Secure.getString(resolver, \"android_id\") answers when the native asks Java")
    ap.add_argument("--java-calls", action="store_true", help="the native's calls into Java are answered for the objects of the capture instead of ending the run (the calls are listed in STEM.jni.txt)")
    ap.add_argument("--real-env", action="store_true", help="with --call: x0 stays the JNIEnv of the phone (its memory is saved; only its table of functions is this emulator's)")
    ap.add_argument("--real-lr", action="store_true", help="with --call: the native returns to where it returned on the phone (a trap is put there), not to an address on the stack")
    ap.add_argument("stem")
    o = ap.parse_args()
    if o.blockhash and not o.fetchlog:                   # --blockhash counts the fetches through the field log
        o.fetchlog, o.fetch_light = os.devnull, True
    ctx = json.load(open(o.stem + ".ctx.json"))
    old_base = int(ctx["base"], 16)
    base = int(o.engine_base, 0) if o.engine_base else old_base
    moved = base - old_base                            # --engine-base: how far the engine is moved
    emu.BASE = base                                    # the engine sits where it sat on the device
    captured = "native" in ctx                         # a state of the capture build
    if captured:                                       # its registers: pc, sp and nzcv are outside "regs", the clock is the time of the capture
        for k in ("pc", "sp"):
            ctx["regs"].setdefault(k, ctx[k])
        ctx["regs"].setdefault("nzcv", ctx.get("nzcv", "0"))
        if moved:                                      # the registers that point into the engine (pc among them) follow it
            for k_ in list(ctx["regs"]):
                if k_ == "nzcv":
                    continue
                try:
                    x_ = int(ctx["regs"][k_], 16)
                except (ValueError, TypeError):
                    continue
                if old_base <= x_ < old_base + 0x8000000:
                    ctx["regs"][k_] = "%x" % (x_ + moved)
        if o.clock == ap.get_default("clock"):
            o.clock = int(float(ctx["time"]))
        o.clock += int(o.time_shift)
    if o.profile != "1.9.1" or captured:
        emu.use_profile(o.profile)
        emu.use_tamper(o.tamper)
        emu.OLD["b4"] = old_base                            # the image came from this very run: its pointers are at this base
        extent = emu.image_extent(o.dumps)
        if extent:
            emu.ENGINE_SIZE = max(extent, emu.P["size"])
    P = emu.P
    t = Opts()
    t.sdk, t.uid, t.android_id = o.sdk, o.uid, o.android_id
    t.maps = o.maps                                     # the phone's maps: the loaded modules as they were
    t.pid, t.tid = ctx.get("pid"), ctx.get("tid")       # the process and the thread of the capture
    t.clock_f = float(ctx.get("time", o.clock)) + o.time_shift  # the capture's time, to the fraction of a second
    boot_epoch = o.boot_epoch if o.boot_epoch is not None else ctx.get("boot_epoch")
    if boot_epoch is None and ctx.get("boottime_ns"):       # the capture builds since the fifth say what the boottime clock read
        boot_epoch = float(ctx["time"]) - int(ctx["boottime_ns"]) / 1e9
    t.boot_epoch = boot_epoch                               # None when nothing says it: the wall clock is answered for every clock
    t.dumps = o.dumps; t.cert = o.cert; t.cert_file = o.cert_file; t.fake_heap = o.fake_heap; t.debug = True; t.clock = o.clock
    t.real_objects = o.real_env or o.java_calls
    t.real_got = o.real_got
    t.poke_abs_at = sorted([(int(x.split(":", 1)[0], 0), int(x.split(":", 1)[1].split("=")[0], 0), bytes.fromhex(x.split("=", 1)[1])) for x in o.poke_abs_at], key=lambda q: q[0])
    t.patch_at = sorted([(int(a, 0), int(b, 0), bytes.fromhex(h)) for a, b, h in (x.split(":") for x in o.patch_at)], key=lambda q: q[0])
    t.self_pid = o.self_pid if o.self_pid is not None else ctx.get("pid")
    t.wall_ns, t.boot_ns = o.wall_ns, o.boot_ns
    t.clock_still = o.clock_still                   # --clock-still
    t.blocks_from = ((int(o.blocks_from.split(":", 1)[0], 0),) + tuple((o.blocks_from.split(":", 1)[1].split(":") + [""])[:2])) if o.blocks_from else None   # --blocks-from N:FILE[:regs]
    # (before 22 Dec 2026 the raw gettid answered like getpid and the imported one the thread of the capture: as it stays without --self-tid)
    t.max_calls = o.max_calls
    t.timeout = 3600; t.max_instructions = o.max_instructions; t.quiet = True; t.apk = o.apk; t.libdir = "/nonexistent"; t.trace = None
    t.count_blocks = not (o.no_block_count and o.max_instructions < 2000000000)     # the count is kept when the wall clock moves with it (emu.Emu.time)
    # The emulator's malloc HEAP sits at a fixed low address (emu.HEAP). The engine is kept at its phone base
    # (emu.BASE = the capture's base); on 2.1.0 that base is 0x4000000000, exactly where HEAP starts, so the two
    # overlap. The overlap made map() fail its one big mem_map and fall into a 65536-page fallback that never
    # finished (the whole run hung in setup) -- and malloc would have handed out addresses inside the engine. If
    # HEAP overlaps the engine, move it into the free gap just above the engine (16 MiB-aligned); only triggers
    # when they collide, so the 2.0.x layout (engine elsewhere) is left exactly as it was.
    if emu.HEAP < emu.BASE + emu.ENGINE_SIZE and emu.HEAP + emu.HEAP_SIZE > emu.BASE:
        emu.HEAP = (emu.BASE + emu.ENGINE_SIZE + 0xFFFFFF) & ~0xFFFFFF
    e = emu.Emu(t)
    emu.READ_MEM = e.uc.mem_read                        # --tamper N:abs:LO:HI:ADDR reads what a stub copied into our cells
    cnt_sites = 0
    if o.cntvct:                                        # --cntvct: every `mrs Xn, CNTVCT_EL0` of the engine's image answers what is said
        import numpy
        cnt_state = [0]

        def on_cntvct(uc, address, size, ud):
            w_ = int.from_bytes(bytes(uc.mem_read(address, 4)), "little")
            uc.reg_write(A.UC_ARM64_REG_X0 + (w_ & 0x1F), cnt_state[0] & 0xFFFFFFFFFFFFFFFF)
            cnt_state[0] += o.cntvct_step
        for f_ in sorted(glob.glob(os.path.join(o.dumps, "dump-b4", "zstd.*.r-x.*.bin"))):
            q_ = os.path.basename(f_).split(".")
            try:
                off_, ln_ = int(q_[1], 16), int(q_[3], 16)
            except (ValueError, IndexError):
                continue
            arr_ = numpy.fromfile(f_, dtype="<u4")
            for i_ in numpy.nonzero((arr_ >= 0xD53BE040) & (arr_ <= 0xD53BE04F))[0]:
                e.uc.hook_add(emu.UC_HOOK_CODE, on_cntvct, begin=base + off_ + 4 * int(i_), end=base + off_ + 4 * int(i_))
                cnt_sites += 1
        if o.cntvct.startswith("0x"):
            cnt_state[0] = int(o.cntvct, 0)
            o.cntvct_step = 0
        log("ctx: --cntvct %s: %d place(s) of `mrs Xn, CNTVCT_EL0` in the engine answer it" % (o.cntvct, cnt_sites))
    result = {}
    if captured and P["javavm"] is None and o.maps:
        set_javavm(e, base, P, o.maps)
    # what was saved: stack, data pieces
    pieces = []
    for idx in sorted(glob.glob(o.stem + "-*.idx")):
        kv = dict(t.split("=", 1) for l in open(idx).read().strip().splitlines() for t in l.split() if "=" in t)
        if "address" not in kv or "size" not in kv:
            log("ctx: %s is not a whole index (the capture was cut: the process died while the pieces were written): the piece is skipped" % os.path.basename(idx))
            continue
        a, n = int(kv["address"], 16), int(kv["size"], 16)
        if "-heap" in idx and not o.eager_heap:
            pieces.append((a, n, None, os.path.basename(idx)[:-4], idx[:-4] + ".bin"))
            continue
        data = open(idx[:-4] + ".bin", "rb").read()
        if len(data) != n:
            log("ctx: %s holds 0x%x byte(s), the index says 0x%x" % (os.path.basename(idx), len(data), n))
        pieces.append((a, n, data, os.path.basename(idx)[:-4], idx[:-4] + ".bin"))
    lazy = 0
    eager = [(a, n) for a, n, data, name, binfile in pieces if data is not None]
    overlay = []                                        # a full snapshot was taken after the stack and the data pieces were written:
    ownstack = [(a, a + n) for a, n, data, name, binfile in pieces if data is not None and "-stack" in name]
    for a, n, data, name, binfile in pieces:           # where the two cover the same memory, the snapshot is the later copy
        if data is None and "-heap" in name and any(a < b + m and b < a + n for b, m in eager):
            if any(a < b + m and b < a + n for b, m in ownstack):
                continue                               # ... but not over the thread's own stack: its piece was written at the call, the
            with open(binfile, "rb") as bf:            # thread is held in the capture, and a collector passing in between only moves
                overlay.append((a, n, bf.read()))      # the objects (the later copy then points to where they no longer are: 1.9.4, begin 1)
    for a, n, data, name, binfile in pieces:
        if data is None:
            e.lazy.append((a, a + n, binfile, 0))        # the saved memory: a window at a time, when touched
            lazy += 1
            continue
        e.map(a, n)
        e.wr(a, data[:n])
    for spec in o.files:                                 # what the capture left out because it is a file's own bytes (code,
        k, _, v = spec.partition("=")                     # the application's APK): the mapping is filled from the file
        for l in open(o.maps):
            m = re.match(r"([0-9a-f]+)-([0-9a-f]+) (\S+) ([0-9a-f]+) \S+ \S+\s*(.*)", l)
            if m and m.group(5).strip().endswith(k) and not any(p[0] <= int(m.group(1), 16) < p[1] for p in e.zerorange):
                e.lazy.append((int(m.group(1), 16), int(m.group(2), 16), v, int(m.group(4), 16)))
    for a, n, data in overlay:                          # the thread's stack among it: what the later snapshot holds there wins
        e.map(a, n)
        e.wr(a, data[:n])
    if moved:                                           # --engine-base: every word of the saved memory that points into the engine follows it
        import numpy
        e.o.reloc = (old_base, old_base + 0x8000000, moved)   # the pieces that come in a window at a time: relocated as they come (emu.lazy_load)
        n_moved = n_reg = 0
        for lo_, hi_, pr_ in list(e.uc.mem_regions()):
            if 0x3000000000 <= lo_ < 0x5000000000:
                continue                               # the emulator's own tables
            try:
                d_ = bytes(e.uc.mem_read(lo_, hi_ - lo_ + 1))
            except UcError:
                continue
            arr = numpy.frombuffer(d_, dtype="<u8", count=len(d_) // 8)
            m_ = (arr >= numpy.uint64(old_base)) & (arr < numpy.uint64(old_base + 0x8000000))
            if m_.any():
                arr = arr.copy()
                arr[m_] += numpy.uint64(moved & 0xffffffffffffffff)
                e.uc.mem_write(lo_, arr.tobytes())
                n_moved += int(m_.sum())
                n_reg += 1
        log("ctx: --engine-base: the engine moved from 0x%x to 0x%x: %d word(s) of %d mapping(s) that pointed into it moved" % (old_base, base, n_moved, n_reg))
        for spec_ in o.mirror_page:                      # --mirror-page: a copy of the page at the capture's address
            for x_ in spec_.split(":"):
                pg_ = int(x_, 0) & ~0xfff
                try:
                    e.map(old_base + pg_, 0x1000)
                    e.wr(old_base + pg_, bytes(e.uc.mem_read(base + pg_, 0x1000)))
                    log("ctx: --mirror-page: E+0x%x is also mapped at 0x%x (a copy as it is now)" % (pg_, old_base + pg_))
                except Exception as ex:
                    log("ctx: --mirror-page: E+0x%x could not be mapped at 0x%x: %s" % (pg_, old_base + pg_, ex))
        for spec_ in o.keep_pointer:                     # --keep-pointer: the word keeps the capture's address
            for x_ in spec_.split(":"):
                w_ = struct.unpack("<Q", bytes(e.uc.mem_read(base + int(x_, 0), 8)))[0]
                if base <= w_ < base + 0x8000000:
                    e.wr(base + int(x_, 0), struct.pack("<Q", w_ - moved))
                    log("ctx: --keep-pointer: E+0x%x holds the capture's address again (0x%x)" % (int(x_, 0), w_ - moved))
                else:
                    log("ctx: --keep-pointer: E+0x%x holds 0x%x: not an address inside the engine, left as it is" % (int(x_, 0), w_))
    if overlay:
        log("ctx: %d piece(s) of the full snapshot lie over the stack or the data pieces: the full snapshot's copy is used there (it was taken later)" % len(overlay))
    e.lazy.sort()
    for off, stub_ in getattr(e, "gotstubs", []):        # a capture holds the engine's slots as they were on the phone: the imports are answered here again
        e.w64(base + off, stub_)
    if getattr(o, "real_got", False):                      # ... or (--real-got) the functions are answered where they live on the phone
        log("ctx: %d imported function(s) answered at their address on the phone (--real-got), now that the pieces lie over the image" % e.resolve_imports_again())
    if os.path.exists(o.stem + "-heapmaps.txt"):          # the mappings the capture looked at: what it did not write was not in memory
        for l in open(o.stem + "-heapmaps.txt"):
            m = re.match(r"([0-9a-f]+)-([0-9a-f]+)\s+\S+\s*(.*)", l)
            if m:
                e.zerorange.append((int(m.group(1), 16), int(m.group(2), 16)))
        e.zerorange.sort()
    if o.entry:
        ent = json.load(open(o.stem + ".entry.json"))
        ctx["regs"] = dict(ent["regs"])
        ctx["regs"]["pc"] = ent["pc"]
        ctx["at"] = "the native's entry E+0x%x" % (int(ent["pc"], 16) - base)
        for idx in sorted(glob.glob(o.stem + "-estack.idx") + glob.glob(o.stem + "-tls.idx") + glob.glob(o.stem + "-hstack.idx")):
            kv = dict(t.split("=", 1) for l in open(idx).read().strip().splitlines() for t in l.split() if "=" in t)
            a, n = int(kv["address"], 16), int(kv["size"], 16)
            data_ = open(idx[:-4] + ".bin", "rb").read()
            e.map(a, n)
            e.wr(a, data_[:n])
            pieces.append((a, n, data_, os.path.basename(idx)[:-4].rsplit("-", 1)[-1]))
    for pk in o.poke:                                         # after the pieces: they hold the memory as it was captured
        k, v = pk.split("=")
        e.ensure((base + int(k, 16)) & 0x0000FFFFFFFFFFFF)   # an address in a saved window (the native heap, the Java memory) is mapped first
        e.wr(base + int(k, 16), bytes.fromhex(v if len(v) % 2 == 0 else "0" + v))
    if o.call:
        ctx["regs"]["pc"] = "%#x" % (base + int(o.call, 16))
        ctx["at"] = "a call to E+0x%x" % int(o.call, 16)
    sp = int(ctx["regs"]["sp"], 16)
    lo, hi = sp - 0x400000, sp + 0x400000
    try:
        e.uc.mem_map(lo & ~0xfff, (hi & ~0xfff) - (lo & ~0xfff))   # the rest of the thread's stack: room to push and pop
    except UcError:
        for a in range(lo & ~0xfff, hi, 0x10000):
            e.map(a, 0x10000)
    for k in range(31):
        if "x%d" % k in ctx["regs"]:
            e.setreg(k, int(ctx["regs"]["x%d" % k], 16))
    if "x30" in ctx["regs"]:
        e.setreg(30, int(ctx["regs"]["x30"], 16))
    for st_ in o.set:                                         # --set REG=VALUE: after the state's registers (x30=, x29=, lr=, fp=)
        r_, v_ = st_.split("=")
        rn_ = r_.lower()
        reg_ = {"lr": 30, "fp": 29}.get(rn_, int(rn_[1:]) if rn_.startswith("x") else int(rn_, 0))
        e.setreg(reg_, int(v_, 16))
        print("ctx: %s set to 0x%x (--set)" % (r_, int(v_, 16)), flush=True)
    for pk in o.poke_abs:                                     # --poke-abs ADDR=HEXBYTES
        k, v = pk.split("=")
        e.ensure(int(k, 16) & 0x0000FFFFFFFFFFFF)
        e.wr(int(k, 16), bytes.fromhex(v if len(v) % 2 == 0 else "0" + v))
    session_ = None
    if o.session_file:                                      # --session-file: as the hook applies it (mini/session.c)
        import io
        sf_ = open(o.session_file, "rb").read()
        if sf_[:5] != b"KWSN1" or len(sf_) < 0x50:
            sys.exit("ctx: --session-file: not a session's file")
        image_len, mask_len, lease_len, answer_len, pid_, tid_, nsec_, flags_ = struct.unpack_from("<8I", sf_, 8)
        wall_sec_, boot_ns_, base_, _ = struct.unpack_from("<3QI", sf_, 40)
        image_ = sf_[0x50:0x50 + image_len]
        mask_ = sf_[0x50 + image_len:0x50 + image_len + mask_len]
        lease_ = sf_[0x50 + image_len + mask_len:0x50 + image_len + mask_len + lease_len]
        answer_ = sf_[0x50 + image_len + mask_len + lease_len:0x50 + image_len + mask_len + lease_len + answer_len]
        if len(answer_) != answer_len:
            sys.exit("ctx: --session-file: cut")
        session_ = {"lease": lease_, "answer": answer_}
        if o.self_pid is None:                              # the world of the session, as the hook sets it (the emulator's options were read already: they are set again)
            o.self_pid = pid_
            t.self_pid = pid_
        if o.wall_ns is None:
            o.wall_ns = wall_sec_ * 1000000000 + nsec_
            t.wall_ns = o.wall_ns
        if o.boot_ns is None:
            o.boot_ns = boot_ns_
            t.boot_ns = boot_ns_
        tagged_ = []                                      # the words the file does not mask but that are pointers too: tagged ones (the top byte set: 23 Dec 2026,
        if o.maps:                                        # build 26 wrote the capture's 667 over the process's own: another thread then read through one and died)
            import bisect
            ranges_ = []
            for l in open(o.maps):
                m_ = re.match(r"([0-9a-f]+)-([0-9a-f]+) ", l)
                if m_: ranges_.append((int(m_.group(1), 16), int(m_.group(2), 16)))
            ranges_.sort()
            st_ = [r[0] for r in ranges_]
            for k_ in range(image_len // 8):
                v_ = struct.unpack_from("<Q", image_, 8 * k_)[0]
                if v_ < 0x1000000000000 or (mask_[k_ >> 3] & (1 << (k_ & 7))):
                    continue
                p_ = v_ & 0x0000ffffffffffff
                i_ = bisect.bisect_right(st_, p_) - 1
                if p_ >= 0x1000 and i_ >= 0 and ranges_[i_][0] <= p_ < ranges_[i_][1]:
                    tagged_.append(k_)
        if tagged_:
            log("ctx: --session-file: %d word(s) of the image are tagged pointers the file does not mask (mksession.py of before 23 Dec 2026; now masked)" % len(tagged_))
        if o.session_at_malloc > 0:                        # --session-at-malloc: the hook's moment (mini/session.c: the native's first call of malloc)
            e.session_pending = {"k": o.session_at_malloc, "n": 0, "base": base, "image": image_, "mask": mask_, "mode": o.session_pointers, "tagged": tagged_}
            print("ctx: --session-file: %d word(s) are to be written over the engine's data (engine+0x%x..) at the native's call number %d of malloc, the pointer words '%s'; the world: pid %d, wall %d.%09d, boot %d ns; flags %#x" % (
                image_len // 8, emu.SEG[0], o.session_at_malloc, o.session_pointers, pid_, wall_sec_, nsec_, boot_ns_, flags_), flush=True)
            if o.seg_writes:
                e.segw_open(o.seg_writes)
        else:
            e.session_put({"base": base, "image": image_, "mask": mask_, "mode": o.session_pointers, "tagged": tagged_})
            print("ctx: --session-file: %d word(s) written over the engine's data (engine+0x%x..), %d left as they were (pointers in the capture, '%s'); the world: pid %d, wall %d.%09d, boot %d ns; flags %#x" % (
                e.session_stats[0], e.session_stats[1], emu.SEG[0], o.session_pointers, pid_, wall_sec_, nsec_, boot_ns_, flags_), flush=True)
    for pk in o.poke_abs_file:                              # --poke-abs-file ADDR=FILE (below 2^32: from the engine's load address)
        k, v = pk.split("=")
        a_ = int(k, 0) + (base if int(k, 0) < 0x100000000 else 0)
        e.ensure(a_)
        e.wr(a_, open(v, "rb").read())
        print("ctx: --poke-abs-file: %s written at 0x%x (%d byte(s))" % (v, a_, os.path.getsize(v)), flush=True)
    for fv_ in o.find_value:                               # --find-value HEX:FILE
        hx_, path_ = fv_.split(":", 1)
        v_ = int(hx_, 16)
        pats_ = [(4, struct.pack("<I", v_ & 0xffffffff))] + ([(8, struct.pack("<Q", v_))] if v_ > 0xffffffff else [])
        maps_ = []
        for l in open(o.maps):
            m_ = re.match(r"([0-9a-f]+)-([0-9a-f]+) (\S+) \S+ \S+ \S+\s*(.*)", l)
            if m_:
                maps_.append((int(m_.group(1), 16), int(m_.group(2), 16), m_.group(3), m_.group(4).strip() or "[anon]"))
        maps_.sort()

        def where_(ad_):
            if emu.BASE <= ad_ < emu.BASE + emu.ENGINE_SIZE:
                return "E+0x%x (the engine)" % (ad_ - emu.BASE)
            pl_ = ad_ & 0x0000FFFFFFFFFFFF
            for st_, en_, pr_, nm_ in maps_:
                if st_ <= pl_ < en_:
                    return "0x%x in %s %s" % (pl_, pr_, nm_)
            return "0x%x (no mapping of the capture's list)" % pl_
        hits_ = []
        for lo_, hi_, pr_ in list(e.uc.mem_regions()):
            try:
                d_ = bytes(e.uc.mem_read(lo_, hi_ - lo_ + 1))
            except UcError:
                continue
            for sz_, pat_ in pats_:
                k_ = d_.find(pat_)
                while k_ >= 0 and len(hits_) < 4000:
                    hits_.append((where_(lo_ + k_), sz_, "mapped", d_[max(0, k_ - 8):k_ + sz_ + 8].hex()))
                    k_ = d_.find(pat_, k_ + 1)
        for st_, en_, pth_, fo_ in getattr(e, "lazy", []):
            try:
                with open(pth_, "rb") as f_:
                    f_.seek(fo_)
                    d_ = f_.read(en_ - st_)
            except OSError:
                continue
            for sz_, pat_ in pats_:
                k_ = d_.find(pat_)
                while k_ >= 0 and len(hits_) < 8000:
                    hits_.append((where_(st_ + k_), sz_, "piece " + os.path.basename(pth_), d_[max(0, k_ - 8):k_ + sz_ + 8].hex()))
                    k_ = d_.find(pat_, k_ + 1)
        with open(path_, "w") as fh_:
            fh_.write("# --find-value 0x%x: where, the size, mapped or a saved piece, the bytes around (8 before, 8 after)\n" % v_)
            for h_ in hits_:
                fh_.write("%s  %d byte(s)  %s  around %s\n" % h_)
        log("ctx: --find-value 0x%x: %d place(s), in %s" % (v_, len(hits_), os.path.basename(path_)))
    if ctx.get("tpidr_el0") and not o.call:            # the thread register of the thread that entered the native
        e.uc.reg_write(A.UC_ARM64_REG_TPIDR_EL0, int(ctx["tpidr_el0"], 16))
    if o.entry or o.call:
        e.setreg(0, e.env)                                   # the JNIEnv of this emulator: its functions are answered here
        if o.real_env and ctx.get("tpidr_el0"):               # the thread's own registers as they were on the phone: its TLS block (the stack
            e.uc.reg_write(A.UC_ARM64_REG_TPIDR_EL0, int(ctx["tpidr_el0"], 16))   # guard among it) and x18 are in the saved stack
            e.setreg(18, int(ctx["regs"]["x18"], 16))
        elif o.entry and ent.get("x18"):
            e.setreg(18, int(ent["x18"], 16))                # the thread's TLS block as it was on the device
        else:
            e.setreg(18, emu.TLS)
        result_entry_lr = e.reg(30)
    if o.call and not o.keep_args:
        for r in (1, 2, 3, 4, 5, 6, 7):                      # a clean set of arguments
            e.setreg(r, 0)
        if o.real_env and "x0" in ctx["regs"]:           # the JNIEnv as it was on the phone: its object is in the saved memory, its table is answered here
            x0_ = int(ctx["regs"]["x0"], 16)
            e.ensure(x0_)
            e.w64(x0_ & 0x0000FFFFFFFFFFFF, e.envtable)
            e.setreg(0, x0_)
        for a_ in o.arg:
            r_, v_ = a_.split("=")
            e.setreg(int(r_[1:], 16) if r_[1:].isdigit() else int(r_[1:]), int(v_, 16))
        result_entry_lr = e.reg(30) if o.real_lr else sp + 0x300000     # where the call returns to: as on the phone, or an address in the mapped part of the stack
        e.setreg(30, result_entry_lr)
        if session_ is not None and not os.environ.get("EMU_KEEP_ARGS"):   # --session-file with EMU_NO_KEEP_ARGS=1: the captured lease and answer are the native's
            e.setreg(2, e.jbytes(session_["lease"]))
            e.setreg(3, e.jbytes(session_["answer"]))
        for j_ in o.java:                                  # Java arguments: byte arrays and strings of this emulator
            r_, rest = j_.split("=", 1)
            kind, _, val = rest.partition(":")
            if kind == "bytes":
                e.setreg(int(r_[1:]), e.jbytes(open(val, "rb").read()))
            elif kind == "string":
                e.setreg(int(r_[1:]), e.jstring(open(val, "rb").read()))
            elif kind == "class":
                e.setreg(int(r_[1:]), e.jnew(("class", val)))
            else:
                raise SystemExit("--java: %s is not bytes, string or class" % kind)
    for spec_ in o.force_reg:                           # --force-reg ADDR:REG:FROM:TO
        fr_a_, fr_r_, fr_f_, fr_t_ = spec_.split(":")
        fr_ = [base + int(fr_a_, 0), int(fr_r_), base + int(fr_f_, 0), base + int(fr_t_, 0), 0]

        def on_fr(uc, address, size, ud, f_=fr_):
            if e.reg(f_[1]) == f_[2]:
                e.setreg(f_[1], f_[3])
                f_[4] += 1
        e.uc.hook_add(emu.UC_HOOK_CODE, on_fr, begin=fr_[0], end=fr_[0] + 3)
        o.force_reg_hits = getattr(o, "force_reg_hits", []) + [fr_]
    for spec_ in o.watch_slot:                          # --watch-slot CALL:OFF:FILE
        ws_call_, ws_off_, ws_path_ = spec_.split(":", 2)
        ws_call_, ws_off_ = int(ws_call_, 0), int(ws_off_, 0)
        ws_fh_ = open(ws_path_, "w")
        ws_st_ = [0, None, ws_fh_, ws_call_, ws_off_]

        def on_ws_block(uc, address, size, ud, st_=ws_st_):
            if len(getattr(e, "calls", ())) < st_[3]:
                return
            st_[0] += 1
            v_ = int.from_bytes(bytes(uc.mem_read(sp + st_[4], 8)), "little")
            if v_ != st_[1]:
                f_ = lambda x_: ("E+0x%x" % (x_ - base)) if base <= x_ < base + emu.ENGINE_SIZE else ("%#x" % x_)
                st_[2].write("%d %d E+%x %s %s\n" % (st_[0], e.icount, address - base, f_(st_[1]) if st_[1] is not None else "-", f_(v_)))
                st_[1] = v_
        e.uc.hook_add(UC_HOOK_BLOCK, on_ws_block)
    if o.instr_log:                                      # --instr-log CALL:BLOCK0:BLOCK1:FILE
        il_call_, il_b0_, il_b1_, il_path_ = o.instr_log.split(":", 3)
        il_call_, il_b0_, il_b1_ = int(il_call_, 0), int(il_b0_, 0), int(il_b1_, 0)
        il_fh_ = open(il_path_, "w")
        il_h_ = [None, 0, False]                         # the code hook, the block count since the call, started

        def on_il_code(uc, address, size, ud):
            il_fh_.write("%d E+%x %s %x\n" % (il_h_[1], address - base, " ".join("%x" % e.reg(i_) for i_ in range(31)), uc.reg_read(A.UC_ARM64_REG_NZCV) & 0xffffffff))

        def on_il_block(uc, address, size, ud):
            if len(getattr(e, "calls", ())) < il_call_:
                return
            il_h_[1] += 1
            if not il_h_[2] and il_h_[1] >= il_b0_:
                il_h_[2] = True
                try:
                    uc.ctl_flush_tb()
                except Exception:
                    pass
                il_h_[0] = uc.hook_add(emu.UC_HOOK_CODE, on_il_code, begin=base, end=base + emu.ENGINE_SIZE - 1)
            elif il_h_[2] and il_h_[1] > il_b1_ and il_h_[0] is not None:
                uc.hook_del(il_h_[0])
                il_h_[0] = None
                il_fh_.close()
        e.uc.hook_add(UC_HOOK_BLOCK, on_il_block)
    if o.stack_addrs:                                    # --stack-addrs N:FILE
        sa_n_, sa_path_ = o.stack_addrs.split(":", 1)
        sa_from_ = int(sa_n_, 0)
        sa_state_ = {"n": 0, "seen": {}}

        def on_sa_block(uc, address, size, ud):
            sa_state_["n"] += 1
            if sa_state_["n"] % 1000 or len(getattr(e, "calls", ())) < sa_from_:
                return
            sp_ = uc.reg_read(emu.SP)
            try:
                d_ = bytes(uc.mem_read(sp_ - 0x8000, 0xa000))
            except UcError:
                return
            for i_ in range(0, len(d_) - 7, 8):
                w_ = struct.unpack_from("<Q", d_, i_)[0] & 0x0000ffffffffffff
                if base <= w_ < base + emu.ENGINE_SIZE:
                    k_ = (w_, (i_ - 0x8000) & ~0xf)
                    e_ = sa_state_["seen"].setdefault(k_, [0, sa_state_["n"], sa_state_["n"]])
                    e_[0] += 1
                    e_[2] = sa_state_["n"]
        e.uc.hook_add(UC_HOOK_BLOCK, on_sa_block)
    e.uc.reg_write(emu.SP, sp)
    try:
        e.uc.reg_write(A.UC_ARM64_REG_NZCV, int(ctx["regs"].get("nzcv", "0"), 16))
    except Exception as ex:
        log("ctx: NZCV not set: %s" % ex)
    pc = int(ctx["regs"]["pc"], 16)
    if o.entry or o.call:
        def on_return(uc, address, size, ud):
            if address == result_entry_lr:
                e.stopped = "returned to the caller: x0 = 0x%x" % e.reg(0)
                uc.emu_stop()
        if result_entry_lr:                                  # lr = 0 (a capture asked for from Java): emu_start's until address catches the return, and a code hook from 0 to 0
            try:                                              # would be a hook on EVERY instruction (one Python call each: a fifth of the speed, 21 Dec 2026)
                e.uc.mem_map(result_entry_lr & ~0xfff, 0x1000)
                e.uc.hook_add(emu.UC_HOOK_CODE, on_return, begin=result_entry_lr, end=result_entry_lr)
            except UcError:
                pass
    if not o.quiet:
        log("ctx: pid %s, engine at 0x%x, starting at %s (sp 0x%x); %d piece(s) saved%s" % (
            ctx["pid"], base, ctx["at"], sp, len(pieces), (" (%d of the Java memory, on demand)" % lazy) if lazy else ""))
        log("ctx: the 96 bytes copied to the stack are looked for below (non-zero words above sp):")
        for i in range(0, 0x1000, 8):
            v = e.u64(sp + i)
            if v:
                log("ctx:   [sp%+#6x] %016x" % (i, v))
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    state = {"n": 0, "reads": [], "blocks": [], "out": open(o.trace, "w") if o.trace else None, "last": 0}
    if o.no_io and not os.environ.get("EMU_KEEP_STDERR"):     # EMU_KEEP_STDERR: the log lines still reach the terminal
        sys.stderr = open(os.devnull, "w")

    def text(a, n=4):
        out = []
        w = e.rd(a, 4 * n)
        for ins in md.disasm(w, a - base):
            out.append("%s %s" % (ins.mnemonic, ins.op_str))
        return " | ".join(out) if out else "(junk)"

    stubs = {}
    for st in o.stub:
        k, v = st.split("=")
        stubs[int(k, 16)] = int(v, 16)

    def on_stub(uc, address, size, ud):
        if address in stubs:
            log("ctx: the call to 0x%x is not run: returns 0x%x (x0-x7 were %s)" % (address, stubs[address], " ".join("0x%x" % e.reg(i) for i in range(8))))
            e.setreg(0, stubs[address])
            uc.reg_write(A.UC_ARM64_REG_PC, uc.reg_read(A.UC_ARM64_REG_LR))
    for a_ in stubs:
        try:
            e.uc.mem_map(a_ & ~0xfff, 0x1000)
        except UcError:
            pass
        e.uc.hook_add(emu.UC_HOOK_CODE, on_stub, begin=a_, end=a_)

    then_hist = None                                       # --then-hist: {16 KiB of code: blocks}, while a --then call runs
    wh = None                                              # --writehash: FROM, EVERY, the file, the running crc
    if o.writehash:
        if not o.fetchlog:
            sys.exit("--writehash needs --fetchlog (it counts the fetches)")
        a_, b_, f_ = o.writehash.split(":")
        wh = {"from": int(a_), "every": int(b_), "out": open(f_, "w"), "crc": 0, "next": int(a_)}
        wh["out"].write("# fetch  crc of every write since the line before\n")

    def on_write_hash(uc, access, address, size, value, ud):
        n_ = fieldlog[0].n if fieldlog[0] is not None else 0
        if n_ < wh["from"]:
            return
        wh["crc"] = zlib.crc32(struct.pack("<QQQ", address, size, value & 0xFFFFFFFFFFFFFFFF), wh["crc"])
    tailblocks, tailreads = (__import__("collections").deque(maxlen=o.tail), __import__("collections").deque(maxlen=600)) if o.tail else (None, None)
    fieldlog = [None]                     # the field log, told of every block
    bhash = open(o.blockhash, "wb") if o.blockhash else None     # --blockhash: one record per block
    bh_buf = []
    if bhash is not None:
        import ctypes                                          # the context's bytes x0 .. the flags (x0 at +104, the flags end at +576)
        bh_ctx = e.uc.context_save()
        bh_addr = ctypes.cast(bh_ctx.context, ctypes.c_void_p).value
        bh_regs = (ctypes.c_char * (576 - 104)).from_address(bh_addr + 104)
        bh_vfp = (ctypes.c_char * (0x100 * 32 + 16)).from_address(bh_addr + 0xc38)     # v0 .. v31, each 16 bytes every 0x100
        BH = struct.Struct("<QII")

    def on_block(uc, address, size, ud):
        state["n"] += 1
        if wh is not None:                                  # --writehash: a line every EVERY fetches
            n_ = fieldlog[0].n if fieldlog[0] is not None else 0
            if n_ >= wh["next"]:
                wh["out"].write("%d %08x\n" % (n_, wh["crc"] & 0xffffffff))
                wh["next"] = n_ + wh["every"]
                wh["crc"] = 0                                  # every line is the crc of the writes of its window only
        if then_hist is not None:                           # --then-hist: where the code of a --then call runs
            then_hist[address - base >> 14] = then_hist.get(address - base >> 14, 0) + 1
        if bhash is not None:                               # --blockhash: what two runs are compared by
            uc.context_update(bh_ctx)                      # the registers of this block's start, as Unicorn keeps them
            v_ = bytes(bh_vfp)                                                             # x0 .. the flags, then v0 .. v31 (low words, high words)
            r_ = bytes(bh_regs) + v_[0::256][:32] + v_[8::256][:32]
            bh_buf.append(BH.pack(((zlib.adler32(r_) & 0xffffffff) << 32) | (zlib.crc32(r_) & 0xffffffff),
                                  (address - base) & 0xffffffff, fieldlog[0].n if fieldlog[0] is not None else 0xffffffff))
            if len(bh_buf) >= 65536:
                bhash.write(b"".join(bh_buf)); bh_buf[:] = []
        if fieldlog[0] is not None:
            fieldlog[0].on_block(uc, address, size)
        if tailblocks is not None:
            tailblocks.append((address, size, uc.reg_read(emu.SP)))
        if state["out"] is not None and base <= address < base + emu.ENGINE_SIZE:
            state["out"].write("E+0x%07x [%d]  %s\n" % (address - base, size, text(address, min(size // 4, 12))))
        if o.stop_after and state["n"] * 8 > o.stop_after:
            e.stopped = "stopped after about %d blocks" % state["n"]
            uc.emu_stop()

    def on_read(uc, access, address, size, value, ud):
        if o.no_io:
            return
        p = uc.reg_read(A.UC_ARM64_REG_PC)
        if base <= p < base + emu.ENGINE_SIZE:
            val = int.from_bytes(e.rd(address, size), "little")
            state["reads"].append((p - base, address - sp, size, val))
            log("ctx: read above sp: E+0x%07x  %-44s  [sp%+#7x] %d byte(s) = 0x%x" % (p - base, text(p), address - sp, size, val))

    # The block hook costs a Python call per block. It is put there when something needs it: the trace, the tail, --stop-after,
    # or a field log whose key is followed (the fetch log walks the blocks after a fetch). A light field log does not: the
    # emulator's own block hook then counts the blocks, unless --no-block-count.
    if (not o.bare or o.tail) and (o.trace or o.tail or o.stop_after or o.blockhash or o.writehash or os.environ.get("CTX_BLOCK_HOOK") or not (o.fetchlog and o.fetch_light)):
        e.uc.hook_add(UC_HOOK_BLOCK, on_block)          # --bare gives up the block hook, but not for a --tail
    fetchlog = None
    if o.fetchlog:
        import fetchlog as fetchlogmod
        fetchlog = fetchlogmod.FetchLog(e, open(o.fetchlog, "w"), o.fetch_first, o.fetch_last, o.firstsight, o.paths_in, o.paths_out, o.fetch_light)
        fetchlog.install()
        fieldlog[0] = fetchlog
    if o.taint:
        import taint as taintmod
        taintmod.arm64(A)
        tmd = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
        tmd.detail = True
        taint_file = open(o.taint, "w")
        taint_file.write(taintmod.header())
        keys_file = open(o.keys, "w") if o.keys else None
        if keys_file:
            keys_file.write("# fetch  handler  size  key_register  key_before_fold  key_after_fold  decoded  next_instruction\n")
        slice_file = open(o.slice, "w") if o.slice else None
        tracker = taintmod.Taint(tmd, base, taint_file, base + P["vmcode"][0], base + P["vmcode"][1], keys_file, slice_file, o.addr_taint)
        e.uc.hook_add(emu.UC_HOOK_CODE, tracker.on_code, begin=base, end=base + emu.ENGINE_SIZE - 1)
        e.uc.hook_add(UC_HOOK_MEM_READ, tracker.on_read, begin=0, end=0xffffffffffffffff)
        e.uc.hook_add(UC_HOOK_MEM_WRITE, tracker.on_write, begin=0, end=0xffffffffffffffff)
    live = None
    live_hooks = []
    window = None                                           # a window (--live-at): emu/window.py

    def start_live():
        """the recording of --live, put on in the middle of a run (--trace-from): every instruction with its registers and accesses"""
        nonlocal live
        if live is not None or not o.live:
            return
        import taint as taintmod
        import lively
        taintmod.arm64(A)
        lively.bind(A)
        lmd_ = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
        lmd_.detail = True
        live = lively.Live(lmd_, base, open(o.live, "w"), base + P["vmcode"][0], base + P["vmcode"][1])
        live_hooks.extend([e.uc.hook_add(emu.UC_HOOK_CODE, live.on_code, begin=base, end=base + emu.ENGINE_SIZE - 1),
                           e.uc.hook_add(UC_HOOK_MEM_READ, live.on_read, begin=0, end=0xffffffffffffffff),
                           e.uc.hook_add(UC_HOOK_MEM_WRITE, live.on_write, begin=0, end=0xffffffffffffffff)])
        e.uc.ctl_flush_tb()                                # code translated without the hooks would run without them (2,745 lines of 400,000)
    if o.live and o.trace_from is None:                    # from the start; with --trace-from it is put on in the middle (start_live)
        import taint as taintmod
        import lively
        taintmod.arm64(A)
        lively.bind(A)
        lmd = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
        lmd.detail = True
        live = lively.Live(lmd, base, open(o.live, "w"), base + P["vmcode"][0], base + P["vmcode"][1])
        if o.live_at:                                        # a window: from the N-th fetch of the stream on, L instructions
            if not o.fetchlog:
                sys.exit("--live-at needs --fetchlog: the window is placed by the number of a fetch")
            at_, count_ = o.live_at.split(":")
            import window as windowmod
            window = windowmod.Window(e.uc, fetchlog, live, base, emu.ENGINE_SIZE, int(at_), int(count_))
            window.arm()                                     # the run stops at that fetch, and resumes with the recording's hooks
        else:
            e.uc.hook_add(emu.UC_HOOK_CODE, live.on_code, begin=base, end=base + emu.ENGINE_SIZE - 1)
            e.uc.hook_add(UC_HOOK_MEM_READ, live.on_read, begin=0, end=0xffffffffffffffff)
            e.uc.hook_add(UC_HOOK_MEM_WRITE, live.on_write, begin=0, end=0xffffffffffffffff)
    # what the engine reads in its own data (outside the code), and every call through its table of imports
    data = open(os.devnull, "w") if (o.no_io and not o.io_data) else open(o.stem + ".data.txt", "w")

    def on_data_read(uc, access, address, size, value, ud):
        p = uc.reg_read(A.UC_ARM64_REG_PC)
        if base <= p < base + emu.ENGINE_SIZE and not (base + P["code"][0] <= p < base + P["code"][1]):
            return
        val = int.from_bytes(e.rd(address, size), "little")
        data.write("E+0x%07x  %-50s  [E+0x%x] %d = 0x%x   fetch %d\n" % (p - base, text(p), address - base, size, val, state.get("nf", 0)))

    def on_data_write(uc, access, address, size, value, ud):
        p = uc.reg_read(A.UC_ARM64_REG_PC)
        data.write("E+0x%07x  %-50s  [E+0x%x] %d <= 0x%x (write)   fetch %d\n" % (p - base, text(p), address - base, size, value & 0xffffffffffffffff, state.get("nf", 0)))

    if not o.no_io or o.io_data:          # with --no-io these hooks have nothing to write, and every one of their calls costs a callback
        for lo_, hi_ in P["data"]:
            e.uc.hook_add(UC_HOOK_MEM_READ, on_data_read, begin=base + lo_, end=base + hi_ - 1)
            e.uc.hook_add(UC_HOOK_MEM_WRITE, on_data_write, begin=base + lo_, end=base + hi_ - 1)
    imports = open(os.devnull, "w") if (o.no_io and not o.io_data) else open(o.stem + ".imports.txt", "w")

    def on_import_log(uc, address, size, ud):
        imports.write("%s(%s)\n" % (e.imports.get(address, hex(address)), ", ".join("0x%x" % e.reg(i) for i in range(6))))

    e.uc.hook_add(emu.UC_HOOK_CODE, on_import_log, begin=emu.IMPORTS, end=emu.IMPORTS + 0xffff)
    if not o.no_io:
        e.uc.hook_add(UC_HOOK_MEM_READ, on_read, begin=sp, end=sp + 0x7fff)
    # every other read: literals in the code, tables, other memory (not the thread's stack)
    others = open(os.devnull, "w") if o.no_io else open(o.stem + ".reads.txt", "w")
    regs = open(o.regs, "w") if o.regs else None

    def on_other_read(uc, access, address, size, value, ud):
        if o.no_io and tailreads is None:
            return
        p = uc.reg_read(A.UC_ARM64_REG_PC)
        if sp - 0x400000 <= address < sp + 0x400000 and not o.allreads:
            return
        try:
            val = int.from_bytes(e.rd(address, size), "little")
        except Exception:
            val = -1
        line_ = "E+0x%07x  %-56s  [0x%x%s] %d = 0x%x" % (p - base, text(p), address, (" (E+0x%x)" % (address - base)) if base <= address < base + emu.ENGINE_SIZE else "", size, val)
        if tailreads is not None:
            tailreads.append(line_)
        if o.no_io:
            return
        others.write(line_ + "\n")
        if (regs is not None or not o.no_io) and base + P["vmcode"][0] <= address < base + P["vmcode"][1]:      # a fetch of the program stream (counted whenever a file is written: the data lines say their fetch)
            state["nf"] = state.get("nf", 0) + 1
            if regs is not None:
                regs.write("%d E+0x%x %s\n" % (state["nf"] - 1, p - base, " ".join("%x" % uc.reg_read(r) for r in emu.REGS + [emu.SP])))

    if not o.no_io or tailreads is not None:     # every other read: without a file and without a tail to keep, its callback does nothing
        e.uc.hook_add(UC_HOOK_MEM_READ, on_other_read, begin=0, end=0xffffffffffffffff)
    # the engine's calls into Java end the run: the first one is reported
    real_on_jni = e.on_jni

    if not o.java_calls:                       # the engine's calls into Java end the run: the first one is reported
        def on_jni(uc, address, size, ud):
            i = (address - emu.JNI) // 8
            log("ctx: the engine calls into Java: %s" % emu.JNI_NAMES.get(i, i))
            e.stopped = "calls into Java: %s" % emu.JNI_NAMES.get(i, i)
            uc.emu_stop()

        e.uc.hook_add(emu.UC_HOOK_CODE, on_jni, begin=emu.JNI, end=emu.JNI + 0xfff)

    def on_memcpy(uc, address, size, ud):
        state["copy"] = (e.reg(0), e.reg(1))
        log("ctx: the copy of the capability: from E+0x%x to 0x%x (sp %s), 96 bytes" % (e.reg(0) - base, e.reg(1), ("+%#x" % (e.reg(1) - sp)) if e.reg(1) >= sp else ("- %#x" % (sp - e.reg(1)))))

    if P["memcpy"]:
        e.uc.hook_add(emu.UC_HOOK_CODE, on_memcpy, begin=base + P["memcpy"], end=base + P["memcpy"])
    # reads of the copy after it was made
    def on_copy_read(uc, access, address, size, value, ud):
        if o.no_io:
            return
        if "copy" in state:
            p = uc.reg_read(A.UC_ARM64_REG_PC)
            log("ctx: READ OF THE COPY: E+0x%07x  %-60s  [copy%+#x] %d byte(s) = 0x%x" % (p - base, text(p), address - state["copy"][1], size, int.from_bytes(e.rd(address, size), "little")))

    if not o.no_io:
        e.uc.hook_add(UC_HOOK_MEM_READ, on_copy_read, begin=0, end=0xffffffffffffffff)
    # pointers with a tag in the top byte (Java objects): the processor ignores it, the emulator does not - the page is mapped again without the tag
    def any_mapped(plain):
        for lo_, hi_, prot in e.uc.mem_regions():
            if lo_ <= plain < hi_:
                return True
        return False

    e.explain = lambda *a, **k: None                      # the emulator's explanation reads engine memory around pc: not for code outside the engine

    def on_unmapped(uc, access, address, size, value, ud):
        plain = address & 0x0000ffffffffffff
        state["unmapped"] = (access, address, size, value, uc.reg_read(A.UC_ARM64_REG_PC))
        if plain != address and any_mapped(plain):
            pg = plain & ~0xfff
            data = e.rd(pg, 0x1000)
            a2 = address & ~0xfff
            try:
                e.uc.mem_map(a2, 0x1000)
                e.wr(a2, data)
                log("ctx: a tagged access at 0x%x: the page without the tag is mapped under the tagged address too" % address)
                return True
            except UcError:
                return False
        return False

    e.uc.hook_add(UC_HOOK_MEM_UNMAPPED, on_unmapped, begin=0, end=0xffffffffffffffff)
    wlogs = []
    for spec in o.writelog or []:
        a_, b_, f_ = spec.split(":")
        wlogs.append((base + int(a_, 16), base + int(b_, 16), open(f_, "w")))

    def on_writelog(uc, access, address, size, value, ud):
        for lo_, hi_, f_ in wlogs:
            if lo_ <= address < hi_:
                f_.write("fetch %d  pc E+0x%x  [E+0x%x] %d <= 0x%x\n" % (fieldlog[0].n if fieldlog[0] is not None else -1, uc.reg_read(A.UC_ARM64_REG_PC) - base, address - base, size, value & 0xFFFFFFFFFFFFFFFF))
    for lo_, hi_, f_ in wlogs:
        e.uc.hook_add(UC_HOOK_MEM_WRITE, on_writelog, begin=lo_, end=hi_ - 1)
    if wh is not None:
        e.uc.hook_add(UC_HOOK_MEM_WRITE, on_write_hash, begin=0, end=0xffffffffffffffff)
    if o.writelog_elsewhere:
        wle = open(o.writelog_elsewhere, "w"); wle_n = [0]

        def on_writelog_elsewhere(uc, access, address, size, value, ud):
            sp_ = uc.reg_read(A.UC_ARM64_REG_SP)
            if sp_ - 0x100000 <= address < sp_ + 0x100000 or base <= address < base + emu.ENGINE_SIZE:
                return
            wle_n[0] += 1
            wle.write("icount %d  pc E+0x%x  [0x%x%s] %d <= 0x%x  sp 0x%x\n" % (e.icount, uc.reg_read(A.UC_ARM64_REG_PC) - base, address, (" (E+%#x)" % (address - base)) if address > base else "", size, value & 0xffffffffffffffff, sp_))

        e.uc.hook_add(UC_HOOK_MEM_WRITE, on_writelog_elsewhere, begin=0, end=0xffffffffffffffff)
    e.stopped = None
    t0 = time.time()
    e.entry_oops = {}                               # the objects the native was given, as its stack shows them at the entry
    for r_ in range(0, 8):
        v_ = e.reg(r_)
        if sp <= v_ < sp + 0x4000:
            try:
                o_ = e._ph_oop(v_)
                if o_:
                    e.entry_oops[v_] = o_
            except Exception:
                pass
    log("ctx: %d object(s) the native was given, written down before the run" % len(e.entry_oops))
    for part in [p for p in (o.patch or "").split(",") if p.strip()]:
        off_, hex_ = part.split(":")
        off_, new_ = int(off_, 0), bytes.fromhex(hex_)
        old_ = bytes(e.uc.mem_read(base + off_, len(new_)))
        e.wr(base + off_, new_)
        print("ctx: patched E+0x%x: %s -> %s" % (off_, old_.hex(), new_.hex()), flush=True)     # stdout: --no-io silences stderr
    restore_snapshot = {}                                        # --then-restore's, also in a plain run (25 Dec 2026: UnboundLocalError without --call-pos)
    try:
        if o.watch is None and o.trace_from is None and o.watch_stack is None and o.flowhash is None and not o.call_pos and not o.count_at and not o.pairs_at and not o.regs_at and not o.regs_each and not o.reads_at and not o.unpatch_when:
            e.uc.emu_start(pc, 0, timeout=4 * 3600 * 1000000, count=o.max_instructions)
        else:                                               # in slices, bare: nothing in Python between them but a look
            wparts = o.watch.split(":") if o.watch else None
            slice_ = int(wparts[2], 0) if wparts and len(wparts) > 2 and wparts[2] else 2000000
            if o.flowhash and ":" in o.flowhash:                # --flowhash FILE:SLICE
                o.flowhash, slice_ = o.flowhash.split(":")[0], int(o.flowhash.split(":")[1], 0)
            # LO:HI[:SLICE][:VALUE]: engine-relative, or absolute when LO is 32 bits or more (the thread's stack is at 0x76f0...);
            # with VALUE (hex): the run stops when the bytes LO..HI ARE that value (right-aligned), not when they differ from the start's
            watched = (int(wparts[0], 0), int(wparts[1], 0)) if wparts else None
            wabs = bool(watched and watched[0] >= 0x100000000)
            wval = int(wparts[3], 0) if wparts and len(wparts) > 3 and wparts[3] else None
            waddr = (lambda a: a if wabs else base + a)
            before = bytes(e.uc.mem_read(waddr(watched[0]), watched[1] - watched[0])) if watched else b""
            wbytes = (wval.to_bytes((watched[1] - watched[0]), "little") if watched else b"") if wval is not None else None
            n0, lim = (int(x, 0) for x in (o.trace_from.split(":") + ["6000000"])[:2]) if o.trace_from else ((1 << 62), 0) if (o.call_pos or o.count_at or o.pairs_at or o.regs_at or o.regs_each or o.reads_at or o.unpatch_when) else (0, 0)
            lim0 = lim
            done, k = 0, 0
            wstack = int(o.watch_stack.split(":")[0], 0) if o.watch_stack else None
            if o.watch_stack and len(o.watch_stack.split(":")) > 1 and o.watch_stack.split(":")[1]:
                slice_ = int(o.watch_stack.split(":")[1], 0)
            # --trace-from N:LIMIT:SLICE: the bare slices before the recording are as long as those of the run that measured N.
            # The count of a run depends a little on the length of its slices (about two instructions a slice are not seen by
            # the budget hook: a run in 20,000-instruction slices counts 130,000 lower over 1.39 milliard than one in
            # 2,000,000-instruction slices -- 22 Dec 2026, the same store at 1,379,777,000 and at 1,379,910,000)
            if o.trace_from is not None and o.trace_from.count(":") >= 2 and o.trace_from.split(":")[2]:
                slice_ = int(o.trace_from.split(":")[2], 0)
            scan_lo, scan_n, wpat = ((sp - 0x8000) & ~0xfff, 0xc000, wstack.to_bytes(8, "little")) if wstack is not None else (0, 0, b"")
            flow = [0]                                       # the hash of the blocks executed in the slice
            flowf = open(o.flowhash, "w") if o.flowhash else None
            if flowf:
                flowf.write("# slice  instruction  hash of the blocks' addresses\n")
            budget = [slice_, 0]                             # the slices end where a block begins: the run can be taken up there; [1]: the block that ended one
            def on_budget(uc, address, size, ud):        # a block's size is in bytes: four an instruction
                budget[0] -= size // 4
                if o.call_pos or o.count_at or o.pairs_at or o.regs_at or o.regs_each or o.reads_at or o.unpatch_when:   # --call-pos: the instruction count as this slice goes (for the calls' positions)
                    e.icount = done + b0 - max(0, budget[0])
                    if regs_at[0] is not None and e.icount >= regs_at[0]:
                        regs_at[0] = None
                        print("ctx: regs at instruction %d: %s" % (e.icount, " ".join("x%d=%x" % (i_, e.reg(i_)) for i_ in range(31)) + " sp=%x" % e.uc.reg_read(emu.SP)), file=sys.__stderr__, flush=True)
                flow[0] = (flow[0] * 1000003 + address) & 0xffffffffffff
                for d_ in dumps_abs:                     # --dump-abs-at: once, at the first block past N
                    if d_[0] >= 0 and e.icount >= d_[0]:
                        open(d_[3], "wb").write(bytes(uc.mem_read(d_[1], d_[2])))
                        print("ctx: --dump-abs-at: at instruction %d: %d byte(s) at 0x%x written to %s" % (e.icount, d_[2], d_[1], d_[3]), flush=True)
                        d_[0] = -1
                if budget[0] <= 0:                       # this block is not run: the slice ran what came before it
                    budget[1] = size // 4
                    uc.emu_stop()
                for u_ in unp:                            # --unpatch-when: the cell is read every 256 instructions (a write hook does not see a
                    if u_[3] is None and not u_[5] and e.icount >= u_[7]:   # second write to a page: runs 90-92), the slice ends when the stub acted
                        u_[7] = e.icount + 256
                        v_ = int.from_bytes(uc.mem_read(u_[0], 8), "little")
                        if (v_ >= u_[8]) if u_[8] is not None else any(uc.mem_read(u_[0], 8)):
                            u_[3] = e.icount + u_[1]
                            print("ctx: --unpatch-when: the cell 0x%x reads %d (read at instruction %d)" % (u_[0], v_, e.icount), flush=True)
                    if u_[3] is not None and not u_[5] and e.icount >= u_[3]:
                        unp_apply[0] = True                 # asked for at every block's start until the main loop has done it (a first ask may be
                        uc.emu_stop()                       # lost while the stub's blocks are still new to the translator: run 87)
            budget_hook = e.uc.hook_add(UC_HOOK_BLOCK, on_budget)   # one Python call a block: the only cost of a bare slice
            cats = []
            if o.count_at:                                            # --count-at ADDR:REG:V1,V2: how often a register has these values at an instruction
                for spec_ in o.count_at:
                    a_, r_, vs_ = spec_.split(":")
                    c_ = [base + int(a_, 0), r_, [int(v, 0) for v in vs_.split(",")], [0] * len(vs_.split(",")), [None] * len(vs_.split(",")), 0]
                    cats.append(c_)

                def on_count(uc, address, size, ud):
                    for c_ in cats:
                        if address == c_[0]:
                            v_ = e.reg(int(c_[1][1:]))
                            c_[5] += 1
                            for i_ in range(len(c_[2])):
                                if v_ == c_[2][i_]:
                                    c_[3][i_] += 1
                                    if c_[4][i_] is None:
                                        c_[4][i_] = (e.icount, done)
                for c_ in cats:
                    e.uc.hook_add(emu.UC_HOOK_CODE, on_count, begin=c_[0], end=c_[0] + 3)
            regs_at = [int(o.regs_at, 0)] if o.regs_at else [None]
            dumps_abs = []                                       # --dump-abs-at N:ADDR:LEN:FILE
            if o.dump_abs_at:
                for spec_ in o.dump_abs_at:
                    n_, a_, l_, file_ = spec_.split(":")
                    dumps_abs.append([int(n_, 0), int(a_, 0) + (base if int(a_, 0) < 0x100000000 else 0), int(l_, 0), file_])
            dumps = []                                            # --dump-when ADDR:REG:VALUE:OFF:LEN:FILE
            if o.dump_when:
                for spec_ in o.dump_when:
                    a_, r_, v_, off_, len_, file_ = spec_.split(":")
                    dumps.append([base + int(a_, 0), int(r_[1:]), int(v_, 0), int(off_, 0), int(len_, 0), file_, 0])
                def on_dump(uc, address, size, ud):
                    for d_ in dumps:
                        if d_[6] or e.reg(d_[1]) != d_[2]:
                            continue
                        d_[6] = 1
                        sp_ = uc.reg_read(emu.SP)
                        data_ = bytes(uc.mem_read(sp_ + d_[3] if d_[3] >= 0 else sp_ + d_[3], d_[4]))
                        open(d_[5], "wb").write(data_)
                        print("ctx: --dump-when: at instruction %d the register x%d is 0x%x: sp 0x%x, %d byte(s) from sp%+#x written to %s; %s" % (
                            e.icount, d_[1], d_[2], sp_, d_[4], d_[3], d_[5], " ".join("x%d=%x" % (i_, e.reg(i_)) for i_ in range(31))), flush=True)
                for d_ in dumps:
                    e.uc.hook_add(emu.UC_HOOK_CODE, on_dump, begin=d_[0], end=d_[0] + 3)
            pairs = []
            if o.pairs_at:                                            # --pairs-at ADDR:REG1:REG2:FILE
                for spec_ in o.pairs_at:
                    a_, r1_, r2_, file_ = spec_.split(":")
                    pairs.append([base + int(a_, 0), int(r1_[1:]), int(r2_[1:]), open(file_, "w")])
                def on_pairs(uc, address, size, ud):
                    for p_ in pairs:
                        if address == p_[0]:
                            p_[3].write("%d %x %x\n" % (e.icount, e.reg(p_[1]), e.reg(p_[2])))
                for p_ in pairs:
                    e.uc.hook_add(emu.UC_HOOK_CODE, on_pairs, begin=p_[0], end=p_[0] + 3)
            eachs = []
            if o.regs_each:                                            # --regs-each ADDR:FILE
                for spec_ in o.regs_each:
                    a_, file_, from_ = (spec_.split(":") + ["0"])[:3]    # ADDR:FILE[:CALL]: from the CALL-th call through the import table or a system call on
                    eachs.append([base + int(a_, 0), open(file_, "w"), [0], int(from_, 0)])
                def on_each(uc, address, size, ud):
                    for p_ in eachs:
                        if address == p_[0] and len(getattr(e, "calls", ())) >= p_[3]:
                            p_[2][0] += 1
                            p_[1].write("%d %d %s\n" % (e.icount, p_[2][0], " ".join("%x" % e.reg(i_) for i_ in range(31))))
                for p_ in eachs:
                    e.uc.hook_add(emu.UC_HOOK_CODE, on_each, begin=p_[0], end=p_[0] + 3)
            wvs = []                                                  # --watch-value FROM:TO:HEX,...:FILE
            if o.watch_value:
                for spec_ in o.watch_value:
                    f_, t_, hx_, file_ = spec_.split(":", 3)
                    hs_ = " ".join(open(hx_[1:]).read().split()) if hx_.startswith("@") else hx_     # @FILE: the values are in a file (not on the command line of the log)
                    wvs.append({"from": int(f_, 0), "to": int(t_, 0), "vals": [int(x_, 0) for x_ in hs_.replace(",", " ").split()], "fh": open(file_, "w"), "slots": {}, "n": 0})
                def on_wv_write(uc, access, address, size, value, ud):
                    ic_ = e.icount
                    for w_ in wvs:
                        if not (w_["from"] <= ic_ <= w_["to"]) or size != 8:
                            continue
                        v_ = value & 0xffffffffffffffff
                        if v_ in w_["vals"] and address not in w_["slots"] and w_["n"] < 40:
                            w_["n"] += 1
                            w_["slots"][address] = v_
                            w_["fh"].write("W %d E+0x%x addr 0x%x sp%+#x val#%d\n" % (ic_, uc.reg_read(A.UC_ARM64_REG_PC) - base, address, address - sp, w_["vals"].index(v_)))
                            def mk_rd(ad_, wv_):
                                def on_wv_read(uc2, access2, address2, size2, value2, ud2):
                                    wv_["fh"].write("R %d E+0x%x addr 0x%x sp%+#x val 0x%x regs %s\n" % (e.icount, uc2.reg_read(A.UC_ARM64_REG_PC) - base, ad_, ad_ - sp, value2 & 0xffffffffffffffff, " ".join("%x" % e.reg(i_) for i_ in range(31))))
                                return on_wv_read
                            e.uc.hook_add(emu.UC_HOOK_MEM_READ, mk_rd(address, w_), begin=address, end=address + 7)
                for w_ in wvs:
                    e.uc.hook_add(emu.UC_HOOK_MEM_WRITE, on_wv_write, begin=sp - 0x10000, end=sp + 0xfff)
            rds = []
            if o.reads_at:                                            # --reads-at ADDR:LEN:FILE: a read hook on E+ADDR..E+ADDR+LEN only
                def mk_reads(f_):
                    def on_read(uc, access, address, size, value, ud):
                        f_.write("%d %x %d %x %s\n" % (e.icount, uc.reg_read(A.UC_ARM64_REG_PC), size, value & 0xffffffffffffffff, " ".join("%x" % e.reg(i_) for i_ in range(31))))
                    return on_read
                for spec_ in o.reads_at:
                    a_, l_, file_ = spec_.split(":")
                    rds.append(open(file_, "w"))
                    e.uc.hook_add(UC_HOOK_MEM_READ, mk_reads(rds[-1]), begin=base + int(a_, 0), end=base + int(a_, 0) + int(l_, 0) - 1)
            unp = []                                         # --unpatch-when ADDR:DELAY:OFF:LEN: [cell, delay, off, due, original, done]
            unp_apply = [False]
            if o.unpatch_when:                             # [cell, delay, off, due, original, done, len, next reading, or more]
                for spec_ in o.unpatch_when:
                    f_ = [int(x_, 0) for x_ in spec_.split(":")]
                    a_, d_, off_, len_ = f_[:4]
                    unp.append([a_, d_, off_, None, bytes(e.uc.mem_read(base + off_, len_)), False, len_, 0, f_[4] if len(f_) > 4 else None])
                print("ctx: --unpatch-when: the cell 0x%x read for the bytes E+0x%x..+0x%x" % (unp[0][0], unp[0][2], unp[0][2] + unp[0][6]), flush=True)
            poke_after = sorted((int(x_.split(":", 1)[0], 0), x_.split(":", 1)[1]) for x_ in o.poke_abs_after)   # --poke-abs-after N:ADDR=HEX
            repl_after = []                                       # --replace-after N:LO:HI:OLD=NEW
            for x_ in o.replace_after:
                n_, lo_, hi_, on_ = x_.split(":")
                repl_after.append((int(n_, 0), int(lo_, 0), int(hi_, 0), bytes.fromhex(on_.split("=")[0]), bytes.fromhex(on_.split("=")[1])))
            repl_after.sort(key=lambda r_: r_[0])
            restore_snapshot = {}                                # --then-restore: the bytes as they are before the native runs (what a forked child would still hold)
            for rg_ in o.then_restore:
                lo_, hi_ = (int(x_, 0) for x_ in rg_.split(":"))
                restore_snapshot[lo_] = (lo_, hi_, bytes(e.uc.mem_read(lo_, hi_ - lo_)))
                print("ctx: --then-restore: 0x%x..0x%x taken as it is before the native (%d byte(s))" % (lo_, hi_, hi_ - lo_), flush=True)
            t_left = lambda: max(1, 4 * 3600 * 1000000 - int((time.time() - t0) * 1000000))
            while e.stopped is None:
                if o.trace_from is not None and live is None and n0 - done <= 200000:
                    start_live()                                  # within 200K of N (the bare slices are cut to 128K before N and end where blocks
                    print("ctx: recording from instruction %d on (slice %d; asked %d)" % (done, k, n0), flush=True)   # begin: a budget smaller than the next block runs nothing, for ever)
                if live is not None:
                    budget[0] = min(2000000, lim)                # the recorded slices are long again (a short SLICE is for the count before)
                elif o.trace_from is not None and done + slice_ > n0 - 131072 and n0 - done > 200000:
                    budget[0] = n0 - 131072 - done                # the last bare slices end 128K before where the recording is to begin
                if budget[0] < 4096:
                    budget[0] = 4096                              # never a budget a block could exceed: a page of instructions at most
                b0 = budget[0]
                e.uc.emu_start(pc if k == 0 else e.uc.reg_read(A.UC_ARM64_REG_PC), 0, timeout=t_left(), count=0)
                n = b0 - max(0, budget[0]) - (budget[1] if budget[0] <= 0 else 0)   # what this slice ran: without the block that stopped it
                budget[1] = 0
                done += n
                k += 1
                budget[0] = slice_
                budget[1] = 0
                if unp_apply[0]:                           # --unpatch-when: between two slices the vendor's bytes go back where the stub was
                    unp_apply[0] = False
                    for u_ in unp:
                        if u_[3] is not None and not u_[5] and done >= u_[3]:
                            u_[5] = True
                            e.wr(base + u_[2], u_[4])
                            e.uc.ctl_flush_tb()
                            print("ctx: unpatched E+0x%x..+0x%x with %s at instruction %d (the cell 0x%x was written %d instructions before)" % (
                                u_[2], u_[2] + u_[6], u_[4].hex(), done, u_[0], u_[1]), flush=True)
                while repl_after and done >= repl_after[0][0]:    # --replace-after N:LO:HI:OLD=NEW: every place of OLD in LO..HI made NEW, at the first slice's end from N on
                    n_, lo_, hi_, oldn_, newn_ = repl_after[0]
                    mem_ = bytes(e.uc.mem_read(lo_, hi_ - lo_))
                    k_, pos_, where_ = 0, mem_.find(oldn_), []
                    while pos_ >= 0:
                        e.wr(lo_ + pos_, newn_)
                        where_.append("0x%x" % (lo_ + pos_))
                        k_ += 1
                        pos_ = mem_.find(oldn_, pos_ + 1)
                    repl_after.pop(0)
                    print("ctx: --replace-after: the places: %s" % " ".join(where_[:8]), flush=True)
                    print("ctx: --replace-after: %d place(s) of %d byte(s) replaced in 0x%x..0x%x after %d instructions (asked: from %d)" % (k_, len(oldn_), lo_, hi_, done, n_), flush=True)
                while poke_after and done >= poke_after[0][0]:   # --poke-abs-after N:ADDR=HEX: at the first slice's end from N instructions on
                    n_, rest_ = poke_after[0]
                    ad_, hx_ = rest_.split("=", 1)
                    e.wr(int(ad_, 0), bytes.fromhex(hx_))
                    poke_after.pop(0)
                    print("ctx: --poke-abs-after: %d byte(s) written at 0x%x after %d instructions (asked: from %d)" % (len(bytes.fromhex(hx_)), int(ad_, 0), done, n_), flush=True)
                if e.stopped is not None:
                    break
                pc_now = e.uc.reg_read(A.UC_ARM64_REG_PC)
                if pc_now == 0 or ((o.entry or o.call) and pc_now == result_entry_lr):
                    e.stopped = "returned to the caller: x0 = 0x%x (after %d instructions, in slices)" % (e.reg(0), done)
                    break
                if live is not None:
                    lim -= max(n, 0)
                    if budget[0] <= 0 or lim <= 0:                  # the slice ran its budget out (the block that would cross it is not run): done
                        e.stopped = "the recording's budget is spent (%d instructions after instruction %d)" % (lim0, n0)
                        break
                    continue
                if flowf:
                    flowf.write("%d %d %x\n" % (k, done, flow[0]))
                    flow[0] = 0
                if wstack is not None and e.stopped is None:
                    at = bytes(e.uc.mem_read(scan_lo, scan_n)).find(wpat)
                    if at >= 0:
                        e.stopped = "watch-stack: the value 0x%x is on the stack at 0x%x (sp 0x%x) in slice %d, that is between instruction %d and %d (--trace-from %d)" % (
                            wstack, scan_lo + at, e.uc.reg_read(emu.SP), k, done - n, done, done - n)
                        break
                if watched:
                    now = bytes(e.uc.mem_read(waddr(watched[0]), watched[1] - watched[0]))
                    if now == wbytes if wbytes is not None else now != before:
                        e.stopped = "watch: %s0x%x..0x%x %s in slice %d, that is between instruction %d and %d (--trace-from %d)" % (
                            "E+" if not wabs else "", watched[0], watched[1], "took the value asked for" if wbytes is not None else "changed", k, done - n, done, done - n)
                        for i_ in range(0, len(now), 8):
                            if now[i_:i_ + 8] != before[i_:i_ + 8]:
                                log("ctx:   E+0x%x: %s -> %s" % (watched[0] + i_, before[i_:i_ + 8].hex(), now[i_:i_ + 8].hex()))
                        break
                if done >= o.max_instructions:
                    e.stopped = "instruction limit (in slices)"
                    break
            e.uc.hook_del(budget_hook)
            for p_ in pairs:
                p_[3].close()
            for p_ in eachs:
                p_[1].close()
            for f_ in rds:
                f_.close()
            for c_ in cats:
                log("ctx: count-at E+0x%x: %s seen %d time(s): %s" % (c_[0] - base, c_[1], c_[5], "; ".join(
                    "0x%x %d time(s), the first at about instruction %s" % (c_[2][i_], c_[3][i_], c_[4][i_][0] if c_[4][i_] else "-") for i_ in range(len(c_[2])))))
            if flowf:
                flowf.close()
        if window is not None and window.stopped and e.stopped is None:   # stopped at the fetch the window opens at: its hooks, and on (the same budget)
            window.open()                                                  # ... from where its pc points: at the fetch's load, or at the entry of the block after it
            e.uc.emu_start(e.uc.reg_read(A.UC_ARM64_REG_PC), 0, timeout=max(1, 4 * 3600 * 1000000 - int((time.time() - t0) * 1000000)),
                          count=max(1, o.max_instructions - e.icount))
            print("ctx: window: " + window.describe(), flush=True)
        for k_, th_ in enumerate(o.then):                 # what runs after the native: the threads it started, with the state it left
            c_, _, g_ = th_.partition(":")
            if c_ == "pthread":                            # the start routine of the engine's N-th pthread_create, and its argument
                n_ = int(g_)
                if n_ >= len(e.thread_routines):
                    print("ctx: --then %s: the engine made %d pthread_create call(s) only" % (c_, len(e.thread_routines)), flush=True)
                    continue
                pc2, arg_ = e.thread_routines[n_]
                desc = "the thread routine of pthread_create %d" % n_
            else:
                pc2, arg_ = base + int(c_, 16), e.env if g_ == "env" else (int(g_, 16) if g_ else 0)     # x0 = env: this emulator's JNIEnv, as a native gets it
                desc = "E+0x%s" % c_
            first_ = e.stopped
            print("ctx: --then: %s (E+0x%x) with x0 = 0x%x, after: %s" % (desc, pc2 - base, arg_, first_), flush=True)
            log("ctx: --then: %s (E+0x%x) with x0 = 0x%x, after: %s" % (desc, pc2 - base, arg_, first_))
            e.uc.reg_write(emu.SP, sp)
            e.setreg(30, result_entry_lr)
            e.setreg(0, arg_)
            e.setreg(1, 0)
            e.setreg(2, 0)
            e.setreg(3, 0)
            for lo_ in sorted(restore_snapshot):               # --then-restore LO:HI: the state of before the native, back (as a forked child's memory would be)
                now_ = bytes(e.uc.mem_read(lo_, len(restore_snapshot[lo_][2])))
                if now_ != restore_snapshot[lo_][2]:             # what the native changed there: the ranges, not the values
                    d_ = [i_ for i_ in range(len(now_)) if now_[i_] != restore_snapshot[lo_][2][i_]]
                    ranges_, a_, prev_ = [], d_[0], d_[0]
                    for i_ in d_[1:]:
                        if i_ > prev_ + 8:                       # a gap of more than 8 bytes: another range
                            ranges_.append((a_, prev_ + 1)); a_ = i_
                        prev_ = i_
                    ranges_.append((a_, prev_ + 1))
                    print("ctx: --then-restore: since the start %d byte(s) changed in %d range(s) of 0x%x..0x%x: %s" % (len(d_), len(ranges_), lo_, restore_snapshot[lo_][1],
                          " ".join("E+%x..%x" % (lo_ + a2 - base, lo_ + b2 - base) for a2, b2 in ranges_[:40]) + (" ..." if len(ranges_) > 40 else "")), flush=True)
                e.wr(lo_, restore_snapshot[lo_][2])
                print("ctx: --then-restore: 0x%x..0x%x put back as before the native (%d byte(s))" % (lo_, restore_snapshot[lo_][1], len(restore_snapshot[lo_][2])), flush=True)
            for a_ in o.then_arg:                             # --then-arg REG=VALUE
                r_, v_ = a_.split("=")
                e.setreg(int(r_[1:]), int(v_, 16))
            for j_ in o.then_java:                           # --then-java REG=bytes:FILE: the arguments of the call after
                r_, kind_, val_ = j_.split(":", 1)[0].split("=")[0], j_.split("=", 1)[1].split(":")[0], j_.split("=", 1)[1].split(":", 1)[1]
                if kind_ != "bytes":
                    raise SystemExit("--then-java: only bytes")
                e.setreg(int(r_[1:]), e.jbytes(open(val_, "rb").read()))
            e.stopped = None
            e.calls = []
            e.patch_at = sorted([(int(a_, 0), int(b_, 0), bytes.fromhex(h_)) for a_, b_, h_ in (x_.split(":") for x_ in o.then_patch_at)], key=lambda q_: q_[0]) if k_ == 0 else []
            ic0_ = e.icount
            nd_ = len(emu.TAMPER.done) if emu.TAMPER is not None else 0
            e.uc.reg_write(A.UC_ARM64_REG_PC, pc2)
            then_live = None
            then_live_skip = 0
            if isinstance(o.then_live, str):                # SKIP:N: the N instructions after the first SKIP
                then_live_skip, o.then_live = (int(x) for x in o.then_live.split(":"))
            if o.then_live > 0:                             # the first instructions of the call, recorded like --live
                import taint as taintmod
                import lively
                taintmod.arm64(A)
                lively.bind(A)
                lmd2 = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
                lmd2.detail = True
                tl = lively.Live(lmd2, base, open("%s-then%d.live" % (o.stem, k_), "w"), base + P["vmcode"][0], base + P["vmcode"][1])
                then_live = {"n": 0, "hooks": [], "live": tl}

                def then_code(uc, address, size, ud, _tl=tl, _st=then_live):
                    _st["n"] += 1
                    if _st["n"] <= then_live_skip:         # --then-live SKIP:N: the recording starts after SKIP instructions
                        return
                    if _st["n"] > then_live_skip + o.then_live:
                        for h_ in _st["hooks"]:
                            e.uc.hook_del(h_)
                        _st["hooks"] = []
                        _tl.finish(uc)
                        return
                    _tl.on_code(uc, address, size, ud)
                then_live["hooks"] = [e.uc.hook_add(emu.UC_HOOK_CODE, then_code, begin=base, end=base + emu.ENGINE_SIZE - 1),
                                      e.uc.hook_add(UC_HOOK_MEM_READ, tl.on_read, begin=0, end=0xffffffffffffffff),
                                      e.uc.hook_add(UC_HOOK_MEM_WRITE, tl.on_write, begin=0, end=0xffffffffffffffff)]
            then_hist = {} if o.then_hist else None
            try:
                e.uc.emu_start(pc2, 0, timeout=max(1, 4 * 3600 * 1000000 - int((time.time() - t0) * 1000000)), count=o.then_budget)
            except UcError as ex2:
                e.stopped = e.stopped or ("error %s at E+0x%x" % (ex2, e.uc.reg_read(A.UC_ARM64_REG_PC) - base))
            if e.stopped is None:
                e.stopped = "stopped after the budget of %d instruction(s) (an endless loop, or a wait this emulator does not answer)" % o.then_budget
            if then_live is not None and then_live["hooks"]:
                for h_ in then_live["hooks"]:
                    e.uc.hook_del(h_)
                then_live["live"].finish(e.uc)
            if then_hist:
                with open("%s-then%d.hist" % (o.stem, k_), "w") as hf:
                    hf.write("\n".join("E+0x%06x %d" % kv for kv in sorted(then_hist.items())))
                print("ctx: --then: %d block(s) in %d different 16 KiB of code" % (sum(then_hist.values()), len(then_hist)), flush=True)
            then_hist = None
            print("ctx: --then: %s: %s" % (desc, e.stopped), flush=True)
            print("ctx: --then: %s: at its end x0 = 0x%x, pc E+0x%x, %d instruction(s) in this call" % (desc, e.reg(0), e.uc.reg_read(A.UC_ARM64_REG_PC) - base, e.icount - ic0_), flush=True)
            if emu.TAMPER is not None:                         # what --tamper did in this call (the kinds' own lines: hashes, never the bytes)
                for t_ in emu.TAMPER.done[nd_:]:
                    print("ctx: " + t_, flush=True)
                nd_ = len(emu.TAMPER.done)
            for pk_ in o.peek_abs:                             # --peek-abs: after every --then call too (the cells a stub wrote)
                a_, l_ = (int(x_, 0) for x_ in pk_.split(":"))
                print("ctx: peek-abs 0x%x..0x%x: %s" % (a_, a_ + l_, bytes(e.uc.mem_read(a_, l_)).hex()), flush=True)
            log("ctx: --then: %s: %s" % (desc, e.stopped))
        if o.then:
            e.stopped = first_
    except UcError as ex:
        e.stopped = e.stopped or ("error %s at E+0x%x" % (ex, e.uc.reg_read(A.UC_ARM64_REG_PC) - base))
    if e.stopped is None:
        if (o.entry or o.call) and e.uc.reg_read(A.UC_ARM64_REG_PC) == result_entry_lr:
            e.stopped = "returned to the caller: x0 = 0x%x" % e.reg(0)          # emu_start stops at its until address before the hook there fires: lr is 0 in a capture asked for from Java
        elif e.icount >= o.max_instructions:
            e.stopped = "instruction limit"
        elif time.time() - t0 >= 4 * 3600 - 30:
            e.stopped = "timed out after 4 h at 0x%x" % e.uc.reg_read(A.UC_ARM64_REG_PC)
        else:
            e.stopped = "stopped at 0x%x%s" % (e.uc.reg_read(A.UC_ARM64_REG_PC), " (the instruction limit, as the blocks were not counted)" if not e.o.count_blocks else "")
    log("ctx: %s; %d block(s), %.1f s; pc E+0x%x" % (e.stopped, e.nblocks, time.time() - t0, e.uc.reg_read(A.UC_ARM64_REG_PC) - base))
    if getattr(e, "max_calls", 0) or o.bare:
        log("ctx: the last %d call(s) came from: %s" % (len(e.last_calls), " ".join("E+0x%x" % w for w in e.last_calls[-12:])))
        try:                                         # what stands at the last place execution was (a block of one instruction that repeats is a loop)
            lastpc = tailblocks[-1][0] if tailblocks else e.uc.reg_read(A.UC_ARM64_REG_PC)
            log("ctx: memory at the last block (0x%x): %s" % (lastpc, bytes(e.uc.mem_read(lastpc, 32)).hex()))
        except Exception as ex:
            log("ctx: the memory at the last block cannot be read: %s" % ex)
        for c_ in e.calls[-14:]:
            log("ctx:   call %-34s %s" % (c_[0], " ".join("0x%x" % x if not isinstance(x, str) else x for x in c_[1]) if isinstance(c_[1], (list, tuple)) else c_[1]))
    if o.taint:
        taint_file.write(tracker.trailer())
        taint_file.close()
    if live:
        live.finish(e.uc)
    if o.keys:
        keys_file.close()
    if o.slice:
        slice_file.write(tracker.slice_head + "".join(tracker.slice_cur))
        slice_file.close()
    result["stopped"] = e.stopped
    result["blocks"] = e.nblocks if e.o.count_blocks else None       # not counted (--no-block-count): none
    result["instructions"] = e.icount if e.o.count_blocks else None
    result["message"] = None
    try:
        heap = e.rd(emu.HEAP, 0x4000)
        best = b""
        for mm in re.finditer(rb"[ -~]{12,}", heap):
            if len(mm.group(0)) > len(best):
                best = mm.group(0)
        if best:
            result["message"] = best.decode("latin1")
    except Exception as ex:
        result["message"] = "heap unreadable: %s" % ex
    if "unmapped" in state:
        result["unmapped"] = state["unmapped"][1]
    try:                                                    # what the engine asked of the world, counted (stdout: --no-io silences the rest)
        import collections as _collections
        _cnt = _collections.Counter(c[0] for c in e.calls)
        print("ctx: %d call(s) of %d kind(s): %s" % (sum(_cnt.values()), len(_cnt), "; ".join("%s x%d" % (k, v) for k, v in _cnt.most_common(70))), flush=True)
    except Exception:
        pass
    if o.brief:
        print("RESULT " + " ".join("%s=%s" % (k, (str(v).replace(" ", "_") if v is not None else "none")) for k, v in result.items()))
    if "unmapped" in state and (e.stopped or "").startswith("error"):
        access, address, size, value, pcul = state["unmapped"]
        log("ctx: unmapped %s at 0x%x (size %d, value 0x%x) from 0x%x" % (ACCESS.get(access, str(access)), address, size, value & 0xffffffffffffffff, pcul))
    log("ctx: registers: " + " ".join("x%d=0x%x" % (i, e.reg(i)) for i in range(0, 31)))
    try:
        x1 = e.reg(1)
        log("ctx: memory at x1 (0x%x), 8 words: %s" % (x1, " ".join(e.rd((x1 & 0xffffffffffffffff) + 8 * k, 8).hex() for k in range(8))))
    except Exception as ex:
        log("ctx: x1 not readable: %s" % ex)
    if not o.no_io or o.io_data:                                    # what the engine asked of the world: every import, Java call and system call, counted
        import collections
        cnt = collections.Counter(c[0] for c in e.calls)
        with open(o.stem + ".calls.txt", "w") as fh:
            for k, v in cnt.most_common():
                fh.write("%8d  %s\n" % (v, k))
        log("ctx: %d call(s) of %d kind(s) listed in %s.calls.txt" % (sum(cnt.values()), len(cnt), os.path.basename(o.stem)))
        with open(o.stem + ".callsat.txt", "w") as fh:             # the same calls in their order, with the instruction count of each
            for k, c in enumerate(e.calls):
                fh.write("%14d  %s%s\n" % (e.calls.at[k] if k < len(e.calls.at) else -1, c[0], (" a=" + " ".join("%#x" % (x & 0xFFFFFFFFFFFFFFFF) for x in c[1])) if (
                    os.environ.get("EMU_CALL_ARGS") and c[0].startswith("svc")) else ""))     # EMU_CALL_ARGS: the system calls' arguments (which clock, which pid)
    if fetchlog:
        fetchlog.finish()
        log("ctx: %d fetch(es), %d decoded, %d not followed%s" % (fetchlog.n, fetchlog.written, fetchlog.bad, " (light)" if fetchlog.light else ""))
    if fetchlog:
        if fetchlog.pieces or fetchlog.paths_out:
            if fetchlog.pieces:
                log("ctx: first sight: %d run(s) of handlers lifted, %d handler(s), %d instruction(s), %d with something not worked out" % (
                    fetchlog.npieces, len(fetchlog.pid), fetchlog.pidx, fetchlog.perr))
            if fetchlog.table:
                log("ctx: first sight, pass 2: %d run(s) did not take the path pass 1 saw; %d path(s) known, %d lifted" % (
                    fetchlog.mismatch, sum(len(t[0]) for t in fetchlog.table.values()), sum(len(v) for v in fetchlog.paths.values())))
            elif fetchlog.paths_out:
                log("ctx: pass 1: %d path(s) over %d handler(s), %d run(s)" % (
                    sum(len(d) for d in fetchlog.pid.values()), len(fetchlog.pid), sum(len(v) for v in fetchlog.occ.values())))
        for c in e.calls:
            if c[0].startswith("fetchlog:"):
                log("ctx: " + c[0])
    for idx in sorted(glob.glob(o.stem + "-data*.idx")):
        t_ = open(idx).read().split()
        a_, n_ = int(t_[0].split("=")[1], 16), int(t_[1].split("=")[1], 16)
        d_ = bytes(e.uc.mem_read(a_, n_))
        if o.dump_data:
            open("%s-data%s.bin" % (o.dump_data, idx[len(o.stem) + 5:-4]), "wb").write(d_)
        phone_ = open(idx[:-4] + ".bin", "rb").read()
        diff_ = [i for i in range(n_) if d_[i] != phone_[i]]
        rng_ = []
        for i in diff_:
            if rng_ and i == rng_[-1][1] + 1: rng_[-1][1] = i
            else: rng_.append([i, i])
        print("ctx: data piece %s: %d byte(s) differ from the capture at its entry, in %d range(s): %s" % (idx[len(o.stem) + 5:-4], len(diff_), len(rng_), " ".join("E+0x%x..0x%x" % (a_ - base + s_, a_ - base + e_) for s_, e_ in rng_[:12])), flush=True)
    if getattr(e, "newstrings", None):
        print("ctx: %d string(s) made by the engine: %s" % (len(e.newstrings), " | ".join(s[:260] for s in e.newstrings[:6])), flush=True)
    for part in o.peek or []:
        lo_, hi_ = (int(x, 0) for x in part.split(":"))
        hi_ = min(hi_, lo_ + 1024)
        print("ctx: peek E+0x%x..0x%x: %s" % (lo_, hi_, bytes(e.uc.mem_read(base + lo_, hi_ - lo_)).hex()), flush=True)
    for fr_ in getattr(o, "force_reg_hits", []):         # --force-reg: how often it acted
        log("ctx: --force-reg at E+0x%x (register %d): acted %d time(s)" % (fr_[0] - base, fr_[1], fr_[4]))
    if o.stack_addrs:                                    # --stack-addrs: the report
        with open(sa_path_, "w") as sf_:
            sf_.write("# engine addresses seen on the thread's stack from call %d on (every 1000th block): E+off, where on the stack (sp-relative, 16-byte bins), times seen, first/last scan\n" % sa_from_)
            for (w_, off_), e_ in sorted(sa_state_["seen"].items(), key=lambda q_: q_[0][0]):
                sf_.write("E+0x%07x  sp%+#7x  %6d  %d..%d\n" % (w_ - base, off_, e_[0], e_[1], e_[2]))
        code_ = sum(1 for (w_, off_) in sa_state_["seen"] if w_ - base < 0x249c000 or 0x26fc000 <= w_ - base < 0x4503000 or w_ - base >= 0x4504000)
        log("ctx: --stack-addrs: %d distinct engine address(es) on the stack (%d in code ranges)" % (len(sa_state_["seen"]), code_))
    for dk_ in o.dump_abs_end:                          # --dump-abs-end ADDR:LEN:FILE
        da_, dl_, df_ = dk_.split(":", 2)
        da_ = int(da_, 0)
        da_ = da_ + base if da_ < 0x100000000 else da_
        dl_ = int(dl_, 0)
        try:
            with open(df_, "wb") as dfh:
                dfh.write(bytes(e.uc.mem_read(da_, dl_)))
            print("ctx: --dump-abs-end: 0x%x (%d byte(s)) written to %s" % (da_, dl_, os.path.basename(df_)), flush=True)
        except Exception as ex:
            print("ctx: --dump-abs-end: 0x%x could not be read: %s" % (da_, ex), flush=True)
    for pk_ in o.peek_abs:
        a_, l_ = (int(x_, 0) for x_ in pk_.split(":"))
        print("ctx: peek-abs 0x%x..0x%x: %s" % (a_, a_ + l_, bytes(e.uc.mem_read(a_, l_)).hex()), flush=True)
    if e.jnicalls:
        with open(o.stem + ".jni.txt", "w") as jf:
            for nm, ar, lrr in e.jnicalls:
                jf.write("%s(%s) from E+0x%x\n" % (nm, ", ".join("0x%x" % v for v in ar), lrr - base))
        log("ctx: %d call(s) into Java, listed in %s.jni.txt; the last: %s" % (len(e.jnicalls), os.path.basename(o.stem), e.jnicalls[-1][0]))
        for t in (emu.TAMPER.done if emu.TAMPER is not None else []):
            print("ctx: " + t, flush=True)
    if tailblocks is not None:
        with open(o.stem + ".tail.txt", "w") as tf:
            tf.write("# the last %d block(s) of %d, then the last reads outside the thread's stack\n" % (len(tailblocks), state["n"]))
            for address, size, spb in tailblocks:
                if base <= address < base + emu.ENGINE_SIZE:
                    tf.write("E+0x%07x [%d] sp 0x%x  %s\n" % (address - base, size, spb, text(address, min(size // 4, 14))))
                else:
                    tf.write("0x%x [%d] sp 0x%x\n" % (address, size, spb))
            tf.write("# reads\n")
            for lrr in tailreads:
                tf.write(lrr + "\n")
        log("ctx: the last %d block(s) and %d read(s) are in %s.tail.txt" % (len(tailblocks), len(tailreads), os.path.basename(o.stem)))
    if e.zerorange:
        log("ctx: %d mapping(s) of the capture's list; %d page(s) that were not in memory were touched with zeros" % (len(e.zerorange), len(e.faked)))
    if e.lazyloaded:                                        # which saved pieces were needed: the ones to take along
        need = []
        for w in e.lazyloaded:
            if w[2] not in need:
                need.append(w[2])
        log("ctx: %d window(s) of the saved memory were touched (%d MiB), from %d piece(s): %s%s" % (
            len(e.lazyloaded), sum(w[1] for w in e.lazyloaded) >> 20, len(need), " ".join(need[:14]), " ..." if len(need) > 14 else ""))
    if e.faked:
        log("ctx: memory that was not saved, read with zeros (%d time(s)): %s" % (len(e.faked), " ".join("E+0x%x->0x%x" % (f[0], f[1]) for f in e.faked[:12])))
    if getattr(e, "session_poison", None):
        # --session-pointers poison: which words that were pointers in the capture were touched, and from where
        seen, lines_ = set(), []
        for pc_, ad_, ac_, sz_ in e.poison_touches:
            k_ = ((ad_ & 0x0000FFFFFFFFFFFF) - 0x5A0000000000) >> 3
            key_ = (k_, pc_, ac_ & 0xF)
            if key_ in seen:
                continue
            seen.add(key_)
            lines_.append("E+0x%x(w%d,%s,%d)@E+0x%x" % (emu.SEG[0] + 8 * k_, k_, emu.ACCESS.get(ac_, str(ac_)), sz_, pc_))
        words_ = sorted(set(int(x.split("(w")[1].split(",")[0]) for x in lines_))
        log("ctx: --session-pointers poison: %d word(s) of %d poisoned were touched (%d time(s)): %s%s" % (
            len(words_), e.session_poison, len(e.poison_touches), " ".join(lines_[:40]), " ..." if len(lines_) > 40 else ""))
        with open(o.stem + ".poison.txt", "w") as pf_:
            pf_.write("# --session-pointers poison: the words of the engine's data that were pointers in the capture and were touched: offset, word, access, size, from (engine-relative)\n")
            for x in lines_:
                pf_.write(x + "\n")
    if state["out"]:
        state["out"].close()
    data.close()
    imports.close()
    others.close()
    if bhash is not None:
        bhash.write(b"".join(bh_buf))
        bhash.close()
    if wh is not None:
        wh["out"].write("%d %08x\n" % (fieldlog[0].n if fieldlog[0] is not None else 0, wh["crc"] & 0xffffffff))
        wh["out"].close()
    for lo_, hi_, f_ in wlogs:
        f_.close()
    log("ctx: %d read(s) above sp; pc E+0x%x; the words above sp now (first 0x200): %s" % (
        len(state["reads"]), e.uc.reg_read(A.UC_ARM64_REG_PC) - base, " ".join("%016x" % e.u64(sp + i) for i in range(0, 0x200, 8))))


if __name__ == "__main__":
    main()
