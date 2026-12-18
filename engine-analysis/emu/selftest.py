#!/usr/bin/env python3
"""The emulator's own checks, on a toy engine in emulated memory (no capture needed). Run on the machine that will do a
long run, before it: .github/workflows/stub-pipeline.yml does, in every chain job.

  1. a run stopped at the entry of a block and resumed there is the uninterrupted one (that is how a window of --live-at
     opens; a stop asked for from inside a load's memory hook is not: the load runs to its end first)
  2. the light field log (--fetch-light) says of every fetch what the full log says that a chain reads: its number, its
     handler, the address of its field
  3. a window records exactly L instructions from the block after its fetch on, the run makes the same fetches as without
     it, and ends as without the window; the window whose hooks are gated from the start (for a machine where a run cannot be stopped
     and resumed) records the same instructions

The exit status is 0 when all is well.
"""
import io
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import emu                                   # noqa: E402
import fetchlog as fetchlogmod               # noqa: E402
import lively                                # noqa: E402
import window as windowmod                   # noqa: E402
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN   # noqa: E402
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_BLOCK, UC_PROT_ALL, arm64_const as A   # noqa: E402

BASE = emu.BASE                              # the toy engine sits where the real one sits: the hooks are placed by offsets from it
CODE = BASE + 0x8000
STREAM = BASE + fetchlogmod.STREAM[0]        # inside the field log's range of the stream
STACK = 0x30000000
N = 40000                                    # the turns of the toy's loop: one fetch each
LOAD, UNTIL = 7, 13                          # the load that fetches is the 7th word; the run ends before the 13th


def mov3(r, v):
    return [0xD2800000 | ((v & 0xFFFF) << 5) | r, 0xF2A00000 | (((v >> 16) & 0xFFFF) << 5) | r, 0xF2C00000 | (((v >> 32) & 0xFFFF) << 5) | r]


CODE_WORDS = ([0xD2800000] + mov3(3, N) + mov3(2, STREAM) +            # mov x0,#0 ; mov x3,N ; mov x2,STREAM
               [0xB9400041, 0x91000400, 0xEB03001F,                    # loop: ldr w1,[x2] ; add x0,x0,#1 ; cmp x0,x3
                0x54000000 | ((LOAD - 10 & 0x7FFFF) << 5) | 0xB] +     # b.lt loop
               [0xD503201F, 0xD503201F])                               # nop ; nop


class Keep(io.StringIO):
    """a file finish() cannot close: its lines are read after the recorder's last flush"""
    def close(self):
        pass


class Toy:
    """what the field log asks of the emulator object: its Unicorn, a place for its notes, and the unmapped-memory helper"""
    def __init__(self, uc):
        self.uc, self.calls = uc, []

    def ensure(self, address):
        pass


def run(light=True, window_at=None, window_count=0, gated=False):
    """one run of the toy, as ctx.py would run the engine: the field log told of every block, a window armed before the
    run, and resumed where it stopped. Returns (x0, the fetches counted, the lines of the field log, the lines of the window)"""
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(CODE, 0x1000, UC_PROT_ALL)
    uc.mem_map(STREAM, 0x1000, UC_PROT_ALL)
    uc.mem_map(STACK, 0x10000, UC_PROT_ALL)
    uc.mem_write(CODE, b"".join(w.to_bytes(4, "little") for w in CODE_WORDS))
    uc.mem_write(STREAM, bytes(256))
    uc.reg_write(A.UC_ARM64_REG_SP, STACK + 0x8000)
    log, trace = Keep(), Keep()
    fieldlog = fetchlogmod.FetchLog(Toy(uc), log, light=light)
    fieldlog.install()
    uc.hook_add(UC_HOOK_BLOCK, lambda uc, address, size, ud: fieldlog.on_block(uc, address, size))     # as ctx.py's block hook tells it of every block
    live = window = None
    if window_at is not None:
        md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
        md.detail = True
        live = lively.Live(md, BASE, trace, STREAM, STREAM + 0x1000)
        windowmod._RESUME = False if gated else None
        window = windowmod.Window(uc, fieldlog, live, BASE, emu.ENGINE_SIZE, window_at, window_count)
        window.arm()
        windowmod._RESUME = None
    uc.emu_start(CODE, CODE + 4 * UNTIL, count=0)
    if window is not None and window.stopped:                # as ctx.py: the window's hooks, and on
        window.open()
        uc.emu_start(uc.reg_read(A.UC_ARM64_REG_PC), CODE + 4 * UNTIL, count=0)
    if live:
        live.finish(uc)                                      # writes the last instruction of the window
    fieldlog.finish()
    logged, traced = log.getvalue(), trace.getvalue()
    return uc.reg_read(A.UC_ARM64_REG_X0), fieldlog.n, [l.split("\t") for l in logged.splitlines()[1:]], [
        l.split("\t") for l in traced.splitlines() if not l.startswith("#")]


if __name__ == "__main__":
    os.environ.pop("CTX_WINDOW_GATED", None)                 # both ways of opening a window are tried here, by itself
    bad, t0 = [], time.time()

    def check(ok, what):
        print("%s %s" % ("ok  " if ok else "FAIL", what), flush=True)
        if not ok:
            bad.append(what)

    # 1. stopping and resuming
    r = windowmod.resume_works()
    check(r, "1. a run stopped at the entry of a block and resumed there reads where the uninterrupted one reads, and ends as it ends (the load reads the register it writes)")

    # 2. the light field log against the full one
    x0l, nl, light, _ = run(light=True)
    x0f, nf, full, _ = run(light=False)
    same = len(full) > 0 and all(a[0] == b[0] and a[1] == b[1] and a[-1] == b[-1] for a, b in zip(light, full))
    check(x0l == x0f == N and nl == nf == N and len(light) == N and same,
          "2. the light field log: %d line(s), the full one %d; number, handler and address agree on %d; x0 %d against %d" % (
              len(light), len(full), len(full), x0l, x0f))
    check(light[0] == ["1", "E+0x%x" % (CODE - BASE + 4 * LOAD), "4", "", "", "", "", "E+0x%x" % fetchlogmod.STREAM[0]],
          "   its first line is: " + " | ".join(light[0]))
    check(all(int(l[0]) == i + 1 for i, l in enumerate(light)), "   the fetches are numbered 1 .. %d without a gap" % len(light))

    # 3. a window, opened by stopping and resuming; and one whose hooks are gated from the start
    at, count = 777, 500
    cycle = ["%x" % (CODE - BASE + 4 * k) for k in (LOAD, LOAD + 1, LOAD + 2, LOAD + 3)]
    x0p, np_, plain, _ = run(light=True)
    x0w, nw, logw, win = run(light=True, window_at=at, window_count=count)
    x0g, ng, logg, wng = run(light=True, window_at=at, window_count=count, gated=True)
    check(x0w == x0p == N and nw == np_ == N and len(logw) == N, "3. with a window the run ends as without it (x0 %d, %d fetches against %d)" % (x0w, nw, np_))
    check(len(win) == count, "   the window has %d line(s) of %d" % (len(win), count))
    check(bool(win) and win[0][1] == cycle[0] and win[0][5].startswith("F"), "   its first line is a fetch's own load, the first instruction of the block after fetch %d's: %s" % (
        at, " | ".join(c[:44] for c in win[0][1:3]) + " | " + (win[0][5][:40] if win else "")))
    check(all(l[1] == cycle[i % 4] for i, l in enumerate(win)), "   the %d lines are %d turns of the loop in order" % (len(win), len(win) // 4))
    check(len(win) > 1 and ("0=%x" % at) in win[1][3].split(","),
          "   the second line reads x0 = %d: fetch %d's block had run to its end before the stop (%s)" % (at, at, win[1][3] if len(win) > 1 else ""))
    check(logw == plain, "   with the window the run made the same fetches as without it: its field log is the plain run's, line for line (%d)" % len(logw))
    check(x0g == N and ng == N and len(wng) == count, "   the gated window: the run ends as without it (x0 %d, %d fetches) and it has %d line(s)" % (x0g, ng, len(wng)))
    check(len(win) == len(wng) and win[0][1:] != wng[0][1:] and all(a[1:5] == b[1:5] for a, b in zip(win, wng[3:])),
          "   the gated window records the same instructions from three lines earlier (it begins right after the fetch's load, with the rest of the fetch's block: %d line(s) compared)" % max(0, len(win) - 3))
    print("%s in %.1f s" % ("ALL GOOD" if not bad else "%d CHECK(S) FAILED" % len(bad), time.time() - t0), flush=True)
    sys.exit(1 if bad else 0)
