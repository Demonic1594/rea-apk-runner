"""A window of ctx.py --live-at: the instructions the engine executes from the N-th fetch of its stream on, L of them.

The run is stopped just before that fetch is counted (by the fetch log's hook on the stream), the recording's hooks are
added, the code translated without them is dropped (the whole translation cache is flushed: a hook added while a run is
going, or with the code's cache dropped from inside a callback, does not reach code that is already translated), and the
run resumes where it stopped. A load stopped from its own memory hook runs again, so the fetch is counted and recorded
once, as the first instruction of the window.

Before the window nothing is then called per instruction or per memory access. With the hooks there from the start and
only gated (the first design), a run of the engine's hundreds of millions of instructions spent most of its time in
callbacks that did nothing.

Where a run cannot be stopped and resumed rightly (resume_works(): asked once per machine, with a loop in emulated
memory) the hooks are there from the start and gated by the number of the fetch: the same window, many times slower.
"""
import os
import emu
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_PROT_ALL
from unicorn import arm64_const as A

_RESUME = None


def resume_works():
    """can a run be stopped from a memory hook and resumed where it stopped, exactly? The loop stopped at its 777th load
    and resumed must end as the whole loop ends, with as many loads."""
    global _RESUME
    if _RESUME is not None:
        return _RESUME
    CODE, DATA, N = 0x1000, 0x2000, 20000

    def loop(stop_at):
        uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        uc.mem_map(CODE, 0x1000, UC_PROT_ALL)
        uc.mem_map(DATA, 0x1000, UC_PROT_ALL)
        back = 0x54000000 | ((1 - 4 & 0x7FFFF) << 5) | 0xB            # b.lt back to the load
        uc.mem_write(CODE, b"".join(w.to_bytes(4, "little") for w in (0x52800000, 0xB9400041, 0x11000400, 0x6B03001F, back, 0xD503201F)))
        uc.reg_write(A.UC_ARM64_REG_X2, DATA)
        uc.reg_write(A.UC_ARM64_REG_X3, N)
        loads, stop = [0], [False]

        def on_read(uc, access, address, size, value, ud):
            if stop_at and not stop[0] and loads[0] == stop_at - 1:   # not counted now: the load runs again after the resume
                stop[0] = True
                uc.emu_stop()
                return
            loads[0] += 1

        uc.hook_add(UC_HOOK_MEM_READ, on_read, begin=DATA, end=DATA + 0xFFF)
        uc.emu_start(CODE, CODE + 0x14)
        if stop[0]:
            if uc.reg_read(A.UC_ARM64_REG_PC) != CODE + 4 or loads[0] != stop_at - 1:
                return None                                      # it did not stop where it should have
            uc.ctl_remove_cache(CODE, CODE + 0x1000)
            uc.hook_add(UC_HOOK_CODE, lambda *a: None, begin=CODE, end=CODE + 0x14)
            uc.emu_start(uc.reg_read(A.UC_ARM64_REG_PC), CODE + 0x14)
        return uc.reg_read(A.UC_ARM64_REG_X0), loads[0]

    try:
        _RESUME = loop(0) == loop(777) == (N, N)
    except Exception:
        _RESUME = False
    return _RESUME


class Window:
    def __init__(self, uc, fetchlog, live, base, size, at, count):
        self.uc, self.fetchlog, self.live = uc, fetchlog, live
        self.base, self.size = base, size                        # the engine: where it sits, how long it is
        self.at, self.count = max(1, at), count                  # the fetch the window opens at (the first at the earliest), the instructions it records
        self.left = count                                        # ... and what is left of them
        self.handles = None                                      # the recording's hooks while the window is open
        self.stopped = False                                     # the run stopped at the fetch the window opens at
        self.closed_at = None                                    # the fetch the window ended at (how many were counted when it closed)
        self.gated = False                                       # the hooks are there from the start: where a run cannot be stopped and resumed

    def arm(self):
        """before the run: how the window will open. CTX_WINDOW_GATED in the environment asks for the hooks from the start"""
        if os.environ.get("CTX_WINDOW_GATED"):
            forced = "CTX_WINDOW_GATED"
        elif resume_works():
            forced = None
        else:
            forced = "a run cannot be stopped and resumed rightly on this machine"
        if forced is None:
            self.fetchlog.stop_before, self.fetchlog.on_stop = self.at, self.stop
        else:
            self.gated = True
            print("ctx: the window's hooks are there from the start (%s: slower)" % forced, flush=True)
            self.add(self.gated_code, self.gated_read, self.gated_write)

    def stop(self):
        """called by the fetch log from the load of the fetch the window opens at, before that fetch is counted"""
        self.stopped = True
        self.uc.emu_stop()                                       # the load runs again after the resume

    def open(self):
        """between the two runs: the recording's hooks, and the code translated without them dropped. The whole translation
        cache is flushed: ctl_remove_cache drops nothing when it is asked for a range as long as the engine (it was tried)"""
        self.add(self.on_code, self.on_read, self.on_write)
        self.uc.ctl_flush_tb()
        print("ctx: the window opens at fetch %d (pc E+0x%x)" % (self.fetchlog.n + 1, self.uc.reg_read(A.UC_ARM64_REG_PC) - self.base), flush=True)

    def add(self, code, read, write):
        self.handles = [self.uc.hook_add(emu.UC_HOOK_CODE, code, begin=self.base, end=self.base + self.size - 1),
                        self.uc.hook_add(UC_HOOK_MEM_READ, read, begin=0, end=0xffffffffffffffff),
                        self.uc.hook_add(UC_HOOK_MEM_WRITE, write, begin=0, end=0xffffffffffffffff)]

    def close(self):
        for h in self.handles or ():                             # the window is full: its hooks go, and the run goes on without them
            self.uc.hook_del(h)
        self.handles = None
        self.closed_at = self.fetchlog.n                          # the fetch being executed is not counted yet: one less than the last in the window

    def on_code(self, uc, address, size, ud):
        if self.handles is None:
            return
        if self.left <= 0:
            # the instruction after the last one of the window: it is not recorded; its call writes the last one's line,
            # with the registers it wrote and the memory it touched as they are now (written at the end of the run, they
            # were those of whatever ran afterwards)
            self.left = -1
            self.live.flush(uc)
            self.close()
            return
        self.left -= 1
        self.live.on_code(uc, address, size, ud)

    def on_read(self, uc, access, address, size, value, ud):
        if self.handles is not None and self.left >= 0:       # the last instruction's accesses are recorded too
            self.live.on_read(uc, access, address, size, value, ud)

    def on_write(self, uc, access, address, size, value, ud):
        if self.handles is not None and self.left >= 0:
            self.live.on_write(uc, access, address, size, value, ud)

    def gated_code(self, uc, address, size, ud):
        if self.fetchlog.n < self.at or self.left < 0:
            return
        if self.left == 0:
            self.left = -1
            self.live.flush(uc)
            self.close()
            return
        self.left -= 1
        self.live.on_code(uc, address, size, ud)

    def gated_read(self, uc, access, address, size, value, ud):
        if self.fetchlog.n >= self.at and self.left >= 0:
            self.live.on_read(uc, access, address, size, value, ud)

    def gated_write(self, uc, access, address, size, value, ud):
        if self.fetchlog.n >= self.at and self.left >= 0:
            self.live.on_write(uc, access, address, size, value, ud)

    def describe(self):
        """how far the window reached: the fetch it ended at when it filled, the run's last fetch when the run ended first"""
        end = self.fetchlog.n if self.closed_at is None else self.closed_at
        return "fetch %d .. %d, %d instruction(s) recorded%s" % (self.at, end, self.count, " (gated)" if self.gated else "")
