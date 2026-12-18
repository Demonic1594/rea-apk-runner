"""A window of ctx.py --live-at: the instructions the engine executes from the N-th fetch of its stream on, L of them.

How it opens: the fetch log's hook on the stream marks the load of the N-th fetch as it is made (window.reached); the run
then stops at the entry of the next block, asked for from a block hook, and is taken up again there with the recording's
hooks (the code translated without them is flushed first).

The stop must not be asked for from inside the load's memory hook: the load runs to its end before the run stops (its
destination register is written) although the pc is set back to it, and after the resume it runs a second time with that
register already overwritten. That is nothing when the register plays no part in the load's address; a handler of the
engine reads the register it writes (`ldrh w1, [x25, x1]`), and a window opened there sent the run to another place
(17 Dec: the fourth permit line's chain died of it). A stop from a block hook comes before anything in the block has run,
and the resumed run is the uninterrupted one (emu/selftest.py asks it).

So the window begins with the first instruction of the block after the fetch's own, not with the fetch's load.

Before the window nothing is called per instruction or per memory access: only the block hook, which goes once the
window has opened. With the hooks there from the start and only gated (the first design), a run of the engine's hundreds
of millions of instructions spent most of its time in callbacks that did nothing.

Where a run cannot be stopped and resumed rightly (resume_works(): asked once per machine, with a loop in emulated
memory) the hooks are there from the start and gated by the number of the fetch: the same window, many times slower.
"""
import os
import emu
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_BLOCK, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_PROT_ALL
from unicorn import arm64_const as A

_RESUME = None


def resume_works():
    """can a run be stopped at the entry of a block and resumed there, exactly? (That is how a window of --live-at opens.)
    Asked once per process, with a loop in emulated memory whose load reads the register it writes (`ldrh w1, [x25, x1]`,
    the data holding 4): a load that had run before the stop would read another address after the resume. The loop stopped
    at its 777th load and resumed must read where the whole loop reads, and end as it ends."""
    global _RESUME
    if _RESUME is not None:
        return _RESUME
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_BLOCK, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_PROT_ALL
    CODE, DATA, STACK, N = 0x1000, 0x2000, 0x3000, 20000

    def loop(stop_at):
        uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        uc.mem_map(CODE, 0x1000, UC_PROT_ALL)
        uc.mem_map(DATA, 0x1000, UC_PROT_ALL)
        uc.mem_map(STACK, 0x1000, UC_PROT_ALL)
        end = CODE + 9 * 4
        # mov x0,#0 ; mov x3,N ; mov x25,DATA ; loop: ldrh w1,[x25,x1] ; add x1,x1,#4 ; add x0,x0,#1 ; cmp x0,x3 ; b.lt loop ; nop
        uc.mem_write(CODE, b"".join(w.to_bytes(4, "little") for w in (
            0xD2800000, 0xD2800000 | (N << 5) | 3, 0xD2800000 | (DATA << 5) | 25, 0x78616B21, 0x91001021, 0x91000400, 0xEB03001F, 0x54000000 | (0x7FFFC << 5) | 0xB, 0xD503201F)))
        uc.mem_write(DATA, b"\x04\x00" * 0x400)                 # every halfword is 4
        reads, pending, stopped = [], [False], [False]

        def on_read(uc, access, address, size, value, ud):
            reads.append(address)
            if stop_at and not stopped[0] and not pending[0] and len(reads) == stop_at:
                pending[0] = True                                # as the fetch log tells the window

        def on_block(uc, address, size, ud):
            if pending[0]:
                pending[0], stopped[0] = False, True
                uc.emu_stop()                                    # as the window stops the run

        uc.hook_add(UC_HOOK_MEM_READ, on_read, begin=DATA, end=DATA + 0xFFF)
        if stop_at:
            uc.hook_add(UC_HOOK_BLOCK, on_block)
        uc.emu_start(CODE, end)
        if stop_at:
            if not stopped[0] or uc.reg_read(A.UC_ARM64_REG_PC) != CODE + 3 * 4:
                return None                                      # it did not stop at the loop's load, before running it
            uc.ctl_flush_tb()
            uc.hook_add(UC_HOOK_CODE, lambda *a: None, begin=CODE, end=end - 4)     # as the window's hooks
            uc.hook_add(UC_HOOK_MEM_WRITE, lambda *a: None)
            uc.emu_start(uc.reg_read(A.UC_ARM64_REG_PC), end)
        return uc.reg_read(A.UC_ARM64_REG_X0), uc.reg_read(A.UC_ARM64_REG_X1), reads

    try:
        whole = loop(0)
        _RESUME = whole == (N, 8, [DATA] + [DATA + 8] * (N - 1)) and whole == loop(777)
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
        self.block = None                                        # the block hook that stops the run at the entry of the block after the fetch
        self.pending = False                                     # the fetch was made: stop at the entry of the next block
        self.stopped = False                                     # the run stopped there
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
            self.fetchlog.stop_before, self.fetchlog.on_stop = self.at, self.reached
            self.block = self.uc.hook_add(UC_HOOK_BLOCK, self.on_block)
        else:
            self.gated = True
            print("ctx: the window's hooks are there from the start (%s: slower)" % forced, flush=True)
            self.add(self.gated_code, self.gated_read, self.gated_write)

    def reached(self):
        """called by the fetch log from the load of the fetch the window opens at. That load runs to its end (the fetch is
        counted like any other); the run stops at the entry of the next block."""
        self.pending = True

    def on_block(self, uc, address, size, ud):
        if self.pending:
            self.pending, self.stopped = False, True
            uc.hook_del(self.block)                             # its one work is done: nothing is called per block any more
            self.block = None
            uc.emu_stop()                                       # nothing of this block has run: the run is taken up at its entry

    def open(self):
        """between the two runs: the recording's hooks, and the code translated without them dropped. The whole translation
        cache is flushed: ctl_remove_cache drops nothing when it is asked for a range as long as the engine (it was tried)"""
        self.add(self.on_code, self.on_read, self.on_write)
        self.uc.ctl_flush_tb()
        print("ctx: the window opens after fetch %d (pc E+0x%x)" % (self.fetchlog.n, self.uc.reg_read(A.UC_ARM64_REG_PC) - self.base), flush=True)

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
