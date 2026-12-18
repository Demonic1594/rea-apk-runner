"""A window of ctx.py --live-at: the instructions the engine executes from the N-th fetch of its stream on, L of them.

How it opens: the fetch log's hook on the stream sees the load of the N-th fetch as it is made (window.reached), the
run stops there, and is taken up again with the recording's hooks (the code translated without them is flushed first).
The window's first line is that load: it is made a second time, and recorded then.

The stop is asked for from inside the load's memory hook, which runs before the load has written anything. The window
keeps the registers a load can write (x0..x30, sp, the flags, v0..v31) as they are at that moment, and puts them back
between the two runs, with the pc at the load: at the stop the load has run in part or in whole (its destination
register is written; its base register is not moved, when the load moves it), so it is made again from the state it
started in. The run is then the uninterrupted one (emu/selftest.py asks it). Before the window nothing is called per
instruction, per memory access or per block: only the hook on the stream, which the light field log needs anyway.

The fetch log's hook is the first memory hook ctx.py adds, and a stop ends the calls of an access: the hooks added
after it are not called for the access that stops the run, and every hook sees the load when it runs again. Each sees
the fetch's load exactly once.

What was tried before it:
  - The same stop, the run taken up at the pc as the stop left it and no register put back (7820474 to 4c88e64): the
    load ran a second time with its destination register already overwritten. That is nothing unless the load reads
    that register; a handler of the engine does (`ldrh w1, [x25, x1]`): a window opened at such a fetch sent the run
    to another place (17 Dec: the fourth permit line's chain died of it). Such a flaw can only stop a chain early; it
    cannot make a wrong stub.
  - Taking the run up at the load + 4: exact for a plain load, wrong for one that moves its base register (not moved
    at the stop: a field of the stream would be skipped).
  - Stopping at the entry of the block after the fetch, asked for from a block hook (7c5a8e4): exact, but that hook
    is a Python call on every block of the run before the window (on the runner a replay of sig-authorize, 42 million
    blocks, took two to two and a half times as long). It stays as the way of fallback: where the stop in the load does
    not work on a machine (resume_works()), or when CTX_WINDOW_STOP=block asks for it. Its window begins after the
    fetch's own block.

Where neither works the hooks are there from the start and gated by the number of the fetch (CTX_WINDOW_GATED asks
for it): the same window, many times slower; it begins right after the fetch's load.
"""
import os
import sys
import emu
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_BLOCK, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_PROT_ALL
from unicorn import arm64_const as A

_RESUME = {}
_ERRORS = {}                                   # why resume_works() could not even be asked, per way (CTX_WINDOW_DEBUG prints it)
WRITTEN = [getattr(A, "UC_ARM64_REG_X%d" % r) for r in range(31)] + [A.UC_ARM64_REG_SP, A.UC_ARM64_REG_NZCV] + [
    getattr(A, "UC_ARM64_REG_Q%d" % r) for r in range(32)]     # the registers a load can write: what the window keeps at its stop


def resume_works(how="load"):
    """can a run be stopped at a fetch and taken up again, exactly? (That is how a window of --live-at opens.) Asked
    once per machine and per way, with loops in emulated memory whose load reads the register it writes
    (`ldrh w1, [x25, x1]`, the data holding 4) or moves its base register (`ldrh w1, [x25], #2`): a load that had run
    before the stop, or that runs again with a register overwritten or not moved, reads another address. The loop
    stopped at its 777th load and taken up again must read where the whole loop reads, and end as it ends, with a code
    hook and a write hook added in between, as the window adds its own.
    how = "load": the run stops in the load's memory hook and is taken up at that load, the registers put back.
    how = "block": it stops at the entry of the next block, asked for from a block hook."""
    if how in _RESUME:
        return _RESUME[how]
    CODE, DATA, STACK, N, M = 0x1000, 0x2000, 0x3000, 20000, 1000     # N turns of the loop whose load reads the register it writes; M of the one whose load moves its base register (2 bytes a turn, the data holds 0x800)
    LOOP, LOAD = CODE + 3 * 4, 0x78616B21               # ldrh w1, [x25, x1]
    LOAD_MOVING = 0x78402721                            # ldrh w1, [x25], #2

    def loop(words, load, stop_at):
        """the loop run whole (stop_at None), or stopped at its stop_at-th load and taken up again as the window does it.
        Returns x0, x1, x25 - DATA and the addresses read; None where it did not stop as it must."""
        uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        uc.mem_map(CODE, 0x1000, UC_PROT_ALL)
        uc.mem_map(DATA, 0x1000, UC_PROT_ALL)
        uc.mem_map(STACK, 0x1000, UC_PROT_ALL)
        end = CODE + len(words) * 4
        uc.mem_write(CODE, b"".join(w.to_bytes(4, "little") for w in words))
        uc.mem_write(DATA, b"\x04\x00" * 0x400)                 # every halfword is 4
        reads, s = [], {"n": 0, "saved": [], "at": None, "pending": False, "stopping": False, "stopped": False}

        def on_read(uc, access, address, size, value, ud):
            if s["stopping"]:
                return                                        # the run is stopping: this load runs again and is counted then
            s["n"] += 1
            if stop_at and s["n"] == stop_at:
                if how == "load":
                    s["saved"] = [(r, uc.reg_read(r)) for r in WRITTEN]     # as window.reached: before the load has written
                    s["at"], s["stopping"], s["stopped"] = uc.reg_read(A.UC_ARM64_REG_PC), True, True
                    uc.emu_stop()
                    return
                s["pending"] = True                           # as window.reached of the block way: the fetch is counted like any other
            reads.append(address)

        def on_block(uc, address, size, ud):
            if s["pending"]:
                s["pending"], s["stopped"] = False, True
                uc.emu_stop()                                 # as the window stops the run, at the entry of a block

        uc.hook_add(UC_HOOK_MEM_READ, on_read, begin=DATA, end=DATA + 0xFFF)
        if stop_at and how == "block":
            uc.hook_add(UC_HOOK_BLOCK, on_block)
        uc.emu_start(CODE, end)
        if stop_at:
            if not s["stopped"]:
                return None                                   # it never stopped
            if how == "load":
                if s["at"] != load:                           # the pc its hook saw is not the load's: the way cannot be trusted here
                    return None
                for r, v in s["saved"]:                       # as window.open: the registers as they were before the load
                    uc.reg_write(r, v)
                uc.reg_write(A.UC_ARM64_REG_PC, load)
                s["stopping"] = False                         # the load runs again now: it is counted
            elif uc.reg_read(A.UC_ARM64_REG_PC) != load:      # it did not stop at the loop's load, before running it
                return None
            uc.ctl_flush_tb()
            uc.hook_add(UC_HOOK_CODE, lambda *a: None, begin=CODE, end=end - 4)     # as the window's hooks
            uc.hook_add(UC_HOOK_MEM_WRITE, lambda *a: None)
            uc.emu_start(uc.reg_read(A.UC_ARM64_REG_PC), end)
        return uc.reg_read(A.UC_ARM64_REG_X0), uc.reg_read(A.UC_ARM64_REG_X1), uc.reg_read(A.UC_ARM64_REG_X25) - DATA, reads

    head = lambda n: [0xD2800000, 0xD2800000 | (n << 5) | 3, 0xD2800000 | (DATA << 5) | 25]        # mov x0,#0 ; mov x3,n ; mov x25,DATA
    #   loop: ldrh w1,[x25,x1] ; add x1,x1,#4 ; add x0,x0,#1 ; cmp x0,x3 ; b.lt loop ; nop
    fixed = head(N) + [LOAD, 0x91001021, 0x91000400, 0xEB03001F, 0x54000000 | (0x7FFFC << 5) | 0xB, 0xD503201F]
    #   loop: ldrh w1,[x25],#2 ; add x0,x0,#1 ; cmp x0,x3 ; b.lt loop ; nop
    moving = head(M) + [LOAD_MOVING, 0x91000400, 0xEB03001F, 0x54000000 | (0x7FFFD << 5) | 0xB, 0xD503201F]
    try:
        whole = loop(fixed, LOOP, None)
        ok = whole == (N, 8, 0, [DATA] + [DATA + 8] * (N - 1)) and whole == loop(fixed, LOOP, 777)
        if ok and how == "load":                              # a load that moves its base register: half done at the stop
            whole = loop(moving, LOOP, None)
            ok = whole == (M, 4, 2 * M, [DATA + 2 * i for i in range(M)]) and whole == loop(moving, LOOP, 777)
        _RESUME[how] = ok
    except Exception as ex:                                   # it cannot even be asked on this machine
        _ERRORS[how] = "%s: %s" % (ex.__class__.__name__, str(ex)[:80])
        _RESUME[how] = False
    return _RESUME[how]


class Window:
    def __init__(self, uc, fetchlog, live, base, size, at, count):
        self.uc, self.fetchlog, self.live = uc, fetchlog, live
        self.base, self.size = base, size                        # the engine: where it sits, how long it is
        self.at, self.count = max(1, at), count                  # the fetch the window opens at (the first at the earliest), the instructions it records
        self.left = count                                        # ... and what is left of them
        self.handles = None                                      # the recording's hooks while the window is open
        self.how = None                                          # "load", "block" or "gated": how the window opens (arm)
        self.block = None                                        # (the block way) the hook that stops the run at the entry of the block after the fetch
        self.pending = False                                     # (the block way) the fetch was made: stop at the entry of the next block
        self.saved, self.load = None, None                       # (the load way) the registers as they were before the fetch's load, and the load's address
        self.stopped = False                                     # the run stopped at the fetch
        self.closed_at = None                                    # the fetch the window ended at (how many were counted when it closed)
        self.gated = False                                       # the hooks are there from the start: where a run cannot be stopped and resumed

    def arm(self):
        """before the run: how the window will open. Stopped in the fetch's load where that works on this machine
        (resume_works), else at the entry of the next block, else the hooks from the start, gated. CTX_WINDOW_STOP=load
        or block asks for one of the two ways without asking the machine; CTX_WINDOW_GATED for the third."""
        if os.environ.get("CTX_WINDOW_GATED"):
            how = "gated"
        else:
            how = os.environ.get("CTX_WINDOW_STOP") or next((h for h in ("load", "block") if resume_works(h)), None) or "gated"
        if how not in ("load", "block", "gated"):
            sys.exit("ctx: CTX_WINDOW_STOP=%s: load, block or gated" % how)
        self.how = how
        if _ERRORS and os.environ.get("CTX_WINDOW_DEBUG"):
            print("ctx: a way of stopping could not be asked on this machine: %s" % "; ".join("%s: %s" % kv for kv in _ERRORS.items()), flush=True)
        if how == "gated":
            self.gated = True
            print("ctx: the window's hooks are there from the start (%s: slower)" % (
                "CTX_WINDOW_GATED" if os.environ.get("CTX_WINDOW_GATED") else "a run cannot be stopped and taken up again rightly on this machine"), flush=True)
            self.add(self.gated_code, self.gated_read, self.gated_write)
            return
        self.fetchlog.stop_before, self.fetchlog.on_stop = self.at, self.stop_in_load if how == "load" else self.reached
        if how == "block":
            self.block = self.uc.hook_add(UC_HOOK_BLOCK, self.on_block)

    def stop_in_load(self, pc):
        """(the load way) called by the fetch log from the memory hook of the fetch the window opens at, before the load
        has written anything: the registers as they are now are those the load starts with. The run stops; the load is
        made again after the resume. True tells the fetch log not to count the fetch now: it is counted when the load
        runs again."""
        self.saved = [(r, self.uc.reg_read(r)) for r in WRITTEN]
        self.load, self.stopped = pc, True
        self.uc.emu_stop()
        return True

    def reached(self, pc):
        """(the block way) called by the fetch log from the load of the fetch the window opens at. That load runs to its
        end (the fetch is counted like any other: False tells the fetch log so); the run stops at the entry of the next
        block, where nothing has run yet."""
        self.pending = True
        return False

    def on_block(self, uc, address, size, ud):
        if self.pending:
            self.pending, self.stopped = False, True
            uc.hook_del(self.block)                             # its one work is done: nothing is called per block any more
            self.block = None
            uc.emu_stop()                                       # nothing of this block has run: the run is taken up at its entry

    def open(self):
        """between the two runs: the recording's hooks, and the code translated without them dropped. The whole translation
        cache is flushed: ctl_remove_cache drops nothing when it is asked for a range as long as the engine (it was tried).
        The load way: the registers as they were before the fetch's load, and the pc at that load (ctx.py takes the run
        up again where the pc points)."""
        if self.how == "load":
            for r, v in self.saved:
                self.uc.reg_write(r, v)
            self.saved = None
            self.uc.reg_write(A.UC_ARM64_REG_PC, self.load)
            self.fetchlog.stopping = False                    # the load runs again now: the fetch is counted
        self.add(self.on_code, self.on_read, self.on_write)
        self.uc.ctl_flush_tb()
        print("ctx: the window opens at fetch %d (pc E+0x%x; %s)" % (self.at, self.uc.reg_read(A.UC_ARM64_REG_PC) - self.base,
              "stopped in the fetch's load, which runs again: the first instruction of the window" if self.how == "load" else
              "stopped at the entry of the block after the fetch"), flush=True)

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
