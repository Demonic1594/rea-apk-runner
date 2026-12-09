# The virtual machine of the Kawaii 1.9.1 engine - what the replays show

State of Dec 10, 2026 (work of one night, with the emulator on saved device states; see `experiments.py`).
All runs of section 2 are in `results/2026-12-10-engine-emu/`; the access lists are the artifact
`kawaii-vm-traces` of workflow run 48399579814.

## 1. The licence logic is an interpreter, and its program is read backwards

From the access lists of emulated runs (`vmtrace.py summary`), the install path of the engine
(`ctx-E`, a state captured when the engine read its flag `E+0x243a2dc` during `nativeInstall`):

- 4819 reads of the **program stream**, made by 1526 different handlers. The stream is not one block: the
  runs touch about 25 separate ranges in the executable image (`E+0x26fb4d0`, `E+0x27c0743`, `E+0x2863d84`,
  `E+0x2940a43`, `E+0x29a7890`, `E+0x30ec1fc` ... `E+0x360da4c`), i.e. the program is cut into pieces that
  lie between the handler code.
- A handler loads the operand of its instruction **just below a pointer** (`ldurb w, [x11, #-5]`,
  `ldurh w, [x11, #-2]`, `ldur w, [x11, #-4]`, `ldur x, [x11, #-0xa]`), decodes it, and moves the pointer
  down by the length of the instruction: 1, 2 or 4 bytes per step in most handlers, more in others
  (`sub x11, x11, #0x16`, `sub x11, x11, w27, uxtb #1`, `sub x11, x11, x7, lsr #29`: the length can come
  from a register). **The instruction pointer runs downward.**
- Operand sizes over the run: 1 byte 2364 x, 2 bytes 685 x, 4 bytes 1637 x, 8 bytes 133 x.
- The decoding is mostly an XOR with a rolling key that lives in a register (`eor w7, w7, w20`,
  `eor w13, w13, w20` ...) which the handlers keep changing (`sub w20, ...`, `eor w20, ...`); other
  frequent operations after the load are `b`, `sub`, `neg`, `add`, `and`, `sbc`, `cmp`, `cinc`, `adds`.
- The most frequent instructions in the handlers after their load (all runs): eor 1437, b 818, sub 736,
  neg 617, add 567, and 492, sbc 447, cmp 438, cinc 430, adds 405.
- Handlers are reused: 12 handlers make 76, 69 or 42 fetches each (loops over bytes), the rest once.
- The flattened dispatch: 3 reads of the state table `E+0x22a6800`, `E+0x22a6920`, `E+0x22a6928`
  (`ldr x17, [x16, #off]; add x16, x16, #off; br x17` after `adrp x16, 0x22a6000`) and 3 reads of the
  import table (`E+0x60381d8`, `E+0x60382f8` lock, `E+0x6038300` unlock). Most handler-to-handler
  transitions are direct branches inside the handlers (`b #0x28c3748`, `cbnz w28, #0x31369bc`), i.e. the
  "dispatch" is inlined as decision trees on decoded bits.
- Engine data read by the path, in order: the flag `E+0x243a2dc` (1), the seqlock `E+0x243f56c` (4 x),
  the 96-byte capability `E+0x243f6a0..0x243f6f0` (12 x 8 bytes, the copy under the mutex), the status
  byte `E+0x243f568` (1). Then the interpreter decides.

### 1b. Every instruction with its registers (`--regs`, `vmtrace.py lift`)

`emu/ctx.py --regs FILE` writes x0..x30 and sp as they are at every fetch; `vmtrace.py lift` joins that
with the access list. The files `base.lift.txt` (4819 lines), `auth.lift.txt` and `authproc.lift.txt`
(6228 lines each) are in the artifact and the release `kawaii-vm`. What they show on the first page:

```
step  handler       operand          size  value            pointer register(s)   registers changed since the previous fetch
    1  E+0x32922a4   E+0x30ec273   2     b965             x11                  (first)
    2  E+0x375ef78   E+0x30ec26f   4     8860e21c         x11                  x3 (+112365570) x5 (+112365570) x6 (-4294965474) x7 (...) ...
    3  E+0x32bc4ec   E+0x30ec26b   4     b7022f77         x11                  x0 (...) x1 (...) ...
    4  E+0x33248a4   E+0x30ec269   2     5b08             x11                  ... x11=774617826b (-10) * ...
```

- The machine has more than one stream: the main one is walked with `x11` here (`ldur w, [x11, #-N]`);
  other handlers read theirs through `x27` (`ldur w19, [x27, #-0xe]`) or index a table with `x30`
  (`ldr w26, [x30, x6]`). After fetch 2197 the lease path continues in a second stream at
  `E+0x3024805..0x3024816` whose pointer is `x30`.
- The pointer register is visible as the register whose value lies within a few bytes of the operand;
  when the handler is done the pointer has moved by the length of the instruction (`x11 (-10) *`).
- **Every handler changes 10 to 15 registers**, nearly all of it arithmetic that has nothing to do
  with the operand: adding and subtracting the same constants in several registers, negations,
  shifts by register values. That is deliberate noise around a small real effect. To lift an
  instruction one has to tell the real effect from the noise, which is a job for taint tracking or
  symbolic execution (the operand and the pointer register are the two tainted inputs of a handler);
  by hand it is hopeless for ~1500 handlers.

This is why a byte patch of the data does not change the decision: the decision is not a comparison of
one byte with a constant, it is the result of a few thousand decoded instructions.

## 2. What the capability does to the machine

`experiments.py` replays the same saved state 34 times with the capability changed (GitHub Actions, run of
Dec 9; the full table is in `results/2026-12-10-engine-emu/summary.md`). What differs between the runs is
HOW FAR the machine gets and WHERE it stops doing what the reference run does:

| change | fetches | the run is the `auth` run until fetch | conclusion |
|---|---|---|---|
| no capability (`base`) | 4819 | 2197 | - |
| the authorised 96 bytes (`auth`) | 6228 | - | +1409 instructions of verification |
| status byte `E+0x243f568` = 0 | 4594 | 1980 (already differs from `base` there) | the status byte decides BEFORE the capability is looked at |
| count `E+0x243f6b8` = 0 | 4819 | 2197 | exactly the run without a capability |
| count = 1 | 6228 | all | 1 and 2 are the same |
| qword 0 of the 96 bytes = 0 | 5458 | 2745 | qword 0 is used, later |
| qword 4 (first wrapped qword) = 0 | 5031 | 2413 | the wrapped data is used, from fetch 2413 |
| any other single qword = 0 | 6228 | all | not read for control flow in this path |
| one flipped bit (bit 0) in ANY of the 12 qwords | 6228 | all | **single bits never change one fetch** |
| server time = 0, flag `E+0x243d260` = 1, once-flag = 2 | 6228 | all | not read for control flow here |
| the 128-hex string gone, or its heap pages missing | 6228 | all | not read in this path |
| `E+0x243f560..0x243f5a0` = 0 (contains the status byte) | 4594 | 1980 | the same as status = 0 |

What follows from it:

1. **Fetch 1980, handler `E+0x2bf4af0`:** the status byte (`E+0x243f568`) selects the path. With 1 the
   machine goes on to the capability.
2. **Fetch 2197, handler `E+0x28ca784`** (`ldr w26, [x30, x6]`, a load from a table at `E+0x30248xx`
   indexed by `x6`): the index comes from the capability - with count 0 the operand is `E+0x30248dc`
   (the short run), with count >= 1 it is `E+0x3024805` (the long run). This is the "is there a lease at
   all" decision.
3. **Fetch 2413 and 2745:** the wrapped data is used from there (qword 4 at 2413, qword 0 at 2745), but
   always through whole qwords: zeroing changes the path, a single bit does not. So the verification
   is made constant-time on purpose (differences are accumulated, the verdict falls at the end), or the
   bits looked at are in the upper parts of those qwords. Either way: **there is no single byte whose
   change turns "required" into "authorised"** - the earlier sweeps that found none are explained.
4. The 128-hex string (sha256(accountId) + nonce), the server time and the two flags do not take part in
   the install path's decision. They belong to the authorisation path (`nativeAuthorize`), not here.
5. **The message "A current native authorization capability is required." is not the verdict.** The replay
   of the authorised process's OWN saved state (`cap-auth/lab-15328-1-install`: the registers at the flag
   read during `nativeInstall`, 3 seconds after its authorised image was saved) takes the long path too
   (6228 fetches) and arrives at the very same message. So the engine writes this line in an authorised
   session as well; what the vendor's app makes of it is decided after a call through a Roblox/Java object
   of the real process (`0xb40000792eb91e70`, read at `E+0x342bb04`), which the emulator does not have: with
   that memory zeroed the machine runs 2500 more blocks and stops on a null object. The outcome of the
   verification (the return value of `nativeInstall`) therefore lies behind memory that was not captured.
6. What the replays DO show is the difference between "no lease" and "lease": +1409 instructions between
   fetch 2198 and 6228, fed by qword 0 and the wrapped qwords of the capability, in a way that no single
   bit changes - the shape of a deliberate constant-time verification of wrapped data.

## 3. The authorised state of the engine's data (cap-auth/lab-15328-auth-mem.bin)

| address | content |
|---|---|
| `E+0x243a2dc` | 1 (the flag the install path reads first) |
| `E+0x243f568` | 1 (the status byte read after the copy) |
| `E+0x243f56c` | 4 (seqlock, even = free), `E+0x243f570` = 2 (lease counter) |
| `E+0x243f5a0` | three words: `0x91`, `0x80`, and a tagged pointer (`0xb400791eb96860`) to a heap buffer that holds 128 hex characters - sha256(accountId), then the device nonce - followed by other heap bytes |
| `E+0x243f6a0` | the 96-byte capability: `0x7e575795893f`, u32/u64 server time `0x6b18e501`, a 64-bit value `0x9269c15e13c4ce10`, the count 2, then 8 qwords (64 bytes) of wrapped data |
| `E+0x243f738` | 48 bytes of key-like material |
| `E+0x243d250` | 2 (execution counter), `E+0x243d260` = 0 |
| `E+0x243f578` | `ff ff ff ff ff ff ff ff` (the once-flag of the verification) |

## 4. The lease and the signature, as the server hands them out

Seven complete (lease, signature) pairs of Dec 8 are in `research/lease-*.txt`: the lease is 7 lines of
text (302 bytes): `KAWAII-AUTH-LEASE-V2`, sha256(accountId), the device nonce, serverTime,
leaseExpiresAt (+120 s), a 64-hex digest, sha256(session); the signature is 64 bytes. Nothing in the
engine's image names the algorithm (no Ed25519 constant 121665, no curve prime), which fits a VM that
decodes its constants at run time like everything else. SHA-256 tables are at `E+0x4d73e4` and
`E+0x4d8f3c`. Which function verifies what is open: `verify()` at `E+0x136128c` (plain C++, called from
the VM block `E+0x2d165ec`) calls the VM functions `E+0x1356f78(a, b, sig, out96, out16)` and
`E+0x13576a0(a, b, sig, out32)`; the 32-byte result is compared with the hex string at `E+0x243f5a0`.

## 5. Where this stands, and what would move it

Known now: the shape of the machine (backward pointer, operand widths, XOR rolling key, inlined
dispatch), the exact place where the capability changes what the machine does (fetch 2197,
handler `E+0x28ca784`), that the count field opens the verification and that the verification does not
branch on single bits, and that the capability is bound to state outside the 96 bytes.

Not known: the instruction set (what the ~1500 handlers compute), the encoding of an instruction
(opcode field, operand widths, how the rolling key is derived), what the 64 bytes of wrapped data are
bound to, and the result of the verification (it falls after a call into memory that was not captured).
Ways forward, in order of promise:

1. **Lifting by taint.** The interpreter has no secrets from an emulator. The raw material is there
   now: for every executed instruction the handler, the operand, the pointer register and all
   registers before and after (`*.lift.txt`). Each handler runs alone on controlled input (Unicorn, on
   GitHub Actions) with the operand and the pointer register marked as tainted; what survives of the
   two at the handler's output - the new pointer, a decoded opcode, a value pushed or popped - is the
   handler's semantics, and the remaining 10-15 register changes are noise to be discarded. With
   ~1500 handlers that is a mechanical job for a script; the result is an instruction set, and the
   4819 fetches of the no-lease path read as a program - among its instructions the table lookup at
   fetch 2197 and the consumers of the capability at 2413 and 2745. `emu/show.py OFF COUNT`
   disassembles a handler.
2. **The memory after the message.** To see the verdict, the emulator needs the pages around
   `0xb40000792eb91e70` (and the Roblox library) of an authorised process: a `memdump` in the next
   authorised session of a capture build (the gadget variant), plus `libroblox.so` mapped at its device
   address. Then the authorised replay runs to the return of `nativeInstall`, and the diff against a
   run with one wrapped qword zeroed shows the instruction that decides.
3. **A real lease with a known device id inside the emulator.** `emu/emu.py` can in principle run the
   natives from a cold start (`bootstrap`, `install`, `beginauthorization`, `authorize LEASE SIG`), which
   would allow the verification of a real signature to be traced. Today its `bootstrap` stops after a few
   blocks at a Java-heap pointer of the process the images came from (`0xb4000078434ecbc0`, read at
   `E+0x2facbf0`): that path has to be repaired first (the saved-state replays of `ctx.py` are not
   affected). The libraries it may need are in `kawaii-nokey/apk-libs/arm64-v8a` (`--libdir`).

What is meanwhile not needed for use: the signed-in build (see kawaii-nokey/README.md) obtains real
leases with the vendor's own flow; the machine is only in the way of an offline, server-less use.
