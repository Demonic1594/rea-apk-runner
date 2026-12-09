# The virtual machine of the Kawaii 1.9.1 engine - what the replays show

State of Dec 10, 2026 (work of one night, with the emulator on saved device states; see `experiments.py`).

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

This is why a byte patch of the data does not change the decision: the decision is not a comparison of
one byte with a constant, it is the result of a few thousand decoded instructions.

## 2. What the capability does to the machine

`experiments.py` replays the same saved state with the capability changed:

| run | blocks | fetches | ended by | message | same as `base` for | same as `auth` for | first difference vs `auth` |
|---|---|---|---|---|---|---|---|
| `base` | 40799 | 4819 | unmapped access at `0xb40000792ec3f150` from `E+0x342bb04` | "capability is required" | itself | 2197 of 6228 | fetch 2197: `E+0x28ca784`, `E+0x3024805` |
| `auth` | 53468 | 6228 | the same access | "capability is required" | 2197 of 4819 | - | - |
| `auth_count1` | 53468 | 6228 | the same access | "capability is required" | 2197 of 4819 | 6228 of 6228 | none |
| `auth_zq03` (count = 0) | 40781 | 4819 | the same access | "capability is required" | 4819 of 4819 | 2197 of 6228 | fetch 2197 |
| `auth_bit0` (one bit flipped in the first wrapped qword) | 53468 | 6228 | the same access | "capability is required" | 2197 of 4819 | 6228 of 6228 | none |

- The runs are identical until fetch 2197. There the handler at `E+0x28ca784` (`ldr w26, [x30, x6]` - a
  load from a table indexed by `x6`) reads `E+0x30248dc` without a capability and `E+0x3024805` with one:
  **the index comes from the capability**, so far only its count field (`E+0x243f6b8`, 2 in the authorised
  image) is known to matter: with count = 0 the run is the `base` run, with count = 1 or 2 it is the
  `auth` run.
- With a capability the machine executes 1409 more instructions (fetches 2198..6228): the verification
  of the 96 bytes. One flipped bit in a wrapped qword does not change one fetch of that verification:
  the comparison does not branch on the data (constant time, or the difference is accumulated).
- The authorised image comes from another process than the saved state (pid 15328 against 24492). The
  verification fails in the replay and the run ends in the same "capability is required" as without any
  capability. So the 96 bytes are bound to something that is not in the 96 bytes: a key that the engine
  keeps elsewhere (its data image, its stack, or derived per process).
- The replay cannot go past `E+0x342bb04`: the engine then reads a Java object of the real process
  (`0xb40000792ec3f150`, Scudo-tagged) to hand it the message; that part is Java, not the machine.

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
(opcode field, operand widths, how the rolling key is derived), and what the 64 bytes of wrapped data
are bound to. Three ways forward, in order of promise:

1. **A state captured in the same process as the authorised image.** `cap-auth/` has the authorised data
   of pid 15328 and pieces of its install (`lab-15328-1-install-*`) but not a register state for the
   install path. One more capture (the flag read during `nativeInstall` in an authorised session, plus
   `memdump` of the engine's data) would make the replay a true one: the verification would succeed,
   and the diff of a good against a bad signature would show where the 64 bytes are decided.
2. **Lifting by emulation.** The interpreter has no secrets from an emulator: every handler can be run
   alone on symbolic input to get its semantics (register in, register out), the rolling key can be
   followed, and the 4819 fetches of the install path can be turned into a listing of a few hundred
   instructions. `emu/show.py OFF COUNT` disassembles a handler; the fetch list of `vmtrace.py` is
   the order to work in.
3. **A real lease with a known device id inside the emulator.** `emu/emu.py` can in principle run the
   natives from a cold start (`bootstrap`, `install`, `beginauthorization`, `authorize LEASE SIG`), which
   would allow the verification of a real signature to be traced. Today its `bootstrap` stops after a few
   blocks at a Java-heap pointer of the process the images came from (`0xb4000078434ecbc0`, read at
   `E+0x2facbf0`), with or without the app's native libraries present: that path has to be repaired first
   (the saved-state replays of `ctx.py` are not affected). The libraries it may need are back in
   `kawaii-nokey/apk-libs/arm64-v8a` (`--libdir`).

What is meanwhile not needed for use: the signed-in build (see kawaii-nokey/README.md) obtains real
leases with the vendor's own flow; the machine is only in the way of an offline, server-less use.
