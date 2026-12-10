# The virtual machine of the Kawaii 1.9.1 engine - what the replays show

State of Dec 10, 2026 (work of one night, with the emulator on saved device states; see `experiments.py`).
All runs of section 2 are in `cloud-run-2026-12-10/`; the access lists are the artifact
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

### 1c. How a field is decoded, how the key runs, and how the machine jumps

The blocks of the first instructions in execution order (`emu/ctx.py --trace`, reduced to the instructions
that matter; everything not shown is arithmetic on registers that the instruction does not use):

```
E+0x329229c  ldurh w7, [x11, #-2]            field 1 (16 bits), decoded:
             eor w7, w7, w20  ;  bfi w7, w7, #0x10, #0x10  ;  ror w7, w7, #1
E+0x31c3f1c  sub w7, w29, w7 ; sub w7, w7, w15, uxtw
E+0x31c3f44  uxth w7, w7
E+0x31c3f7c  eor x20, x20, x7                 THE KEY: x20 = x20 XOR decoded(field)
             add x7, sp, x7                  the decoded field is an OFFSET IN THE STACK FRAME:
                                             x7 = sp + offset  (a virtual variable of the machine)
E+0x375ef78  ldur w6, [x11, #-6]            field 2 (32 bits)
E+0x30b3cf8  eor w6, w6, w20                 decoded with the key AS IT IS NOW
             ...  rev w6, w6 ; ror w6, w6, w21
E+0x320fc54  eor x20, x20, x0                 the key again
E+0x34cb790  str w0, [x25, x29] ; br x23     THE JUMP: the next handler's address is in x23
E+0x33248a4  ldurh w24, [x11, #-2]          the next handler: the next field
             eor w24, w24, w20 ; ...
E+0x33d3f00  eor x20, x20, x24
E+0x361b258  ldur x2, [x11, #-0x12]         field (64 bits)
             eor x2, x2, x20
```

So the machine is:

- **Memory-based.** Its variables are slots of the native stack frame; a decoded 16-bit field is the
  offset of a slot (`add x7, sp, x7`). 32-bit and 64-bit fields are immediates or further offsets.
- **Encrypted with one rolling key.** Every field is XORed with the key register (`x20` in these
  handlers), passes a bit permutation (`bfi` byte replication, `ror`, `rev`, `uxth`), and is then XORed
  into the key itself. The key of a field therefore depends on every field decoded before it - which is
  the measured fact that one changed byte breaks everything after it.
- **Jump-threaded.** The handler does not fall through to a fixed successor: it computes an address into a
  register (`x23` here, other handlers use x20, x3, x4, x6, x9, x12, x7) and jumps with `br`. The taint
  table shows that of the 1,583 indirect jumps of the no-lease run all but the 6 through the state table
  (`br x17`) are decided by fetched fields. There is no opcode table: the choice of the next handler is
  arithmetic on decoded fields, and every handler is unique code (1,526 in this one path).
- **Handlers are long.** Between two fetches the engine executes 24 to 493 instructions (median 67),
  344,790 in the whole no-lease path: scattered small blocks joined by junk `bl`s, most of it arithmetic
  on registers the field never touches.
- A fetched field decides a branch or an indirect jump before the next fetch in 3,232 of 4,818 cases,
  at 469 distinct decision points (most frequent: `E+0x2cbde94`, `E+0x33f0fc0`, `E+0x3568a30` - all
  `br` through a computed register).

### 1d. The decoded program: 87 % of all fields, and the instructions they form

The decode needs no guessing. A handler loads its field into a register and XORs it with the key
register (`eor w7, w7, w20`), then folds the result into the key (`eor x20, x20, x7`). Whatever bit
permutation lies in between, the folded value IS the decoded field - and it is the key register's value
right before the fold XOR right after it. `emu/ctx.py --keys FILE` follows that in the emulator (the
first read of the loaded register names the key, the first write of the key register after it is the
fold); `vmtrace.py keys` classifies the values, `vmtrace.py instr` groups them.

| | no lease (`base`) | lease (`auth` = `authproc`) |
|---|---|---|
| fetched fields | 4,819 | 6,228 |
| decoded | **4,216 (87.5 %)** | **5,530 (88.8 %)** |
| of 1 byte | 2,077 - 1,985 are a multiple of 8 below 0x2000: an offset in the frame (`sp+0x18`, `sp+0x68`, `sp+0xc8` ...) | 2,717 - 2,608 |
| of 2 bytes | 600 - 565 offsets (`sp+0x100` .. `sp+0x138`) | 768 - 711 |
| of 4 bytes | 1,429: 608 in 0x10000..0xfeffffff, 529 negative (sign-extended), 277 zero | 1,890: 819 / 728 / 323 |
| of 8 bytes | 110: 42 are pointers into the code image (the stream: `E+0x30ec102`), 63 small constants (`8`, `4`, `0x7fffffffffffffff`) | 155: 56 pointers, `0x8000000000000000` 18 x, `0x7fffffffffffffff` 13 x |
| key registers | x20 1,092, x8 1,008, x27 597, x14 444, x7 420, x19 335, x5 319 | x20 1,092, x8 1,006, x7 967, x5 653, x27 597, x14 444, x19 438, x21 332 |
| instructions (fields read through one pointer value) | **1,706** | **2,264** |
| fields per instruction | 1: 462, 2: 413, 3: 484, 4: 261, 5: 84, 6: 2 | 1: 642, 2: 519, 3: 671, 4: 325, 5: 105, 6: 2 |
| most frequent field patterns (widths in reading order) | 1 | 4+1 | 4 | 1+4 | 1+1+4 | 1+4+1 | 2+4+1 | 1+1+4+1 | 2+4 | 4+1+1 | 4+1+1+1 | 2 | the same, in the same order |
| instruction length (how far the pointer moves down) | 6 x247, 7 x226, 8 x118, 9, 5 x68, 4 x52, 10 ... | 6 x325, 7 x263, 8 x139, 9 x72, 10 x24, 12 x37, 13 x35 ... |
| jumps (the pointer moves up in the same register) | 127 | 221 |
| pointer registers | x11 342, x30 346, x20 339, x27 129, x0 106, x28 98 (+346 through registers the decoder does not read) | x11 342, x30 344, x20 339, x28 222, x9 175, x0 135, x27 129 (+457) |

Read in order, the no-lease path begins (`sp+0x..` = a frame offset, `E+..` = a pointer into the stream;
full listings `base.instructions.txt`, `auth.instructions.txt`):

```
x11 len 10   [2B sp+0x138]  [4B 0xbe33c]      [4B 0x0]
x11 len 22   [2B 0x13c]     [8B E+0x30ec102]  [8B E+0x30ec1cb]  [4B -1863324]
x11 len 12   [2B 0x3]       [4B 0x0]          [2B sp+0x138]     [4B 0x380900]
x11 len 6    [4B 0xa0d74]   [2B sp+0x138]
x11 len 8    [4B 0x1]       [4B 0x3e030]
x11 len 7    [2B sp+0x128]  [4B 0x23ff58]     [1B sp+0xe8]
x11 len 8    [1B sp+0x30]   [4B 0xcb404]      [2B sp+0x128]     [1B sp+0xc0]
x11 len 7    [1B sp+0x78]   [2B sp+0x108]     [4B 0xb2dcf0]
x11 len 9    [1B sp+0x80]   [2B sp+0x138]     [4B -4829492]     [1B sp+0x48]  [1B sp+0xd8]
x11 len 13   [1B sp+0x98]   [4B -966328]      [8B E+0x2863d84]
```

So an instruction of the machine is: the offsets of its operands in the frame (1 or 2 bytes each),
usually one 32-bit value - a displacement to the next piece of code (negative or positive; 0 in 277
cases) - and at jumps an 8-byte pointer to the next piece of the stream. What each instruction does with
its operands is the one thing the stream does not say: that is in the code of its handler.

The lease path has the same grammar and 558 more instructions; among its new values `0x8000000000000000`
(18 x) and `0x7fffffffffffffff` (13 x) stand out - a sign mask and an "infinite" bound, in a
verification that compares without branching (section 2).

This is why a byte patch of the data does not change the decision: the decision is not a comparison of
one byte with a constant, it is the result of a few thousand decoded instructions.

### 1e. What each field is for (`--slice`, `fieldroles.py`)

Between two fetches the engine runs 24 to 493 instructions, and most of them do nothing. `emu/ctx.py
--slice FILE` keeps, for every fetched field, only the instructions that ran until the next fetch and
touch field-derived data or decide control flow: the decode, the fold into the key, whatever the decoded
value is used for - and, with `--addr-taint`, whatever is done with a value loaded through such an
address. That is 7 to 118 instructions per field (mostly 10 to 18). Files: `base.slice` (103,689
lines), `auth.slice` (136,050 lines; `authproc` gives the same file).

The beginning of the no-lease path, its first six fields with what their slices keep (decode and junk
branches left out):

```
 1 [2B] ... | eor x20,x20,w7  | add x7,sp,x7  | str w2,[x7,x29]
       the decoded value is an offset in the frame (sp+0x138): w2 is stored at sp+0x138 + x29
 2 [4B] ... | eor x20,x20,w6  | add x23,x23,w6,sxtw
       the decoded value is added to the jump register: the next piece lies at this distance
 3 [4B] ... | rev w0,w0 | eor x20,x20,x0 | str w0,[x25,x29] | br x23
       the decoded value (0) is stored as a 32-bit word, then the jump
 4 [2B] ... | eor x20,x20,w24 | add x24,sp,x24 | str w7,[x24,w2,uxtw]
       an offset again (sp+0x13c): w7 is stored at sp+0x13c + w2
 5 [8B] ... | ror x12,x12,#7 ... | eor x20,x20,x12 | stur x12,[x25,#-4]
       the decoded value (a pointer into the stream) is stored as a 64-bit word
 6 [8B] ... | ror x2,x2,#5 ... | eor x20,x20,x2 | stur x2,[x25,#-0xc]
       the same, the second stream pointer of this instruction
```

`fieldroles.py` classifies every field by the first use of its decoded register (the slice up to the
first computed jump). No-lease and lease path together, 11,047 fields:

| size | fields | offset of a slot, loaded through | offset of a slot, stored through | distance to the next piece | immediate | other |
|---|---|---|---|---|---|---|
| 1 byte | 5,423 | 2,742 (50.6 %) | 2,451 (45.2 %) | - | 2 | 228 (4.2 %) |
| 2 bytes | 1,549 | 703 (45.4 %) | 615 (39.7 %) | - | 125 (8.1 %) | 106 (6.8 %) |
| 4 bytes | 3,762 | - | - | **3,637 (96.7 %)** | 83 (2.2 %) | 42 (1.1 %) |
| 8 bytes | 313 | - | - | - | **257 (82.1 %)** | 56 (17.9 %) |

The accesses made through the slot addresses: `ldr` 64-bit 3,237 and `str` 64-bit 2,914 (95 %),
32-bit 152 and 136, halfwords 52 and 16, bytes 4 - the machine moves 64-bit words between the slots of
its frame.

So an operand is addressed as `sp + offset` (sometimes plus a second register), a 4-byte field is the
signed distance from one piece of code to the next (`next = piece + value`), and the rare 8-byte fields
are 64-bit constants or, at jumps, the pointer of the next piece of the stream.

What happens to a slot's content: 3,045 of the 3,445 slot loads (88 %) are followed in the same piece
by a store of the loaded word into the machine's working storage above the variables (section 1f says
what that storage is: eight registers at `sp+0x2c0` .. `sp+0x2f8`). The slices stop here: a piece that
fetches no field and touches no slot has no slice.

### 1f. The path without its noise (`--live`, `lively.py`)

`emu/ctx.py --live FILE` records every instruction the engine executes with the values of the registers
it reads and writes and every memory access. `engine-analysis/lively.py` reduces that to what carries
data. The rule that does most of the work is dependence, not constness: on one trace every register
holds one value between two writes, so "constant" says nothing - the question is whether a value
descends from anything that was loaded from memory. An instruction whose result does not is dropped,
and its concrete value is printed where it is used. Then liveness over the trace removes what nothing
reads, and instructions that leave their one data operand unchanged (`x - 0`, `x | 0`, `x ^ ~0`) go too.

| | no lease (`base`) | lease (`auth` = `authproc`) |
|---|---|---|
| instructions executed | 357,458 | 466,962 |
| dropped: not derived from anything loaded | 257,534 | 334,534 |
| dropped: result never read | 6,798 | 10,087 |
| dropped: conditional branch | 23,059 | 29,942 |
| dropped: leaves its data operand unchanged | 918 | 1,230 |
| kept: loads / stores / register operations / computed jumps | 3,967 / 3,792 / 54,972 / 1,593 | 5,261 / 4,931 / 72,668 / 2,075 |
| of the kept register operations: the decode of the fields and the fold into the key | about 44,000 | about 58,000 |
| what is left per field, after its decode | **18,577 lines**: 3,966 loads, 3,791 stores, 10,805 operations, 1,592 jumps | **25,171 lines** |
| fields with a decode formula / with a fold into the key | 4,818 / 4,792 | 6,227 / 6,196 |
| fetch handlers, each with one decode formula | 1,268 | 1,664 |

No conditional branch steers: 1,436 of them read something loaded (the comparisons the machine makes),
but every experiment of section 2 fetches the same fields up to number 2,197 whatever is changed, and
after that the path is chosen another way (below). The program views are `base.program.txt` (35,654
lines) and `auth.program.txt` (47,342) in the results directory and on the release `kawaii-vm`.

What the machine is, read from the program view:

**Storage.** One frame. 88 variables of 8 bytes at `sp+0x000` .. `sp+0x2b8` (108 distinct offsets below
`sp+0x2c0` are used in the no-lease path), then eight working registers of 8 bytes at `sp+0x2c0`, `0x2c8`, ... `0x2f8`, whose
halves are also addressed as 16- and 32-bit cells (`+2`, `+4`, `+6`), then more temporaries from
`sp+0x300`. Memory traffic is 64-bit: 3,579 loads and 3,429 stores of 8 bytes against 386 and 362 of 4.

**Operations.** A field's piece is one of:

```
r    = [sp+off]            a variable into a working register
[sp+off] = r               a working register into a variable
r    = r OP r              with OP among & | ^ + +carry - << >> and their negations (~a & b, ~a | b, a & ~b ...)
[sp+a] = [sp+b]            a variable into another variable (two fields)
key ^= value               every field is folded into the key
goto                       the next piece (the 4-byte fields carry the distance)
```

The first operations of the path, as `lively.py` prints them (field 13 of 4,819):

```
# field 13: 2 byte(s) at E+0x30ec243  = 0x138  (fetched by E+0x34e2a64)
   value = field, then ^ key, - 0xa207, 0 - w1, rol16(1), 0 - w1, & 0xffff
   key ^= 0x138
   w0  = [sp+0x138]      = 0x1
   w27 = [sp+0x2ce]      = 0x1
   w10 = w10 & w27
   w10 = ~w10
   [sp+0x2ce] = w10      (0xfffffffe)
   goto E+0x35836fc
```

**The decode of a field** is a chain of xor, rotate, add, negate, not and byte-swap with constants that
are fixed per fetch handler (1,268 handlers in the no-lease path, one formula each - 59 of them print
in two or three ways only because a select names another scratch register), applied to
`field ^ key` in the width of the field, and it ends in the fold `key ^= value`. A handler computes its
constants in a roundabout way (moves, comparisons, selects on scratch registers), which is why a
quarter of a piece is arithmetic that leads nowhere.

**Control flow.** There is none to speak of. In both paths every field lies at its own address in the
stream (4,819 and 6,228 distinct addresses scattered over 12 and 17 MB): no field is ever fetched twice,
so there is no loop; and there is one conditional jump. The two paths are identical for 2,197 fields;
then field 2197 loads a word from the variable `sp+0x98` - and that word is the stream address of the
next field to fetch (`E+0x30248dc` without a lease, `E+0x3024805` with one). The machine jumps by
loading an address out of a variable, and which of two addresses that variable holds was decided
earlier, without a branch, from the count field of section 2 (the machine compares without branching
and selects the address).

**The lifted program.** `lively.py --lift FILE` goes one step further: the path as assignments between
the cells of the frame, with the field's value in place of its decode and a register that is written
once and read once substituted. Every instruction of it is computed again from the values the trace
recorded and compared with the recorded result: 54,771 instructions in the no-lease path and 72,360 in
the lease path, no difference. The result is `base.lift.txt` (12,483 lines: 3,852 stores, 3,969 loads,
10,276 operations, 175 comparisons, 336 selects) and `auth.lift.txt` (16,566 lines). The beginning, as
it stands there:

```
M16[sp+0x2ec] = M8[E+0x243a2dc]      // = 0x1      the flag byte of section 3
M32[sp+0x138] = M32[sp+0x2ec]        // = 0x1
...
M32[sp+0x2ce] = ~(#0x1 & M32[sp+0x2ce])           // = 0xfffffffe
```

What the no-lease path does with the engine's data, in order: it reads the flag byte `E+0x243a2dc`
before the first field and the status byte `E+0x243f568` at field 1907; at field 1861 it copies the
whole capability, `E+0x243f6a0` .. `E+0x243f6f0` (12 words, all zero without a lease), into the
variables `sp+0x30` .. `sp+0x80`; it reads two words of the engine's data at `E+0x6038300` and
`E+0x60381d8`; and it stops on a pointer it finds in the variable `sp+0x18` (the access into memory
that was not captured). It writes nothing outside its own frame before that point.

**Calls.** The machine's program counter is the variable `sp+0x98`: an unconditional jump is
`sp+0x98 = address; goto [sp+0x98]`, the one conditional jump selects between two addresses, and a
call saves the working registers and `sp+0x98` into a fresh area of the frame (`sp+0x210` ..), then
loads its arguments - which is what both paths do right after their jump.

## 2. What the capability does to the machine

`experiments.py` replays the same saved state 34 times with the capability changed (GitHub Actions, run of
Dec 9; the full table is in `cloud-run-2026-12-10/summary.md`). What differs between the runs is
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

Known now:

- The shape of the machine: a memory-based interpreter whose variables are slots of the native stack
  frame; its program is a stream of fields read backwards (1, 2, 4, 8 bytes), each decoded by XOR with one
  rolling key that every decoded field changes, and then used as a slot offset, an immediate, or part of
  the address of the next handler; the handlers are unique, scattered, jump-threaded code (`br` through a
  computed register), and between two fetches the engine runs 24 to 493 instructions (section 1).
- Where the capability changes what the machine does: fetch 1980 (the status byte), fetch 2197 (the
  count field: with 0 the machine never looks at the lease, with 1 or more it runs 1,409 more
  instructions), fetch 2413 and 2745 (the wrapped qwords are used there).
- That single bits of the capability never change one fetch: the verification does not branch on data.
- That "A current native authorization capability is required." is written in authorised sessions too and
  is not the verdict.
- What every field is for (section 1e): a 1- or 2-byte field is the offset of a slot of the frame, read
  or written with a plain `ldr`/`str`; a 4-byte field is the distance to the next piece of code; the
  8-byte fields are constants and stream pointers.
- The whole no-lease path as a straight-line program without its noise (section 1f): 4,819 fields,
  1,706 instructions, 18,577 loads, stores, operations and jumps; no loop, one conditional jump; eight
  working registers and 88 variables; one decode formula per fetch handler.

Not known: what the program computes (the 18,577 lines of the no-lease path and the 25,171 of the
lease path have not been read yet, and neither has the code that follows the one conditional jump),
what the 64 bytes of wrapped data of the capability are bound to, and the result of the verification
(it falls after a call into memory that was not captured).
Ways forward, in order of promise:

1. **Reading the program.** The path is lifted and checked (`base.lift.txt`, `auth.lift.txt`, section
   1f): 12,483 and 16,566 assignments between named cells of the frame, straight-line, no loop, one
   jump. What is left is to read them - by hand and by model, function by function: what the first
   1,860 fields compute from the flag byte and whatever else they read, what the callee does with the
   capability it is handed, and where the result goes that decides. The reading can be checked against
   the emulator on the saved states and on perturbed ones. With the decode formula of every handler it
   is also
   possible, in principle, to write fields back into the stream (each formula is a chain of
   invertible operations in the width of its field, and the key is the running XOR of the values) -
   that is the road to changing the program instead of understanding the server's signature.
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
