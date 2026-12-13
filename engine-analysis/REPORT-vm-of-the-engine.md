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

## 5. The licence logic around the machine (the natives, the decision, the verifier)

### 5a. The natives of the vendor are virtualised too

`jnisym.py` lists the 30 JNI natives of the vendor from the runtime image (the ELF header is
scrambled in memory and the library is packed on disk, but the dynamic section at `E+0x6263fc8` is
intact): `cloud-run-2026-12-10/jni-natives.txt`. The ones that matter for the licence are stubs of four
instructions: push a 32-bit tag, jump to a piece of the machine. Six programs of the machine hold them:

| native | address | tag | the program of the machine (entry piece) |
|---|---|---|---|
| `nativeBootstrap` | `E+0x12332fc` | `0x5c3b1dea` | `E+0x27ecfd4` |
| `nativeInstall` | `E+0x122e86c` | `0x2cb43c41` | `E+0x292651c` |
| `nativeBeginAuthorization` | `E+0x12309b4` | `0x4428643d` | `E+0x29b401c` |
| `nativeAuthorize` | `E+0x1231a58` | `0xd1d7b1d4` | `E+0x28ec034` |
| `nativeUnload` | `E+0x1233098` | `0xd1bd9cd5` | `E+0x28ec034` |
| `nativeAuthorizationValid` | `E+0x1232b8c` | `0xf9bc10c3` | `E+0x2b1d6e0` |
| `nativeSuspendExpiredAuthorization` | `E+0x1232ba4` | `0x709bc00d` | `E+0x2e0396c` |
| `nativeRevokeAuthorization` | `E+0x1232c3c` | `0x514e3f6a` | `E+0x27ecfd4` |

The capture the whole of sections 1 and 1b-1f are built on (`ctx-E/lab-24492-2-install`) was taken
inside the program of `nativeInstall`, at the read of the flag byte (`E+0x257a6ec`). The pieces of the
machine lie from `E+0x2451000` to `E+0x3820000`. Four of the stubs begin with a branch to a trampoline
in `.bss` (`E+0x6265100`, `E+0x6265200`, `E+0x6265500`, `E+0x6265600`) that was not captured.

### 5b. What the program of `nativeInstall` decides on

The no-lease path and the lease path (section 1f) were compared instruction by instruction. They run
the **same 135,846 instructions** (fields 1 to 1861), and in all that time exactly two instructions
carry different register values:

```
E+0x293e214   ldar w22, [x21]        x21 = E+0x243f56c        1 without a lease, 4 with one
E+0x293e23c   tbnz w22, #0, E+0x293e334                        bit 0 set -> the no-lease route
```

And in those 135,846 instructions the program reads exactly two words of the engine's state: the flag
byte `E+0x243a2dc` at its start (`ldarb w6, [x2]`, 1 in both) and that one 32-bit word. Everything
else in the first 1,861 fields is bookkeeping: moves between the cells of the frame that are all
overwritten before anything that lasts reads them.

So the licence decision of this program is: **bit 0 of the word at `E+0x243f56c`** - 1 (odd) means not
authorised, 4 (even) means authorised. The rolling key differs after the two routes, which is why the
same stream bytes decode to different distances at field 2198 (section 1f): the machine hides its one
conditional jump in the key.

### 5c. The program's whole interface with the engine's state

Every access of either path to memory outside its own frame (all of them are reads; the program writes
nothing outside its frame):

| when | address | no lease | lease |
|---|---|---|---|
| start | byte `E+0x243a2dc` | 1 | 1 |
| field 1861 | word `E+0x243f56c` (read 4 times) | 1 | 4 |
| field 1861, after the jump | 96 bytes `E+0x243f6a0` .. `E+0x243f6f0`, copied into the frame | all zero | `0x7e575795893f`, `0x6b18e501`, `0x9269c15e13c4ce10`, 2, then 8 words of wrapped data |
| field 1907 | byte `E+0x243f568` | 1 | 1 |
| field 3292 (no lease only) | `E+0x22a6920`, `E+0x22a6928` | pointers `0x77468b0950`, `0x77468b0960` | - |
| | `E+0x60382f8`, `E+0x6038300` | `0x30000002e0`, `0x30000002e8` | - |
| field 3292 / 4701 | `E+0x22a6800`, `E+0x60381d8` | pointer `0x77468b0710`, `0x30000001c0` | the same |
| field 3731 / 5140 | 56 bytes at `E+0x2870a3` | the text `A current native authorization capability is required.` | the same |
| end | through a Java object `0xb40000792ec3f150` (`ldr x29, [x1, w4, uxtw]` at `E+0x342bb04`) | not captured | not captured |

The machine makes no calls at all in this program (the `bl` instructions it executes are the `bl .+4`
stubs of section 1c). With the missing memory mapped as zeros it runs 267 more fields and dies on a
null class pointer (`E+0x31f8778`, address `0x538`): it is about to call a method of that Java object
through its class, without `JNIEnv`.

### 5d. What is left of the program once it is decompiled

`decomp.py` (with `lively.py --decomp`) gives every definition its own name, replaces a load by the
value stored there (byte for byte, through copies), removes what nothing live reads, and re-evaluates
every statement that is left from the values the trace recorded:

| | no lease | lease | no lease, missing memory zeroed |
|---|---|---|---|
| statements before / left | 12,037 / **809** | 16,048 / **809** | / 344 |
| stores left / cells written | 382 / 93 | 382 / 93 | 161 |
| statements re-evaluated, all like the trace | 807 | 807 | |
| first field with a statement that lasts | 4188 | 5597 | |

Of the 809, 19 compute anything (constants `0`, `-1`, `0xffffffff`, `'.'` 0x2e, and a VM address
`E+0x281881b`); the other 790 are moves of a value from one cell to another: the program saves its
registers into the area `sp+0x200` .. `sp+0x2f0` (a call), reloads its arguments, and ends with
`M64[sp+0x2f8] = M64[sp+0x80]` (the Java object) just before the access that is not captured.

The file is `cloud-run-2026-12-10/base.decomp.txt` (708 lines; `auth.decomp.txt` and `basefake.decomp.txt`
for the other two).

### 5e. The block of authorisation state

`E+0x243f560` .. `E+0x243f768`, as the authorised capture has it (`cap-auth/lab-15328-auth-mem.bin`):

| address | content | with a lease |
|---|---|---|
| `E+0x243f568` | byte: the one-time initialisation succeeded (`0x136c080`: `stlrb w8` of `init() & 1`) | 1 |
| `E+0x243f56c` | the state word the install program branches on | 4 |
| `E+0x243f570` | a counter | 2 |
| `E+0x243f578` | the `once` flag of the verifier (`-1` = done) | -1 |
| `E+0x243f588` | a global string of 64 hex characters | - |
| `E+0x243f5a0` | a global string of 128 hex characters (two 32-byte values); a 13-digit millisecond time follows it in memory | - |
| `E+0x243f5b8`, `E+0x243f5e0` | two empty global strings | |
| `E+0x243f6a0` .. `E+0x243f738` | the 96 bytes of section 3 | |
| `E+0x243f738` | 48 bytes of data | |

### 5f. The native verifier, `E+0x136128c`

Plain C++, unobfuscated. Nothing in the ordinary native code calls it or forms its address, so it is
reached from the machine or through a pointer built another way; and three of its parts are stubs into
the machine:

```
bool differs(a0, a1, signature, length)          // true when the recomputed string is not the stored one
    if (signature == 0 || length != 0x40) return false;          // the signature is exactly 64 bytes
    if (!hash_vm(a0, a1, &value32, &string)) return false;       // E+0x1356f78: tag 0x2e8fef11 -> the program of nativeInstall
    once { status = init_vm() & 1; }                             // E+0x1356430: tag 0x52b2c5bf; status = E+0x243f568
    if ((status & 1) == 0) return false;
    ok = sigop_vm(a0, a1, signature, 0x40, &secret32);           // E+0x13576a0: tag 0xd2ab266a -> the program of nativeBootstrap
    wipe(secret32);                                              // memset, 32 bytes: the result is a secret
    if (!ok) return false;
    if (stored.size() == 0) return false;                        // stored = the string at E+0x243f5a0
    if (stored.size() != computed.size()) return true;
    return constant_time_compare(stored, computed) != 0;
```

The 64-byte signature is checked inside the program of `nativeBootstrap` (`sigop`), and from it comes a
32-byte value that is wiped right after the check. The signature's algorithm is not named anywhere in
the engine (no string, no table of known constants: the constants are built instruction by instruction)
and can only be read out of that program.

### 5g. `nativeAuthorizationValid` and `nativeAuthorize` need the Java Context

Both were called from the saved state with the emulator's new `--call` option (`nativeAuthorize` with
a real lease and signature of account 1, the clock set inside the lease's validity, the lease and the
signature as Java byte arrays of the emulator):

| native | fields run before it stops | stops on |
|---|---|---|
| `nativeAuthorizationValid` | 76 (5,477 instructions) | a Java object at `0xb4000078434ecb90` kept in the machine's data at `E+0x33a4048` |
| `nativeAuthorize` | 240 (17,467 instructions), no engine state touched yet | the same object, at offset `0x30` |

The object is the Android **Context**: `nativeBootstrap(Context)` is what the Java side calls right
after loading the library, and it keeps the reference for the authorisation natives. They read through
it directly - object fields, class pointers - instead of calling `JNIEnv`, so that a hook on the JNI
table sees nothing. With zeros in place of the object each program runs about another hundred fields
and then jumps outside the engine: what it reads there takes part in decoding what follows. So the
programs that hold the licence check can be read only with the Java memory of a real device.

## 6. Where this stands, and what would move it

Known now:

- The machine completely (sections 1, 1b-1f): fields, decode, handlers, storage, the one jump, and the
  whole path decompiled and verified against the trace.
- What the program of `nativeInstall` does (section 5): it verifies nothing; it reads one word of state
  and branches on its bit 0, copies the 96 bytes of the capability into its frame, reads the status
  byte, and ends in a call through a Java object. Its whole interface with the engine's state is the
  handful of reads in the table of section 5c.
- Where the licence really lives: in the programs of `nativeBeginAuthorization` and `nativeAuthorize`
  (the server's reply is checked there), in the three machine functions of the native verifier
  (`E+0x136128c`: init, hash, signature operation - the signature is 64 bytes), in the program of
  `nativeAuthorizationValid`, and in what sets the state word `E+0x243f56c` from 1 to 4.
- That the machine does not write the engine's state in any traced path: the state is written by code
  that has not been traced.

- That the authorisation natives read the Java Context directly (section 5g), so no replay of them
  goes far without the Java heap.

Not known: the signature algorithm and what the 32-byte secret derived from the signature is; what the
word at `E+0x243f56c` counts (1 -> 4) and which native changes it; what the wrapped 64 bytes of the
capability are bound to (in the traced part they are only copied); what the install program does after
the Java object is dereferenced.

Ways forward, in order of promise:

1. **A capture during a sign-in, with the Java memory.** The emulator can replay any native from a
   saved state (`ctx.py --call ADDRESS`, and `--java REG=bytes:FILE` hands it a byte array), as it
   replays the install program. What is missing is a state saved while `nativeBeginAuthorization` and
   `nativeAuthorize` run: that needs the capture build (the gadget variant) and one sign-in with an
   account (which uses that account's window of the day). The capture must also take the Java heap the
   natives walk from the Context (`0x7843ecb90` and what it points to: section 5g), or the replay
   ends after 240 fields as it did here. With both, the same pipeline (trace, reduce, decompile,
   verify) applies to the programs that hold the signature check, and the writer of the state word
   becomes visible.
3. **Writing into the machine.** With the decode formula of every handler (section 1f) the stream can
   be re-encoded; that would allow changing a program of the machine instead of understanding it - for
   instance the branch on the state word. It is only worth trying once it is known what the authorised
   route needs from the capability: the 64 wrapped bytes come from the server, and a path that merely
   takes the authorised branch with zeros in their place may not run.

What is meanwhile not needed for use: the signed-in build (see kawaii-nokey/README.md) obtains real
leases with the vendor's own flow; and the vendor has announced a global free trial, during which the
account's time limit is not applied.

## 7. The 1.9.2 engine: the state of the licence natives, captured on the phone and replayed

The vendor's 1.9.2 (Roblox 2.749.1427) has a rebuilt engine: every offset of sections 1 to 5 is stale
for it. Its natives, from the dynamic section of its library (which is intact on disk while the header
in memory is scrambled): `nativeInstall` `E+0x122f7dc`, `nativeBeginExecution` `E+0x1230398`,
`nativeBeginAuthorization` `E+0x1231924`, `nativeAuthorize` `E+0x12329dc`,
`nativeAuthorizationValid` `E+0x1233a90` (24 bytes), `nativeSuspendExpiredAuthorization`
`E+0x1233aa8`, `nativeRevokeAuthorization` `E+0x1233b44`, `nativeUnload` `E+0x1233fa8`,
`nativeBootstrap` `E+0x123420c`. Six of them begin with `str xN, [sp, #-0x10]!` (the register
that receives the token: x11, x4, x15, x26, x2, x29), `nativeAuthorizationValid` with a branch
(`E+0x2ad696c`).

**The capture** (`capture/`: `minihook.c`, `capture.c`). The capture build, while the file
`KawaiiDebug/capture` exists, replaces the first instruction of each licence native with a branch to
a record next to the engine; a stub saves every register and the state is written for the emulator:
the registers, the thread's whole stack, the engine's writable data, and - at the first sign-in, the
first authorize, the first check - the rest of the process's readable memory (the Java memory, both
native heaps, the data of the libraries, the thread stacks), only pages that are in memory, with the
list of the mappings looked at (a page of them that was not written was not in memory, which is
zero). The engine's whole memory is written once as the code image. Its code is compiled and tested
on the runner (`capture-test.yml`: the parsers against the phone's maps, the hooks placed on x86-64,
and on aarch64 under qemu a hooked native really called through the stub); the first two builds
failed on two errors that only a phone could have shown before: the stub called itself, and the maps
parser lost every name.

**The capture of the 10th of December** (work directory `cap192/2778`, 3.1 GB, process 2778, a
sign-in under the vendor's global trial): the image (11 mappings, to `E+0x61bd000`) and 21 states.

**The replays** (`emu/`, workflow `authz-192.yml` on the runner - the replays of the long paths are
too heavy for the phone):

| native | blocks | returned | on the phone |
|---|---|---|---|
| `nativeAuthorize` (the first call, real lease and signature) | 48,456,193 | `true` | `true` |
| `nativeAuthorizationValid` (the first call) | 69,007 | `true` | `true` |
| `nativeBeginAuthorization` (the first call) | runs to its end | `null` so far | two strings |

What the replays needed, each found by the replay stopping: the *running* image of the engine
(its file is mapped twice in a process: the image that runs is the one whose symbol table is where
the file's dynamic section says); the native heap (the natives walk the runtime's own structures:
`JavaVMExt`, `Thread`, in `[anon:scudo:primary]`), hence the full snapshot; the real JNIEnv and the
thread's registers (the stack guard and x18 live in the saved stack); the imports' slots put back
over the captured data (the engine reads its GOT itself); real objects of the saved memory for the
Java calls (`GetArrayLength`, `GetByteArrayRegion`: a `jobject` is the address of the slot that
holds the object's 32-bit reference; an array has its length at +8 and its elements at +12; a String
its length doubled at +8 and its characters at +16); and **a fault of the emulator that had been
there since the 1.9.1 work**: when `svc` raises its interrupt the program counter is already past
the `svc`, and the handler moved it on once more, so the instruction after *every* system call was
skipped. The engine reads the time with a raw `clock_gettime(CLOCK_BOOTTIME)` (syscall 113, clock 7;
a wrapper at `E+0x1357550`), and the skipped instruction there turned the result into the error
value: with the fault, `nativeAuthorize` failed after 2,339 blocks ("Authorization lease does not
match the pending request") and the validity check after 31,286; without it both answer as on the
phone. The boot-time clock is computed from the capture's time and the phone's boot time.

**The lease protocol, as the sign-in shows it.** `nativeBeginAuthorization(Context, account)`
returns two strings: the device nonce and a per-request challenge digest. The server answers seven
lines - `KAWAII-AUTH-LEASE-V2`, sha256(account), the nonce, the server time, the expiry (+120 s),
the challenge digest, a session hash - and a 64-byte signature. `nativeAuthorize(lease, signature)`
locks `E+0x2442068`, reads the state (`E+0x2444afc`, the 88-byte capability at `E+0x2444c30`, the
byte `E+0x2444af8`), checks that a request is pending (`E+0x24427f0`), copies the lease into a
malloc'd buffer and parses its seven line ends with `memchr`, and then verifies. What the sign-in
leaves in the engine's data between its entry and the entry of authorize is exactly the pending
request, at `E+0x2442718`: three 64-character strings (sha256(account), the nonce, the digest) and
two flags at `E+0x24427e0` and `E+0x24427f0` flipped to 1.

**What the sign-in asks Java** (through JNI): that its Context is an `android.app.Application`;
`getPackageName()`, `getPackageManager()`, `Build.VERSION.SDK_INT`, `getPackageInfo(name, flags)`,
`applicationInfo.uid` (compared with libc's `getuid()`, and `dladdr` on the libc function),
`signingInfo.hasMultipleSigners()`, `getSigningCertificateHistory()` and `Signature.toByteArray()`
(the 1,359-byte certificate), then `getContentResolver()` (the android id), and
`MessageDigest.getInstance("SHA-256")`. In the emulator the answers are modelled (package
`com.roblox.client`, uid 10301, SDK 37, the original certificate); the replay returns `null` where
Java supplies something not yet modelled.

**What the install call does first** (239,000 blocks so far): `dl_iterate_phdr` to find
`libroblox.so` among the loaded modules (every other name compared with it), `sysconf` for the page
size, then one page of `libroblox.so`'s code made writable and patched - the executor's hook into
Roblox - and a trampoline written into an executable area of the engine's own, which the capture
of the 10th left out (it skipped executable mappings): the next capture build saves it.

**Not done:** the decode of the long paths (the verification inside `nativeAuthorize` is about
100 times the 3.48 million instructions that `lively.py` can lift in one go: the decompiled
false path of the 10th is `kawaii-192-authorize-1.zip` on the release `kawaii-vm`, 47,348 fields);
a light logger of the fetched fields (`emu/fetchlog.py`) is begun and not reliable yet; the sign-in's
further Java answers; the install path beyond its hook; a capture with the executable memory.

## 8. The 1.9.2 machine lifted whole: threaded code, every handler's effect, the three long paths

**What the machine is.** It is threaded code: the piece of native code that fetches a field of the
program stream (the "handler") is the operation, and the field is its operand. A handler that stores a
scratch register reads the recipient from its byte field (a register number times 8); the handler before
it loads the scratch register from a cell of the frame, the cell's offset being part of the handler's own
code. The frame holds the machine's registers at `[sp+0x00..0x1ff]` (r0..r63) and the native caller's
arguments at `[sp+0x230..]`. Fields are read as records, mostly of eight bytes; the 4-byte fields only
feed the key. Every field is decoded by a chain of rotates, adds and XORs with mask registers, then folded
into a key register which is the running XOR of every value decoded so far.

**The tools** (`emu/`, `engine-analysis/`; all heavy steps on the runner):

| tool | what it does |
|---|---|
| `ctx.py --fetchlog OUT` | every field the machine fetches, with its decoded value, without tracing per instruction: 33 registers are read once per field, where the key is folded |
| `--paths-out`, `--paths-in`, `--firstsight` | pass 1 notes the path through the blocks of every run of every handler; pass 2 lifts every path at its first occurrence, each block evaluated as it starts |
| `emu/checkpieces.py` | the lifted pieces against a per-instruction trace of the same run: 0 different |
| `engine-analysis/fetchcmp.py`, `fetchview.py` | the field log against the per-instruction tracker's keys (identical), and as a listing |
| `engine-analysis/pieces.py` | what every handler does, with a liveness that runs over the whole replay at the level of the pieces; `--templates` writes it once per handler |
| `engine-analysis/vmprogram.py` | the replay as a listing of blocks with run counts and successors |

**The three replays of capture 2778 with every handler lifted** (check: 0 different):

| native | blocks | fields | handlers | paths |
|---|---|---|---|---|
| `nativeAuthorize` | 45,980,328 of 48,456,193 (the limit of 400 million instructions) | 5,304,706 | 21,135 | 67,822 |
| `nativeBeginAuthorization` | 7,839,717 | 891,147 | 13,409 | 26,418 |
| `nativeAuthorizationValid` | 69,007 | 7,870 | 1,989 | 2,850 |

**What `nativeAuthorize` computes.** The engine holds the initial values and the round constants of SHA-512 at
`E+0x4db788` and `E+0x4db7b8`, with a native SHA-512 at about `E+0x137b000` that writes its digest into the
engine's data at `E+0x2444d10`. The application hands the native a second part of 64 bytes. What checks those
64 bytes is not identified. None of the parameters of NIST P-256, nor any point of that curve, is in the
engine's image (in plain form or in the 2^62 radix form OpenSSL keeps them in), in the lifted pieces, or in
the memory the machine read during the replay. The constant `0xffffffff00000001`, 3,048 times in the machine's
cells, is the low 64 bits of the prime of P-256 and equally the 64-bit prime 2^64 - 2^32 + 1; by itself it
decides nothing.

**What `nativeInstall` does.** With a capture that has a memory snapshot at the install call (capture
24085), the replay passes the capability check and runs 720,979 blocks: it resolves the Roblox runtime
profile 2.749.1427-24086, then installs about fifty hooks into `libroblox.so` (RakPeer send, receive and
shutdown, the voicechat paths, the Luau task, signal and thread security, the KawaiiLua runtime's print,
errors and loadstring, the purchase prompts), each as a replacement through a shared page, and starts two
threads. The replay stops there: the emulator does not run `pthread_create`, and the main thread then
reads through a null pointer inside `libroblox.so`. Before this capture the install call stopped at once
with "A current native authorization capability is required", because the boottime clock was answered with
the wall clock.

**Where the sign-in stands.** In the emulator the sign-in returned null where the phone gets two strings.
It is not the clock (a shift of an hour either way changes nothing) and not the certificate (the
certificate on the phone's Java heap is byte-identical to the one the emulator answers; with the debug
certificate the replay fails far earlier). It is the APK: during the sign-in the engine opens its own
`base.apk` and reads the zip directory at its end (three reads: 8,192 bytes, the end record, and the
65,557-byte central directory), and on the runner that file was missing. With the APK present the replay
runs 42 million blocks and stops where the machine asks Java for the account string: the slot that held
the account at the entry then holds bytes of the APK's directory. On the runner only seven of the
snapshot's heap pieces are present, so the account string's pages are not there either.

**Not done:** the scheme that checks the lease's signature; the rest of the install path (threads); the
overwrite of the account slot in the emulator; the emulator's missing Java answers after the account.

## 9. What holds the licence together (1.9.3), and the first patch

**The lease.** The application shows it in its log as 303 bytes of text in seven lines: `KAWAII-AUTH-LEASE-V2`; a
32-byte value that is the same for every account (the signer's hash); a 32-byte value that differs per account and
device; the time of issue; the time of expiry, 120 seconds later; and two more 32-byte lines. A 64-byte signature
travels with it. The vendor's server issues it: the application sends what `nativeBeginAuthorization` made, and
hands the server's answer to `nativeAuthorize`.

**An experiment that failed, and what it showed.** A build was made that hands the engine's own two parts straight
back to `nativeAuthorize`, with no server in between. The engine refused within a millisecond: the two parts of a
sign-in are a request, not a lease. The engine cannot mint what it accepts; it verifies the server's signature.

**What `nativeAuthorize` checks, in order** (a replay stopped at each refusal): the format and the time first (a
lease four hours old is refused after 391,323 blocks); then the lines against what the engine knows (one changed
byte of the per-account line: refused after 1,449,781 blocks); then the signature, which is the heavy part.

**The capability lasts 120 seconds.** `nativeAuthorizationValid` answers true at the capture time and up to 110
seconds later on every clock, false from 115 seconds on. The application renews the lease every 35 seconds or so.

**Where that decision is, in the machine.** Two replays of `nativeAuthorizationValid` were compared instruction by
instruction, one at the capture time and one with every clock four hours ahead. They run the same 23,780 blocks;
the clock value flows through the machine's cells, and the outcome is one cell, `[sp+0x320]`, holding 0 (valid)
or 8 (expired). The handler that starts at `E+0x2fa6304` reads that cell with `ldr x10, [x9, x8]` at
`E+0x316c7e4`, adds the base of a table of two stream addresses, and goes on at the first (valid) or 203 bytes
further (expired). In the engine's image `E+0x316c7e4` holds `f868692a`.

**The patch, in the emulator.** With `--patch 0x316c7e4:ea031faa` (`mov x10, xzr` in place of that load) the
native answers true with every clock four hours ahead and with every clock a day ahead, in the same 72,024 blocks
as before. One instruction is the expiry of the capability in 1.9.3.

**What a complete patch needs.** Three parts, in the state they are in:
1. the expiry of the capability: found and patched in the emulator (above); the capture build carries it behind
   the file `KawaiiDebug/patch-engine`, put in by the native library once the engine is decrypted;
2. the revocation: when the server refuses a renewal the application calls `nativeRevokeAuthorization`; with the
   same file the build skips that call;
3. the execution of a script: the application asks the server for a permit between `nativeBeginExecution` and
   `nativeQueue`. Whether the engine accepts a script without the server's permit is not known; the capture build
   now catches those two natives (`KawaiiDebug/capture-exec`).

**Not done:** where the signature of the lease is decided in `nativeAuthorize`; what `nativeQueue` verifies; the
rest of the runtime's re-checks (the clock integrity message).

## 10. The licence made to pass without the vendor's server (1.9.3)

**What the server issues.** Two texts, both checked by the engine:
- the lease (303 bytes, seven lines; section 9), checked by `nativeAuthorize`: the header, the hash of the
  account, the device's line, the time, the echo of the sign-in's challenge, and the server's signature;
- the execution permit (237 bytes, six lines), checked by `nativeQueue` for every script that runs:
  `KAWAII-EXECUTION-V1`; the seventh line of the lease in force; a line that belongs to the script; the second
  part of the challenge `nativeBeginExecution` just gave; the time of issue; the time of expiry, 20 seconds later.

**How each check is made.** Every one of them ends in a conditional jump of the machine, and every conditional
jump has the same shape: two candidate stream addresses are put in two neighbouring cells, a select reads the
cell the comparison picked, and a "go to" op jumps there. The decision is the select's load. Nothing is
decided twice in one place: the signature of the lease is tested at three separate jumps, the permit at ten.

**How they were found.** For each check: a replay with one bit of the input flipped, its field log against the
true run's; the first fetch at another stream address is the jump; a window of the instruction record around it
shows the load (`engine-analysis/patchkit-findsite.py`).

**The patch.** Thirteen stubs, all in the engine's own code, all put in by the native library of the build once the
engine is decrypted (the file `KawaiiDebug/patch-engine`). Each stub sits right after the instruction where a
conditional jump chooses its next position: if the register holds that jump's refused position, it is replaced by
the accepted one; the flags, the register the stub uses and the two displaced instructions are kept.

| where | register | refused -> accepted | what |
|---|---|---|---|
| `E+0x33ca940` | x2 | `2ee5a79` -> `2ee5b42` | lease: the signature, 1 |
| `E+0x31204fc` | x10 | `31bd644` -> `31bd57d` | lease: the signature, 2 |
| `E+0x360fec0` | x4 | `2802c33` -> `2802b6c` | lease: the signature, 3 |
| `E+0x324b064` | x29 | `2ebbee7` -> `2ebbe1d` | permit: the session line |
| `E+0x332565c` | x24 | `2a50869` -> `2b9e8cc` | permit: the challenge's echo |
| `E+0x34891a8` | x0 | `29ce1e5` -> `29ce2a8` | permit: the script's line |
| `E+0x3104d04` | x21 | `272edd1` -> `272ee8e` | permit: the expiry |
| `E+0x34349c4` | x30 | `2e1cae8` -> `2e1cba4` | permit: the challenge's echo, tested again |
| `E+0x304bf28` | x10 | `32aa046` -> `32aa116` | permit: the expiry, tested again |
| `E+0x2ed742c` | x23 | `28900bf` -> `288fff6` | permit: the header |
| `E+0x2619858` | x5 | `2c28fe7` -> `2c28f29` | permit: a late check, 1 |
| `E+0x2f787b4` | x24 | `2a84058` -> `2a83f8e` | permit: a late check, 2 |
| `E+0x316c838` | x21 | `32c604e` -> `32c5f83` | the expiry of the capability in `nativeAuthorizationValid` (section 9) |

(`engine-analysis/patchkit-stubgen.py` writes them for the emulator; `engine-analysis/capture/minihook.c` writes
them in the application; `engine-analysis/stubcheck.py` refuses any difference between the two.)

**The tests of the age are loops; they are not stubbed.** The engine also tests the age of the authorisation in
the two natives of a script (`nativeBeginExecution` three times, `nativeQueue` five). Each of those tests is a
loop: a jump tests a condition, the accepted block runs once and jumps back to the same jump, which then falls
through. Six stubs were made for them by hand (at the jump and at the instruction that goes to the chosen
position), and in the emulator they made both natives answer as with a fresh lease when every clock was 200
seconds ahead. But a stub there cannot tell the first passage from the second: in a genuine run it turns the
legitimate second passage too, and the block runs twice (measured: `nativeBeginExecution`'s stream leaves the
genuine one at fetch 43,425; still two parts, in 1,013,312 blocks instead of 1,032,674). So they are not in the
build; the application keeps the lease fresh instead, and with a lease that has run out those two natives refuse.

**In the emulator.**
- `nativeAuthorize` with one bit of the lease's signature flipped: answers true, 49,878,701 blocks, and the
  capability is installed exactly as on the phone. Without the patch it answers false at 41,499,522.
- `nativeQueue` with one bit of the permit's header, session line, script line or the echo of the challenge
  flipped: the script runs to the end as in the true run (27.49 million blocks). A permit that is not
  well-formed text is refused before any of this, so the permit made at home has to be well-formed, with the real
  echo of the challenge.
- The genuine runs with the thirteen stubs: `nativeQueue` follows exactly the stream of the run without any stub
  (27,491,132 blocks against 27,483,689: the detours), and `nativeAuthorizationValid` takes the same number of
  blocks.
- With every clock 200 seconds ahead: `nativeAuthorizationValid` answers true; `nativeBeginExecution` answers
  nothing and `nativeQueue` refuses.

**In the application.** Two files turn it on, both in `KawaiiDebug`:
- `offline-auth`: the sign-in is made at home. The engine's challenge is asked for
  (`nativeBeginAuthorization`), the lease is written around it (header, SHA-256 of the account, the device's line
  and the challenge's second part from the answer, now, now + 120, a fresh session line) and handed to
  `nativeAuthorize` with 64 zero bytes as the signature. The vendor's own sign-in flow is answered with nothing,
  so it asks neither the engine nor its server; and the application's own deadline for the session is put an hour
  ahead. Since the authorisation lives only as long as the lease says, a new lease is made whenever the last one
  is 40 seconds old: at the application's renewals, and right before a script.
- `patch-engine`: the engine is patched as above, the native revoke is never called, and a script runs through
  `NoKey.execute`: the challenge is asked for, a permit is written around it, `nativeQueue` is called.

**On the phone.** With both files the sign-in is made at home ("a lease was made around the engine's challenge
...; nativeAuthorize -> true"), the application considers the session authorised, the runtime attaches
(`bootstrap + nativeInstall`), and `nativeAuthorizationValid` answers true minutes later, with no request to any
server. The first offline build of 11 December refused every script two minutes after the sign-in: the two
natives of a script test the age of the authorisation themselves, and nothing renewed it. Since the build of 12
December, 00:14 UTC (the renewals above) every script is accepted: "exec: nativeQueue ACCEPTED". The account is
only text to the engine: with the last character of the account ID changed (an ID the vendor never issued) the
lease is accepted and scripts run. With `patch-engine` alone the vendor's own flow works as before.

Three things were learned the hard way: the one-word patch of section 9 made the engine's bootstrap refuse to
start (that op makes every conditional jump of its kind), hence a stub; the application keeps its own deadline
for the session, which only its server flow used to set; and a stub is only as good as the proof that the genuine
path is unchanged, which is a comparison of streams, not of lengths.

**The one tap.** `engine-analysis/pipeline.py`, run by `.github/workflows/stub-pipeline.yml`, finds the stubs of a
version again without a hand: the genuine run of each native with its log of the stream; then one chain per
experiment (a bit of the lease's signature, a bit of each line of the permit, every clock 200 seconds ahead), each
followed until its run returns what the true run returns; then the table for the emulator and for `minihook.c`,
and the genuine runs once more with the stubs, which must follow the same stream to the end. A new vendor version
needs its capture, its profile in `emu.py`, its natives in `pipeline.py` and its names in `vendornames.py`; the
rest is one dispatch.

How a chain finds a jump: the experiment's run and the genuine one are compared fetch by fetch; where the two
streams part is the jump. Then two windows of the instructions, one of each run, start 1,500 fetches earlier
at the same fetch; where the paths part before the jump (a digit parsed another way, a stub of an iteration
before) they are brought together again, and the first instruction on a shared path after which one run holds
the refused position and the other the accepted one is the jump's own. The stub goes right after it: with the
position as an offset in the register, as an address, or as an offset next to the register the stream is fetched
through (then the pointer is made anew too: an offset alone would make the stream fetch the refused position
with the key of the accepted one).

On 1.9.3 (the fifth full run, 12 December 17:48 UTC; the first four taught the paragraph above):

| chain | outcome |
|---|---|
| `sig-authorize` | converged in 3: the three gates of the lease's signature |
| `permit-queue-1` (header) | converged in 3 |
| `permit-queue-4` (the echo) | converged in 4 |
| `permit-queue-5` (the issue time) | converged in 3 |
| `time-valid` | converged in 2: `E+0x316c838`, the thirteenth stub by hand, to the byte |
| `permit-queue-2`, `-3`, `-6` (session line, script line, expiry) | the first check of each is found (three of the by-hand stubs, to the byte), then five checks that go round: one forced, the next is met again. Not needed: the application writes those lines right |
| `time-begin` | the test of a loop: the accepted block returns to it |
| `time-queue` | four tests passed, then a stub that acts on a passage that is not its own |

The table of the converged chains has nine stubs; five of them are by-hand stubs to the byte, and the others sit
at another copy of the same choice. With it the genuine runs of all four natives follow the same stream as with
no stub (compared 13 December 00:40 UTC), and the build keeps the thirteen by hand, which cover more.

**Not done:** a surgical way through the tests of the age (it would have to tell the first passage of the loop
from the second: by a flag of the state the block changes); the five checks after the permit's session line,
script line and expiry, which go round; the rest of the runtime's own re-checks while a script runs.
