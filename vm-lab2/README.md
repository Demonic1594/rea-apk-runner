# vm-lab2

The second, hard sample pack: functions protected the way the Kawaii engine protects its licence logic
(see `engine-analysis/REPORT-vm-of-the-engine.md`, section 1c, for what was measured on the engine).

| the engine | here |
|---|---|
| the program is a stream of fields (1/2/4/8 bytes) read backwards by a pointer that only moves down | the same: `S->ip` runs down a piece of bytes |
| every field is XORed with one rolling key, permuted, and folded into the key | the same (`vm2_f8/f16/f32/f64`) |
| a decoded byte or halfword names a slot of the stack frame | a decoded byte or halfword names a slot of `S->slot[]` |
| there is no opcode table: every handler is unique code that ends in `br <computed>` | every instruction is its own handler; it ends in `return T[n](S)` with `n` a decoded field |
| 10 to 15 registers of junk arithmetic per instruction | 6 to 12 junk statements per handler on four scratch words kept in the state |
| the stream lies in pieces between the handlers | every function's stream is cut into 1 to 4 pieces, placed in the code section, in a random order |
| a jump leaves to another piece and re-keys the stream | a jump handler loads piece, pointer and key from a table (`BLK[]`) |
| `bl .+4` stub on AArch64 | `VM2_ANTITRACE()` |

## Files

- `vm2.h` - the state, the field decoders, the arithmetic macros.
- `vmlab2.py` - lowers the syntax trees of `vm-lab/vmlab.py` to a slot machine, lays the blocks out,
  encodes the stream, and writes each handler as C. It checks every sample three ways in Python.
- `vm2main.c`, `vm2main.h` - the tool (`vm2 run NNNN args...`, `vm2 list`).
- `check2.py` - runs the test vectors through a tool or through the driver built from the answers.

## Build

    python3 vm-lab/vmlab.py gen --n 500 --seed 20261210 --out work/samples --answers work/answers
    python3 vmlab2.py gen --trees work --out work/gen --seed 20261210          # all samples
    python3 vmlab2.py header --shards 1 --out work/gen/vm2shards.h
    gcc -O2 -fwrapv -w -fno-ipa-icf -c -o obj/0000.o work/gen/0000.c          # one object per sample
    gcc -O2 -static -I vm-lab2 -I work/gen -o vm2 vm2main.c obj/*.o work/gen/table_0.c
    python3 check2.py work/samples --tool ./vm2

`-fwrapv` (the junk and the arithmetic wrap), `-fno-ipa-icf` (the compiler must not merge handlers).
The workflow `.github/workflows/vm-lab2.yml` builds the pack on GitHub with 20 parallel jobs.
