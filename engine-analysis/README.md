# engine-analysis

Tools for the licence logic of the Kawaii 1.9.1 engine (libzstd-jni-1.5.7-6.so), which is not ordinary code
but an interpreter: flattened, with its handlers scattered over the executable image and its program a byte
stream that is walked downward. Everything here works on memory images captured from device runs and
replayed with Unicorn (`emu/` in the kawaii-nokey work directory, package `kawaii-emu-inputs.tar.gz`).

- `vmtrace.py` - turns the access lists of emulated runs (`STEM.reads.txt`) into the structure of the
  machine: which reads are program fetches, which handlers exist, how the pointer moves, where the state
  table and the engine's flags are read, and where two runs stop doing the same thing.
- `experiments.py` - replays the install path from a saved state with the engine's capability changed from
  run to run (an authorised 96-byte capability, single flipped bits, zeroed fields, other flags) and reports
  for each run how far the machine got and at which fetch it diverged from the reference runs.
- `REPORT-vm-of-the-engine.md` - what the runs show.
- `emu/ctx.py --regs FILE` (in the kawaii-nokey work directory) writes the registers at every fetch;
  `vmtrace.py lift RUN.reads.txt RUN.regs OUT` turns that into the listing of every executed
  instruction with the registers it changed.
- `lively.py` - reads the trace `emu/ctx.py --live FILE` writes (every executed instruction with its
  register values and memory accesses) and prints the path without its noise: what is not derived from
  anything loaded from memory goes, what nothing reads goes, identity operations go. With `--program`
  it prints one block per fetched field: the decode as a formula, the fold into the key, then what the
  piece does as assignments between frame offsets (`*.program.txt`).
- `decomp.py` - the decompiler for the IR `lively.py --decomp` builds from the trace: single
  assignment, loads replaced by the stored values, dead code removed, every statement left re-evaluated
  against the trace (`cloud-run-2026-12-10/*.decomp.txt`).
- `xref.py`, `engdis.py`, `jnisym.py` - static tools for the engine's ordinary native code (they need the
  runtime dumps `dump-b4/` of the work directory): cross-references from adrp/add/ldr/str to data
  words, disassembly at an address, and the JNI natives of the vendor with their addresses.
- `fieldroles.py` - reads the slice listings and says what every field is used for: the offset of a frame
  slot (read or written through), the distance to the next piece of code, an immediate.
- `cloud-run-2026-12-10/` - what the workflow produced (tables, keys, instructions, slices); the access
  lists, register traces and lifted listings are the artifact `kawaii-vm-traces` and the release `kawaii-vm`.

Rebuild the traces on GitHub: workflow `engine-emu` (`.github/workflows/engine-emu.yml`); it downloads
`kawaii-emu-inputs.tar.gz` and `base.apk` from the release `targets`, runs `experiments.py` and uploads
every access list and the summary as the artifact `kawaii-vm-traces`.

By hand:

    python3 experiments.py WORKDIR OUTDIR base.apk          # WORKDIR = the kawaii-nokey work directory
    python3 vmtrace.py summary OUTDIR/auth/*.reads.txt
    python3 vmtrace.py fetch  OUTDIR/auth/*.reads.txt --from 2190 --count 60
    python3 vmtrace.py diff   OUTDIR/base/*.reads.txt OUTDIR/auth/*.reads.txt
    python3 fieldroles.py OUTDIR/base/*.slice OUTDIR/auth/*.slice
    emu/ctx.py STEM --live STEM.trace ...      (in the kawaii-nokey work directory)
    python3 lively.py STEM.trace --keys STEM.keys -o STEM.live.txt --program STEM.program.txt

## Where the decoding stands (Dec 10)

`emu/ctx.py --taint FILE --keys FILE` (in the kawaii-nokey work directory) gives, for every fetched field,
the register it was loaded into, the key register the handler XORs it with, and the key register's value
before and after the fold: the two XORed is the decoded field - 87-89 % of all fields of a path.
`vmtrace.py keys` classifies the values (frame offsets, displacements, stream pointers), `vmtrace.py instr`
groups them into instructions (the fields read through one pointer value). With that the no-lease path
reads as 1,706 instructions and the lease path as 2,264; the operands are frame offsets; one open thing
remains per instruction: the operation of its handler.

`emu/ctx.py --slice FILE --addr-taint` keeps of every piece of code with a field only the instructions
that touch field-derived data or decide control flow (10 to 18 instead of up to 493), and follows what
is done with a value loaded from a slot. `fieldroles.py` classifies
the fields by what their decoded value is used for: a 1- or 2-byte field is the offset of a frame slot,
read or written with a plain `ldr`/`str` (64-bit words); 96.7 % of the 4-byte fields are the distance
to the next piece of code; 8-byte fields are 64-bit constants and stream pointers.

`emu/ctx.py --live FILE` + `lively.py` go to the end of this road: the whole path as straight-line code
without its noise (`cloud-run-2026-12-10/base.program.txt`, 35,654 lines, one block per field; the
lease path `auth.program.txt`, 47,342). What each piece does is an assignment between frame offsets:
88 variables, eight working registers, `& | ^ + - << >>` and their negations; no loop, one conditional
jump. `--lift FILE` lifts it to assignments between the cells of the frame (`M64[sp+0x138] = ...`),
checked instruction by instruction against the trace. `--decomp FILE` goes to the end: 809 statements
are all that lasts of each path, and the licence decision of the install program is one branch on bit 0
of the word at `E+0x243f56c` (report, section 5).

The licence logic itself is not in that program: it is in the other programs of the machine (the
natives `nativeBeginAuthorization`, `nativeAuthorize`, `nativeAuthorizationValid`, and the three
machine functions of the native verifier at `E+0x136128c`), which no capture has traced yet.
`emu/ctx.py --call ADDRESS` calls any native from a saved state; what is needed is a state saved
during a sign-in.
