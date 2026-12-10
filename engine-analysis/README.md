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
- `cloud-run-2026-12-10/` - what the workflow produced (tables); the access lists, register traces and lifted
  listings are the artifact `kawaii-vm-traces` and the release `kawaii-vm`.

Rebuild the traces on GitHub: workflow `engine-emu` (`.github/workflows/engine-emu.yml`); it downloads
`kawaii-emu-inputs.tar.gz` and `base.apk` from the release `targets`, runs `experiments.py` and uploads
every access list and the summary as the artifact `kawaii-vm-traces`.

By hand:

    python3 experiments.py WORKDIR OUTDIR base.apk          # WORKDIR = the kawaii-nokey work directory
    python3 vmtrace.py summary OUTDIR/auth/*.reads.txt
    python3 vmtrace.py fetch  OUTDIR/auth/*.reads.txt --from 2190 --count 60
    python3 vmtrace.py diff   OUTDIR/base/*.reads.txt OUTDIR/auth/*.reads.txt

## Where the decoding stands (Dec 10)

`emu/ctx.py --taint FILE --keys FILE` (in the kawaii-nokey work directory) gives, for every fetched field,
the register it was loaded into, the key register the handler XORs it with, and the key register's value
before and after the fold: the two XORed is the decoded field - 87-89 % of all fields of a path.
`vmtrace.py keys` classifies the values (frame offsets, displacements, stream pointers), `vmtrace.py instr`
groups them into instructions (the fields read through one pointer value). With that the no-lease path
reads as 1,706 instructions and the lease path as 2,264; the operands are frame offsets; one open thing
remains per instruction: the operation of its handler.
